#!/usr/bin/env python3
"""Measure the Ledger Bonsai signing stream and the Mac Hinoki verification circuit."""
import argparse
import csv
import hashlib
from pathlib import Path
import secrets
import struct
import subprocess
from time import perf_counter_ns as clock

from transport import HidTransport, SpeculosTransport, command, flipped

HERE = Path(__file__).resolve().parents[1]
HOST = HERE / "target/release/ledger-bonsai-hinoki"

DEVICE = HERE / "device/target/nanosplus/release/bonsai-bench"
PIECES = [20] + [220] * 18 + [1064, 160, 1064, 160, 1064, 320]
CHUNK = 240


def info(transport):
    tag, stack, bss, heap, chunk, size = struct.unpack(">5s5I", command(transport, 1, 25))
    if tag != b"HBON1" or chunk != CHUNK or size != sum(PIECES):
        raise RuntimeError("Unexpected app or parameters, open Bonsai Bench")
    return dict(stack_bytes=stack, bss_bytes=bss, heap_in_bss=heap)


def setup(transport, common):
    """Reconstruct the public top tree once and verify it against the enrolled key."""
    start = clock()
    command(transport, 0x40, 0)
    leaves = b"".join(command(transport, 0x41, min(CHUNK, 10240-i))
                      for i in range(0, 10240, CHUNK))
    reply = command(transport, 0x42, 184)
    pk, upper = reply[:40], reply[40:180]
    peak = int.from_bytes(reply[180:], "big")
    if not 0 < peak < common["stack_bytes"]:
        raise RuntimeError("Invalid setup stack measurement")
    common.update(keygen_transport_ns=clock()-start, setup_stack=peak)
    levels = [[leaves[i:i+20] for i in range(0, len(leaves), 20)]]
    for height in range(1, 17):
        level = levels[-1]
        if height > 9:
            offset = (height-10)*20
            level.append(upper[offset:offset+20])
        parents = []
        for i in range(0, len(level), 2):
            address = struct.pack(">BQBIII", 2, 0, 2, 0, height, i//2)
            data = pk[:20].ljust(64, b"\0") + address + level[i] + level[i+1]
            parents.append(hashlib.blake2s(data).digest()[:20])
        levels.append(parents)
    if levels[-1] != [pk[20:]]:
        raise RuntimeError("Top tree does not match the enrolled public key")
    common.update(setup_total_ns=clock()-start)
    return pk, levels


def path_for(levels, index):
    if index >= 512:
        raise RuntimeError("Unexpected top leaf index")
    return b"".join(nodes[(index >> i) ^ 1] for i, nodes in enumerate(levels[:-1]))


def stream(transport, case, flag, levels, tx):
    start = clock()
    reply = command(transport, 0x43, 34 if case == "A" else 66, int(case == "B"), flag, tx)
    path = path_for(levels, int.from_bytes(reply[:2], "big"))
    command(transport, 0x44, 0, 1, data=path[:160])
    command(transport, 0x44, 0, data=path[160:])
    signature = bytearray()
    for size in PIECES:
        for i in range(0, size, CHUNK):
            signature.extend(command(transport, 0x45, min(size-i, CHUNK)))
    elapsed = clock()-start
    if flag == 1 and (any(reply) or any(signature)):
        raise RuntimeError("Expected an empty transport control")
    return reply[2:34], reply[34:], bytes(signature), elapsed


def negative_path(transport, levels):
    reply = command(transport, 0x43, 34, data=secrets.token_bytes(32))
    path = path_for(levels, int.from_bytes(reply[:2], "big"))
    command(transport, 0x45, 0, expected=0x6985)
    command(transport, 0x44, 0, 1, data=flipped(path[:160]))
    command(transport, 0x44, 0, data=path[160:], expected=0x6985)
    command(transport, 0x45, 0, expected=0x6985)


def reject(case, request):
    result = subprocess.run([HOST, "bonsai-precheck", case], input=b"\x00" + request,
                            stdout=subprocess.PIPE, timeout=300, check=False)
    if result.returncode != 1 or result.stdout:
        raise RuntimeError("Malformed authorization was accepted or caused an error")


def measure(transport, case, phase, run, common, key, host):
    memory = phase == "memory"
    pk, levels = key
    tx = secrets.token_bytes(32)
    start = clock()
    y, blind, sig, signing = stream(transport, case, 0x40 if memory else 0, levels, tx)
    request = tx + y + pk + blind + sig
    host.stdin.write(bytes([memory]) + request)
    host.stdin.flush()
    header = host.stdout.read(32)
    if len(header) != 32:
        raise RuntimeError("Authorization prover failed before returning a verified proof")
    setup, proving, checking, size = struct.unpack(">4Q", header)
    if not 0 < size <= 1024 * 1024:
        raise RuntimeError("Invalid proof length")
    proof = host.stdout.read(size)
    elapsed = clock() - start
    if len(proof) != size:
        raise RuntimeError("Missing proof bytes")
    row = dict(**common, case=case, phase=phase, run=run, digest=tx.hex(), statement=y.hex(),
               signature_bytes=len(sig), signing_stream_ns=signing,
               device_roundtrip_ns=signing, control_ns="", estimated_compute_ns="",
               peak_stack="", headroom="", peak_ram="", negatives="",
               prover_setup_ns=setup, prove_ns=proving, verify_ns=checking, verified=True,
               proof_bytes=size, proof_sha256=hashlib.sha256(proof).hexdigest(),
               end_to_end_ns=elapsed)
    if memory:
        peak = int.from_bytes(command(transport, 0x46, 4), "big")
        command(transport, 0x45, 0, expected=0x6985)
        if not 0 < peak < common["stack_bytes"]:
            raise RuntimeError("Stack exhausted or invalid measurement")
        for offset in [0, 32, 64, len(request)-len(sig), len(request)-1]:
            reject(case, request[:offset]+flipped(request[offset:]))
        if blind:
            reject(case, request[:104]+flipped(request[104:]))
        row.update(peak_stack=peak, headroom=common["stack_bytes"]-peak,
                   peak_ram=common["bss_bytes"]+peak, negatives="passed")
    else:
        *_, control = stream(transport, case, 1, levels, tx)
        row.update(control_ns=control, estimated_compute_ns=signing-control)
    return row, tx + y + proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=["speculos", "nano"])
    parser.add_argument("csv", type=Path)
    parser.add_argument("--firmware")
    parser.add_argument("--case", choices=["A", "B", "both"], default="both")
    parser.add_argument("--runs", type=int)
    args = parser.parse_args()
    if args.source == "nano" and not args.firmware:
        parser.error("Record the Nano firmware with --firmware")
    runs = args.runs if args.runs is not None else 10
    if runs < 0:
        parser.error("Expected a nonnegative number of runs")
    transport = HidTransport() if args.source == "nano" else SpeculosTransport("127.0.0.1", 10039, 90)
    common = dict(source=args.source, firmware=args.firmware or "Speculos",
                  local_elf_sha256=hashlib.sha256(DEVICE.read_bytes()).hexdigest(),
                  **info(transport))
    with args.csv.open("x", newline="") as log:
        key = setup(transport, common)
        negative_path(transport, key[1])
        print("Top tree verified, incorrect path rejected", flush=True)
        writer = None
        recheck = {}
        for case in ("AB" if args.case == "both" else args.case):
            phases = [("memory", 0)]
            if runs:
                phases += [("warmup", 0)] + [("timed", i+1) for i in range(runs)]
            with subprocess.Popen([HOST, "bonsai-batch", case], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as host:
                for phase, i in phases:
                    row, public_proof = measure(transport, case, phase, i, common, key, host)
                    if writer is None:
                        writer = csv.DictWriter(log, fieldnames=row)
                        writer.writeheader()
                    writer.writerow(row)
                    log.flush()
                    print(case, phase, i, row["proof_bytes"], "bytes verified", flush=True)
                    if phase == "memory":
                        recheck[case] = public_proof
                host.stdin.close()
                if host.wait(timeout=60):
                    raise RuntimeError("Prover exited abnormally")
        # Start with no witness and a freshly compiled key in a new process.
        for case, public_proof in recheck.items():
            subprocess.run([HOST, "bonsai-verify", case], input=public_proof, timeout=600,
                           stdout=subprocess.PIPE, check=True)
            print(case, "standalone verification passed", flush=True)


if __name__ == "__main__":
    main()
