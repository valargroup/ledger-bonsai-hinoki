"""Sign the synthetic 2-input, 2-output Recovery fixture on a Nano S Plus."""
import argparse
import hashlib
from pathlib import Path
import struct
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from transport import HidTransport, SpeculosTransport, command

# The test instance in upstream Orchard recovery/testing.rs fixes these bytes.
FIXTURE_DIGEST = bytes([0x5a]) * 32
LIVE_HEIGHT = 10
LEAVES = 1 << LIVE_HEIGHT
N = 18
CHUNK = 234
PIECES = [N] + [198] * 18 + [2596, 162, 2596, 198]


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def setup(dev):
    info = command(dev, 1, 25)
    marker, stack, bss, heap, chunk, length = struct.unpack(">5s5I", info)
    check((marker, chunk, length) == (b"H375B", CHUNK, sum(PIECES)), "Open Bonsai 375 Test")
    print("Stack, globals, heap within globals (bytes)", stack, bss, heap, flush=True)
    command(dev, 0x40, 0)
    command(dev, 0x45, 0, expected=0x6985)
    data = bytearray()
    for pos in range(0, LEAVES*N, CHUNK):
        data.extend(command(dev, 0x41, min(CHUNK, LEAVES*N-pos)))
        if pos % (16 * CHUNK) == 0:
            print("Generated top leaves",len(data)//N, "of",LEAVES,flush=True)
    reply = command(dev, 0x42, 36 + (11 - LIVE_HEIGHT)*N + 4)
    pk, upper = reply[:36],reply[36:-4]
    peak = int.from_bytes(reply[-4:], "big")
    check(0 < peak < stack, "Setup stack exhausted")
    levels = [[data[i:i+N] for i in range(0,len(data),N)]]
    for height in range(1,12):
        row = levels[-1]
        if height > LIVE_HEIGHT:
            at = (height-LIVE_HEIGHT-1)*N
            row.append(upper[at:at+N])
        parents = []
        for left in range(0,len(row),2):
            addr = struct.pack(">BQBIII",1,0,2,0,height,left//2)
            raw = pk[:N].ljust(64,b"\0") + addr + row[left] + row[left+1]
            parents.append(hashlib.blake2s(raw).digest()[:N])
        levels.append(parents)
    check(levels[-1] == [pk[N:]], "Unexpected top root")
    print("Top tree verified. Setup stack high water",peak,flush=True)
    return pk,levels,stack


def sign(dev, levels, stack):
    print("Review the test digest on the Nano",FIXTURE_DIGEST.hex(),flush=True)
    command(dev, 0x43, 0, data=FIXTURE_DIGEST)
    index = int.from_bytes(command(dev, 0x47, 2), "big")
    check(index < LEAVES, "Top leaf outside the retained subtree")
    path = b"".join(level[(index>>i)^1] for i,level in enumerate(levels[:-1]))
    command(dev,0x44,0,p1=1,data=path[:180])
    command(dev,0x44,0,data=path[180:])
    sig = bytearray()
    for size in PIECES:
        for offset in range(0,size,CHUNK):
            sig.extend(command(dev,0x45,min(CHUNK,size-offset)))
        print("Received signature bytes",len(sig),flush=True)
    command(dev,0x45,0,expected=0x6985)
    peak = int.from_bytes(command(dev,0x46,4),"big")
    check(0 < peak < stack, "Signing stack exhausted")
    print("Signing stack high water",peak,flush=True)
    return bytes(sig)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("transport",choices=["speculos","usb"])
    parser.add_argument("record",type=Path)
    args = parser.parse_args()
    if args.record.exists():
        parser.error("Select a new record path")
    device = HidTransport() if args.transport=="usb" else SpeculosTransport("127.0.0.1",10983,300)
    before = time.monotonic()
    public,tree,stack_bytes = setup(device)
    print("Setup including transport (seconds)",round(time.monotonic()-before,2),flush=True)
    signature=sign(device,tree,stack_bytes)
    with args.record.open("xb") as f:
        f.write(public + FIXTURE_DIGEST + signature)
    print("Saved canonical test record",args.record)
