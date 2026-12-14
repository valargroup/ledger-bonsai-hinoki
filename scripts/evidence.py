"""Read the archived observations, validate the experiment and calculate timed medians."""
import csv
import hashlib
import json
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
CASES = ("A", "B")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_hashes():
    expected = {f"data/{name}" for name in ("physical.csv", "speculos.csv", "control.csv", "profile.json")}
    expected.update(f"fixtures/{case}.proof" for case in CASES)
    lines = (ROOT / "SHA256SUMS").read_text().splitlines()
    for line in lines:
        digest, name = line.split("  ")
        require(name in expected, f"Unexpected or duplicate file {name}")
        expected.remove(name)
        actual = hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
        require(actual == digest, f"Checksum mismatch for {name}")
    require(not expected, f"Missing checksums for {expected}")


def read_rows(name):
    with (DATA / name).open(newline="") as source:
        return list(csv.DictReader(source))


def validate_device(rows, profile, source):
    phases = [("memory", 0)]
    if source == "nano":
        phases += [("warmup", 0)] + [("timed", i) for i in range(1, 11)]
    expected = [(case, phase, run) for case in CASES for phase, run in phases]
    keys = [(r["case"], r["phase"], int(r["run"])) for r in rows]
    require(keys == expected, f"Unexpected sample order or count for {source}")
    for field in ("digest", "proof_sha256"):
        require(len({r[field] for r in rows}) == len(rows), f"Repeated {field}")
    for r in rows:
        tag = f"{source} {r['case']} {r['phase']} {r['run']}"
        firmware = profile["firmware"] if source == "nano" else "Speculos"
        require(r["source"] == source and r["firmware"] == firmware, tag)
        require(r["local_elf_sha256"] == profile["elf_sha256"], tag)
        require(r["verified"] == "True" and r["signature_bytes"] == "7812", tag)
        for field in ("digest", "statement", "proof_sha256"):
            require(len(bytes.fromhex(r[field])) == 32, f"{tag} invalid {field}")
        for field in ("proof_bytes", "prove_ns", "verify_ns", "signing_stream_ns"):
            require(int(r[field]) > 0, f"{tag} invalid {field}")
        require(r["device_roundtrip_ns"] == r["signing_stream_ns"], tag)
        if r["phase"] == "memory":
            require(r["negatives"] == "passed" and int(r["prover_setup_ns"]) > 0, tag)
            require(int(r["peak_ram"]) == int(r["peak_stack"]) + int(r["bss_bytes"]), tag)
            require(int(r["headroom"]) == int(r["stack_bytes"]) - int(r["peak_stack"]) > 0, tag)
            require(not r["control_ns"] and not r["estimated_compute_ns"], tag)
        else:
            require(int(r["prover_setup_ns"]) == 0 and not r["peak_stack"], tag)
            require(int(r["control_ns"]) > 0, tag)
            estimate = int(r["signing_stream_ns"]) - int(r["control_ns"])
            require(estimate == int(r["estimated_compute_ns"]), f"{tag} unmatched transport")
            subtotal = sum(int(r[k]) for k in ("signing_stream_ns", "prove_ns", "verify_ns"))
            require(subtotal <= int(r["end_to_end_ns"]), f"{tag} inconsistent wall time")
    if source == "nano":
        for case, count in (("A", 1), ("B", 12)):
            outputs = {r["statement"] for r in rows if r["case"] == case}
            require(len(outputs) == count, f"Unexpected distinct outputs for {case}")


def validate_controls(rows):
    expected = [(case, i) for case in CASES for i in range(11)]
    require([(r["case"], int(r["run"])) for r in rows] == expected, "Incomplete controls")
    for r in rows:
        require(r["control"] == "control", "Unknown control")
        for field in ("prove_ns", "verify_ns", "proof_bytes", "binary_bits"):
            require(int(r[field]) > 0, f"Invalid control {field}")


def metrics(rows, fields):
    result = {}
    for field in fields:
        samples = [int(r[field]) for r in rows]
        result[field] = dict(min=min(samples), median=median(samples), max=max(samples))
    return result


def summarize(physical, controls):
    summary = {}
    comparisons = ("prove_ns", "verify_ns", "proof_bytes")
    for case in CASES:
        samples = [r for r in physical if r["case"] == case and r["phase"] == "timed"]
        baseline = [r for r in controls if r["case"] == case and int(r["run"]) > 0]
        memory = next(r for r in physical if r["case"] == case and r["phase"] == "memory")
        full = metrics(samples, comparisons + ("signing_stream_ns", "estimated_compute_ns",
                                              "control_ns", "end_to_end_ns"))
        control = metrics(baseline, comparisons)
        summary[case] = {
            "timed_verified": len(samples),
            "timed_controls": len(baseline),
            "full": full,
            "control": control,
            "difference_of_medians": {k: full[k]["median"] - control[k]["median"] for k in comparisons},
            "memory_sample": {k: int(memory[k]) for k in (
                "bss_bytes", "peak_stack", "headroom", "peak_ram", "setup_total_ns", "prover_setup_ns")},
        }
    return summary


def load():
    check_hashes()
    profile = json.loads((DATA / "profile.json").read_text())
    physical = read_rows("physical.csv")
    controls = read_rows("control.csv")
    validate_device(physical, profile, "nano")
    validate_device(read_rows("speculos.csv"), profile, "speculos")
    validate_controls(controls)
    return profile, physical, summarize(physical, controls)
