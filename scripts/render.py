"""Validate archived evidence and regenerate the summary, README tables and figures."""
import argparse
import json

import figures
from evidence import CASES, ROOT, load


def table(summary):
    lines = ["| Median per transaction | A · Stable hash | B · Blinded link |",
             "|:---|---:|---:|"]
    for label, field, unit in [
        ("Sign and exchange", "signing_stream_ns", "s"),
        ("Matched transport control", "control_ns", "ms"),
        ("Estimated device computation", "estimated_compute_ns", "s"),
        ("Mac proving", "prove_ns", "s"),
        ("Mac verification", "verify_ns", "ms"),
        ("End to end", "end_to_end_ns", "s"),
        ("Serialized proof", "proof_bytes", "B"),
    ]:
        values = [summary[c]["full"][field]["median"] for c in CASES]
        formats = {"s": (1e9, 3), "ms": (1e6, 1), "B": (1, 0)}
        scale, digits = formats[unit]
        cells = [f"{v / scale:,.{digits}f} {unit}" for v in values]
        lines.append(f"| {label} | {cells[0]} | {cells[1]} |")
    return "\n".join(lines)


def outputs():
    profile, rows, summary = load()
    readme = (ROOT / "README.md").read_text()
    start, end = "<!-- metrics -->", "<!-- /metrics -->"
    before, rest = readme.split(start)
    _, after = rest.split(end)
    return {
        "README.md": before + start + "\n" + table(summary) + "\n" + end + after,
        "data/summary.json": json.dumps(summary, indent=2) + "\n",
        "figures/flow.svg": figures.flow(),
        "figures/latency.svg": figures.latency(rows),
        "figures/host.svg": figures.comparison(summary),
        "figures/size.svg": figures.comparison(summary, sizes=True),
        "figures/runs.svg": figures.distribution(rows, summary),
        "figures/ram.svg": figures.memory(summary),
        "figures/circuit.svg": figures.slots(profile),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail on stale output without writing")
    args = parser.parse_args()
    for name, content in outputs().items():
        path = ROOT / name
        if args.check:
            if not path.is_file() or path.read_text() != content:
                raise SystemExit(f"Stale {name}. Run python3 scripts/render.py")
        else:
            path.write_text(content)
    print("Checked archive hashes, sample selection, medians and seven figures.")


if __name__ == "__main__":
    main()
