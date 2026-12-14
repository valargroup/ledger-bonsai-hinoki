"""Deterministic SVG charts. Scale every bar from zero and label values directly."""
from html import escape
from statistics import mean

from evidence import CASES

INK = "#142d41"
MUTED = "#496175"
TEAL = "#00796b"
BLUE = "#3e59a8"
GOLD = "#b96120"
PALE = "#e7eff3"
LABELS = {"A": "A   Stable hash", "B": "B   Blinded link"}


class Chart:
    def __init__(self, title, subtitle, height):
        self.elements = [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 {height}" width="960" height="{height}" role="img" aria-labelledby="title desc">',
            f'<title id="title">{escape(title)}</title><desc id="desc">{escape(subtitle)}</desc>',
            '<rect width="100%" height="100%" rx="14" fill="#f7fafb"/>',
            '<g font-family="Arial, Helvetica, sans-serif">',
        ]
        self.text(32, 42, title, 26, bold=True)
        self.text(32, 70, subtitle, 17, MUTED)

    def rect(self, x, y, w, h, color):
        self.elements.append(f'<rect x="{x:.2f}" y="{y:.2f}" width="{w:.2f}" height="{h}" fill="{color}"/>')

    def text(self, x, y, value, size=17, color=INK, anchor="start", bold=False):
        weight = 700 if bold else 400
        self.elements.append(f'<text x="{x:.2f}" y="{y:.2f}" fill="{color}" font-size="{size}" '
                             f'font-weight="{weight}" text-anchor="{anchor}">{escape(str(value))}</text>')

    def bar(self, y, label, ratio, value, color):
        self.text(32, y + 6, label)
        self.rect(248, y - 9, 490, 18, PALE)
        self.rect(248, y - 9, 490 * ratio, 18, color)
        self.text(924, y + 6, value, 18, color, "end", True)

    def finish(self):
        return "\n".join(self.elements + ["</g>", "</svg>", ""])


def flow():
    chart = Chart("What crosses each boundary?", "Mode B   /   The Nano signs. The Mac proves. The verifier checks the public statement.", 273)
    boxes = [
        ("01   Nano S Plus", TEAL, ["Synthetic secret stays here", "Signs the digest", "Streams 7,812 bytes"]),
        ("02   Mac", BLUE, ["Sees public key, blind, signature", "Checks signature natively", "Builds the Hinoki proof"]),
        ("03   Verifier", INK, ["Receives digest, link, proof", "Uses fixed circuit key", "Checks signature in proof"]),
    ]
    for i, (title, color, lines) in enumerate(boxes):
        x = 32 + 310 * i
        chart.rect(x, 100, 273, 143, "#ffffff")
        chart.rect(x, 100, 273, 5, color)
        chart.text(x + 14, 137, title, 20, color, bold=True)
        for j, line in enumerate(lines):
            chart.text(x + 14, 167 + 26 * j, line, 16)
        if i < 2:
            chart.text(x + 291, 180, "→", 24, MUTED, "middle")
    return chart.finish()


def latency(physical):
    chart = Chart("Signing takes most of the time", "Mean time per transaction in seconds   /   10 physical runs per mode, after setup and warm-up", 336)
    labels = ["Sign + exchange", "Prove", "Verify", "Other host work"]
    colors = [TEAL, BLUE, GOLD, MUTED]
    for j, (label, color) in enumerate(zip(labels, colors)):
        chart.rect(35 + 227 * j, 102, 12, 12, color)
        chart.text(56 + 227 * j, 114, label, 16)
    for i, case in enumerate(CASES):
        rows = [r for r in physical if r["case"] == case and r["phase"] == "timed"]
        total, *parts = [mean(int(r[k]) for r in rows) / 1e9 for k in
                         ("end_to_end_ns", "signing_stream_ns", "prove_ns", "verify_ns")]
        parts.append(total - sum(parts))
        x, y = 188, 145 + i * 93
        chart.text(32, y + 22, LABELS[case], bold=True)
        for value, color in zip(parts, colors):
            w = value * 46
            chart.rect(x, y, w, 34, color)
            x += w
        chart.text(924, y + 23, f"{total:.3f} s", 20, INK, "end", True)
        chart.text(188, y + 59, "     +     ".join(f"{v:.3f} s" for v in parts), 16, MUTED)
    return chart.finish()


def comparison(summary, sizes=False):
    if sizes:
        chart = Chart("Serialized proof size", "Median bytes   /   Excludes the public header and the signature sent to the Mac", 302)
        groups = [("proof_bytes", "Proof", 90000)]
    else:
        chart = Chart("What does the signature check add?", "Median Mac time in milliseconds   /   Shared scale, 10 timed runs for each bar", 508)
        groups = [("prove_ns", "Prove", 1400), ("verify_ns", "Verify", 1400)]
    for i, (field, name, limit) in enumerate(groups):
        for j, case in enumerate(CASES):
            for k, (key, label, color) in enumerate([("full", "Bonsai", BLUE), ("control", "Link only", TEAL)]):
                value = summary[case][key][field]["median"]
                if not sizes:
                    value /= 1e6
                text = f"{value:,.0f} B" if sizes else f"{value:,.1f} ms"
                chart.bar(113 + i * 208 + j * 96 + k * 39, f"{case}   {name} / {label}", value / limit, text, color)
    return chart.finish()


def distribution(physical, summary):
    chart = Chart("Every timed transaction", "Measured wall time in seconds   /   Dots are individual runs. Vertical lines mark medians.", 309)
    def coordinate(seconds):
        return 210 + (seconds - 12.4) * 336

    for tick in [12.5, 13, 13.5, 14, 14.5]:
        x = coordinate(tick)
        chart.rect(x, 97, 1, 154, "#d0dee5")
        chart.text(x, 282, f"{tick:.1f}", 16, MUTED, "middle")
    for i, (case, color) in enumerate(zip(CASES, [TEAL, BLUE])):
        y = 131 + i * 86
        chart.text(32, y, LABELS[case], bold=True)
        mid = summary[case]["full"]["end_to_end_ns"]["median"] / 1e9
        chart.text(32, y + 23, f"{mid:.3f} s", 17, color)
        chart.rect(coordinate(mid) - 1, y - 30, 2, 60, INK)
        values = sorted(int(r["end_to_end_ns"]) / 1e9 for r in physical
                        if r["case"] == case and r["phase"] == "timed")
        points = []
        for v in values:
            x = coordinate(v)
            offset = next(k for k in (0, -15, 15, -30, 30, -45, 45)
                          if all(abs(x - a) >= 15 or k != b for a, b in points))
            points.append((x, offset))
            chart.elements.append(f'<circle cx="{x:.2f}" cy="{y + offset}" r="7" fill="{color}" '
                                  f'stroke="white" stroke-width="1"><title>{case} {v:.6f} s</title></circle>')
    return chart.finish()


def memory(summary):
    m = summary["B"]["memory_sample"]
    groups = [("Globals incl. heap", "bss_bytes", BLUE), ("Signing stack", "peak_stack", TEAL),
              ("Headroom", "headroom", MUTED)]
    total = sum(m[key] for _, key, _ in groups)
    chart = Chart("Nano S Plus memory", f"Both modes   /   {m['peak_ram']:,} of {total:,} bytes used at the observed signing peak", 228)
    x = 32
    for i, (label, key, color) in enumerate(groups):
        width = m[key] * 896 / total
        chart.rect(x, 98, width, 36, color)
        x += width
        chart.text(32 + i * 310, 170, label, 17, color, bold=True)
        chart.text(32 + i * 310, 199, f"{m[key]:,} bytes", 20)
    return chart.finish()


def slots(profile):
    chart = Chart("Fitting the circuit into Hinoki", "Binary slots   /   The initial A circuit exceeded its masking budget. Both routed circuits fit.", 254)
    for i, (label, count, color) in enumerate([
        ("A   Initial attempt", profile["initial_A_slots"], MUTED),
        ("A   Routed chains", profile["binary_slots"]["A"], TEAL),
        ("B   Routed chains", profile["binary_slots"]["B"], BLUE),
    ]):
        chart.bar(114 + 50 * i, label, count / 20e6, f"{count:,}", color)
    return chart.finish()
