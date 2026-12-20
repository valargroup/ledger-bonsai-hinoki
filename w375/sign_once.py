"""Time fresh synthetic keys over USB. Only verified signatures count."""
import json
import sys
from pathlib import Path
from time import monotonic

import sign
import verify


class TimedNano:
    def __init__(self):
        self.device = sign.HidTransport()
        self.times = {}

    def exchange(self, request):
        instruction = request[1]
        before = monotonic()
        reply, status = self.device.exchange(request)
        after = monotonic()
        if instruction == 0x40:
            self.times["start"] = before
        if instruction == 0x42:
            self.times["tree"] = after
            self.times["setup_peak"] = int.from_bytes(reply[-4:], "big")
        if instruction == 0x43:
            self.times.update(review=before, approved=after)
        if instruction == 0x47:
            self.times.update(search=before, index=after)
        if instruction == 0x44 and request[2] == 0:
            self.times["path"] = after
        if instruction == 0x45 and reply:
            self.times["last"] = after
        if instruction == 0x46:
            self.times["sign_peak"] = int.from_bytes(reply, "big")
        return reply, status


def measure(nano, run):
    print("Starting run", run)
    nano.times.clear()
    public, tree, stack = sign.setup(nano)
    ready = monotonic()
    setup_duration = ready - nano.times["start"]
    print("Verified setup in seconds", setup_duration)
    with (folder / "setups.jsonl").open("a") as log:
        print(json.dumps(dict(run=run, seconds=setup_duration)), file=log)
    signature = sign.sign(nano, tree, stack)
    record = public + sign.FIXTURE_DIGEST + signature
    verify.verify_and_pack(record)
    times = nano.times
    result = dict(
        run=run,
        setup_usb=times["tree"] - times["start"],
        setup_total=ready - times["start"],
        review=times["approved"] - times["review"],
        search=times["index"] - times["search"],
        signing=times["last"] - times["search"],
        path=times["path"] - times["index"],
        signature_stream=times["last"] - times["path"],
        after_index=times["last"] - times["index"],
        signing_with_review=times["last"] - times["review"],
        setup_stack=times["setup_peak"],
        signing_stack=times["sign_peak"],
        signature_bytes=len(signature),
        verified=True,
    )
    with (folder / f"test-{run}.bin").open("xb") as output:
        output.write(record)
    with (folder / "times.jsonl").open("a") as output:
        print(json.dumps(result), file=output)
    print(json.dumps(result))


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=False)
    measure(TimedNano(), 1)
