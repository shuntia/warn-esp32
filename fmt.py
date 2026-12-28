"""Turn a raw `idf.py monitor` capture into a tidy CSV.

    python3 fmt.py bench_refined_raw.log > bench_refined.csv

Takes the monitor log as-is -- boot banner, ANSI colour, CRLF and all -- and
emits one row per benchmark iteration:

    event_id,encode_us,decode_us,packet_len

t0/t1/t2 are absolute esp_timer microseconds, so the durations are the
differences; packet_len comes straight from the device. Fails loudly if the
capture is short or has gaps, since a truncated serial log otherwise looks
exactly like a successful shorter run.
"""

import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*m")
ROW = re.compile(r"warn_sender:\s*(\d+(?:\s*,\s*\d+)+)\s*$")


def main(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        text = ANSI.sub("", f.read()).replace("\r", "")

    rows = []
    for line in text.splitlines():
        m = ROW.search(line.strip())
        if m:
            rows.append([int(v) for v in m.group(1).split(",")])

    if not rows:
        sys.exit(f"{path}: no benchmark rows found")

    widths = {len(r) for r in rows}
    if widths != {5}:
        sys.exit(f"{path}: expected 5 columns per row, saw {sorted(widths)}")

    ids = [r[0] for r in rows]
    if ids != list(range(len(ids))):
        missing = sorted(set(range(max(ids) + 1)) - set(ids))
        sys.exit(
            f"{path}: event ids are not contiguous; {len(missing)} missing, e.g. {missing[:8]}"
        )

    print("event_id,encode_us,decode_us,packet_len")
    for event_id, t0, t1, t2, packet_len in rows:
        print(f"{event_id},{t1 - t0},{t2 - t1},{packet_len}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "bench_refined_raw.log")
