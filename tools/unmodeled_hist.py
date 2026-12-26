"""Print the 30 most frequent unmodeled symbols from an encrypp-inv JSON report.

    python -I tools/unmodeled_hist.py <report.json>

Standard library only.
"""

import collections
import json
import sys


def main():
    if len(sys.argv) != 2 or sys.argv[1] in ("-h", "--help"):
        sys.exit(__doc__.strip())
    path = sys.argv[1]
    if path == "-":
        doc = json.load(sys.stdin)
    else:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)

    counts = collections.Counter()
    for lead in doc.get("leads", []) or []:
        if lead.get("kind") != "unmodeled-call":
            continue
        sym = lead.get("symbol", "")
        if not sym:
            continue
        counts[sym] += lead.get("count", 1) or 1

    items = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:30]
    for sym, count in items:
        print(f"{count:6d}  {sym}")


if __name__ == "__main__":
    main()
