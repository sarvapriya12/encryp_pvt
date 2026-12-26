"""Freeze two independently reviewed JSONL operation labels for a product.

Reviewers must label the same selected files without using scanner output.
Disagreements are resolved in a separate adjudicated JSONL file. This tool
verifies both passes and the adjudication, then records a content digest.
"""
import argparse
import hashlib
import json
from pathlib import Path

from heldout_score import label_map


def canonical(labels):
    rows = []
    for (file, line), row in sorted(labels.items()):
        rows.append({
            "file": file, "line": line,
            "algorithms": sorted(row["algorithms"]),
            "allowed_algorithms": sorted(row["allowed_algorithms"]),
            "kind": row["kind"], "status": row["status"],
            "triage": row["triage"], "severity": row["severity"],
        })
    return rows


def freeze(selection_path, first_path, second_path, adjudicated_path, output_path):
    selection = json.loads(selection_path.read_text(encoding="utf-8"))
    if selection.get("label_status") == "frozen":
        raise ValueError("selection is already frozen")
    first, second, final = (label_map(path) for path in (first_path, second_path, adjudicated_path))
    selected = set(selection["candidate_files"] + selection["random_files"])
    if not final or any(file not in selected for file, _ in final):
        raise ValueError("adjudicated labels must belong to the selected files")
    if first.keys() != second.keys() or first.keys() != final.keys():
        raise ValueError("both reviews and adjudication must cover the same operation anchors")
    if sum(row["triage"] == "review" for row in final.values()) < 30:
        raise ValueError("fewer than 30 useful operations; extend the fixed sample")
    rows = canonical(final)
    payload = "".join(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n" for row in rows)
    digest = hashlib.sha256(payload.encode()).hexdigest()
    output_path.write_text(payload, encoding="utf-8")
    selection["label_status"] = "frozen"
    selection["label_sha256"] = digest
    selection["review_passes"] = 2
    selection["disagreements"] = sum(first[key] != second[key] for key in first)
    selection_path.write_text(json.dumps(selection, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("selection", type=Path)
    parser.add_argument("first_review", type=Path)
    parser.add_argument("second_review", type=Path)
    parser.add_argument("adjudicated", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(freeze(args.selection, args.first_review, args.second_review, args.adjudicated, args.output))


if __name__ == "__main__":
    main()
