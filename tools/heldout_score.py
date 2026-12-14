"""Score frozen held-out operation labels against whole-repository scan JSON.

Labels are JSONL objects with file, line, kind, status, algorithms (IDs, possibly
empty), allowed_algorithms (optional), triage (review/background), and severity.
One semantic operation occupies one file:line. Unknown algorithms use [].
"""
import argparse
import hashlib
import json
from pathlib import Path


def band(value):
    return "high" if value in {"high", "critical"} else "medium" if value == "medium" else "low"


def ratio(num, den):
    return None if den == 0 else round(num / den, 6)


def semantic_status(statuses):
    for status in ("unknown", "ambiguous", "resolved"):
        if status in statuses:
            return status
    return "unknown"


def operations(rows):
    grouped = {}
    for row in rows:
        key = (row["file"], row["line"])
        entry = grouped.setdefault(key, {"algorithms": set(), "allowed_algorithms": set(), "kinds": set(), "statuses": set(), "triage": None, "severity": None})
        if row.get("algorithm"):
            entry["algorithms"].add(row["algorithm"])
        entry["allowed_algorithms"].update(row.get("allowed_algorithms", []))
        entry["kinds"].add(row.get("kind", "crypto-operation"))
        entry["statuses"].add(row.get("status", "unknown"))
        if row.get("triage") == "review":
            entry["triage"] = "review"
        elif entry["triage"] is None:
            entry["triage"] = "background"
        if entry["severity"] is None or {"low": 0, "medium": 1, "high": 2}[band(row.get("severity"))] > {"low": 0, "medium": 1, "high": 2}[band(entry["severity"])]:
            entry["severity"] = row.get("severity", "info")
    return grouped


def label_map(path):
    labels = {}
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            continue
        row = json.loads(raw)
        key = (row["file"], row["line"])
        if key in labels:
            raise ValueError(f"{path}:{number}: duplicate operation anchor {key}")
        if row["triage"] not in {"review", "background"} or row["severity"] not in {"info", "low", "medium", "high", "critical"} or row.get("kind") not in {"crypto-operation", "security-control"} or row.get("status") not in {"resolved", "ambiguous", "unknown"}:
            raise ValueError(f"{path}:{number}: invalid kind, status, triage or severity")
        row["algorithms"] = set(row.get("algorithms", []))
        row["allowed_algorithms"] = set(row.get("allowed_algorithms", []))
        labels[key] = row
    return labels


def quantum(names):
    markers = ("rsa", "dsa", "ecdsa", "eddsa", "ed25519", "ed448", "ecdh", "x25519", "x448", "diffie-hellman", "dh-")
    return {name for name in names if any(marker in name.lower() for marker in markers)}


def score_product(selection_path, labels_path, scan_path):
    selection = json.loads(selection_path.read_text(encoding="utf-8"))
    if selection.get("label_status") != "frozen":
        raise ValueError(f"{selection_path}: labels must be frozen before scoring")
    selected = set(selection["candidate_files"] + selection["random_files"])
    labels = label_map(labels_path)
    if selection.get("review_passes") != 2 or not selection.get("label_sha256"):
        raise ValueError("frozen labels need two review passes and a recorded digest")
    canonical = "".join(json.dumps({
        "file": file, "line": line,
        "algorithms": sorted(row["algorithms"]),
        "allowed_algorithms": sorted(row["allowed_algorithms"]),
        "kind": row["kind"], "status": row["status"],
        "triage": row["triage"], "severity": row["severity"],
    }, sort_keys=True, separators=(",", ":")) + "\n" for (file, line), row in sorted(labels.items()))
    if hashlib.sha256(canonical.encode()).hexdigest() != selection["label_sha256"]:
        raise ValueError("frozen labels changed after review")
    if any(file not in selected for file, _ in labels):
        raise ValueError("labels contain an unselected file")
    useful_count = sum(row["triage"] == "review" for row in labels.values())
    if useful_count < 30:
        raise ValueError(f"{selection['repository']}: only {useful_count} useful operations; extend the fixed sample")
    doc = json.loads(scan_path.read_text(encoding="utf-8"))
    if doc["schema"] != "encryp-inv/findings/v1":
        raise ValueError("held-out scoring requires findings schema v1")
    reports = operations(row for row in doc["findings"] if row["file"] in selected)
    tp = fp = fn = inv_tp = triage_ok = severity_ok = quantum_ok = quantum_total = 0
    def exact_match(report, label):
        return bool(report) and report["algorithms"] == label["algorithms"] and report["allowed_algorithms"] == label["allowed_algorithms"] and report["kinds"] == {label["kind"]} and semantic_status(report["statuses"]) == label["status"]
    for key, label in labels.items():
        report = reports.get(key)
        exact = exact_match(report, label)
        if exact:
            inv_tp += 1
            triage_ok += report["triage"] == label["triage"]
            if label["triage"] == "review" and report["triage"] == "review":
                severity_ok += band(report["severity"]) == band(label["severity"])
            if quantum(label["algorithms"] | label["allowed_algorithms"]):
                quantum_total += 1
                quantum_ok += quantum(report["algorithms"] | report["allowed_algorithms"]) == quantum(label["algorithms"] | label["allowed_algorithms"])
        elif quantum(label["algorithms"] | label["allowed_algorithms"]):
            quantum_total += 1
        if label["triage"] == "review":
            if exact and report["triage"] == "review":
                tp += 1
            else:
                fn += 1
    for key, report in reports.items():
        if report["triage"] == "review" and not (key in labels and labels[key]["triage"] == "review" and exact_match(report, labels[key])):
            fp += 1
    gaps = [gap for gap in doc.get("coverage_gaps", []) if gap["file"] in selected]
    seen = {record["file"] for record in doc.get("coverage_files", [])}
    missing_files = selected - seen if "coverage_files" in doc else set()
    return {
        "product": selection["repository"], "commit": selection["commit"],
        "selected_files": len(selected), "useful_labels": useful_count,
        "tp": tp, "fp": fp, "fn": fn,
        "useful_precision": ratio(tp, tp + fp), "useful_recall": ratio(tp, tp + fn),
        "triage_accuracy": ratio(triage_ok, inv_tp),
        "severity_band_accuracy": ratio(severity_ok, tp), "severity_correct": severity_ok, "severity_total": tp,
        "quantum_algorithm_accuracy": ratio(quantum_ok, quantum_total),
        "full_inventory_recall": ratio(inv_tp, len(labels)),
        "coverage_gaps": len(gaps) + len(missing_files), "unsupported_files_in_sample": sum(g["reason"] in {"no-reader", "unclassified"} for g in gaps) + len(missing_files),
        "selected_files_not_seen": sorted(missing_files),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--product", nargs=3, action="append", required=True, metavar=("SELECTION", "LABELS", "SCAN"), help="one frozen product selection, labels and whole-repository scan")
    args = p.parse_args()
    products = []
    for triple in args.product:
        products.append(score_product(*(Path(x) for x in triple)))
    tp = sum(x["tp"] for x in products)
    fp = sum(x["fp"] for x in products)
    fn = sum(x["fn"] for x in products)
    # Severity is micro-averaged over correctly found useful operations.
    # Product reports retain the detailed agreement rates and denominators.
    severity = ratio(sum(x["severity_correct"] for x in products), sum(x["severity_total"] for x in products))
    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    gate = len(products) == 4 and precision is not None and recall is not None and severity is not None and precision >= .8 and recall >= .8 and severity >= .8 and all(x["useful_precision"] is not None and x["useful_recall"] is not None and x["useful_precision"] >= .7 and x["useful_recall"] >= .7 for x in products)
    print(json.dumps({"release_gate": "met" if gate else "unmet", "useful_precision": precision, "useful_recall": recall, "severity_band_accuracy": severity, "products": products}, indent=2))


if __name__ == "__main__":
    main()
