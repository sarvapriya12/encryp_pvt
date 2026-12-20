"""Scan the public repositories fetched by fetch_real_repos.sh and report.

    python -I tools/real_repo_report.py <encrypp-inv binary> <repos dir> <output dir>

Prints a line per repository, the scores against the two repositories that ship
an answer key (OWASP Benchmark, CryptoAPI-Bench) and which algorithms of the
family tests turned up in real code. The repositories are only read.

Standard library only.
"""

import collections
import csv
import glob
import json
import os
import re
import subprocess
import sys
import time
import zipfile
import xml.etree.ElementTree as ET

WEAK = {"weak", "broken", "deprecated", "non-cryptographic"}
# the CryptoAPI-Bench categories about the choice of algorithm or parameter
ALGORITHM_CHOICE = {"brokencrypto", "brokenhash", "ecbcrypto", "insecureasymmetriccrypto",
                    "pbeiteration", "untrustedprng"}


def scan(exe, repos, out):
    results = {}
    print("%-22s %5s %8s %9s %9s %9s" % ("repository", "exit", "seconds", "resolved", "ambiguous", "unknown"))
    for name in sorted(os.listdir(repos)):
        repo = os.path.join(repos, name)
        if not os.path.isdir(os.path.join(repo, ".git")):
            continue
        dst = os.path.join(out, name + ".json")
        start = time.time()
        with open(dst, "wb") as f:
            p = subprocess.run([exe, "scan", repo, "--format", "json", "--rel-to", repo],
                               stdout=f, stderr=subprocess.PIPE, timeout=900, cwd=out)
        if p.returncode not in (0, 1):
            print("%-22s FAILED exit %s: %s" % (name, p.returncode, p.stderr.decode("utf-8", "replace")[:200]))
            continue
        with open(dst, encoding="utf-8") as f:
            results[name] = json.load(f)["findings"]
        n = collections.Counter(x["status"] for x in results[name])
        print("%-22s %5d %8.1f %9d %9d %9d" % (name, p.returncode, time.time() - start,
                                             n["resolved"], n["ambiguous"], n["unknown"]))
    return results


def rates(counts):
    tp, fn, fp, tn = (counts[k] for k in ("TP", "FN", "FP", "TN"))
    return "TP %3d  FN %3d  FP %3d  TN %3d  found %3.0f%%  false alarms %3.0f%%" % (
        tp, fn, fp, tn, 100 * tp / max(tp + fn, 1), 100 * fp / max(fp + tn, 1))


def outcome(real, hit):
    if real:
        return "TP" if hit else "FN"
    return "FP" if hit else "TN"


def owasp(repo, findings):
    """A test case is one file; a hit is a resolved weak finding of the category."""
    by = collections.defaultdict(list)
    for f in findings:
        m = re.search(r"(BenchmarkTest\d{5})\.java$", f["file"])
        if m:
            by[m.group(1)].append(f)
    with open(os.path.join(repo, "expectedresults-1.2.csv"), encoding="utf-8") as f:
        truth = [r[:3] for r in csv.reader(f) if r and not r[0].startswith("#")]
    print("\nOWASP Benchmark 1.2 (crypto categories)")
    for category, role in (("crypto", "encrypt"), ("hash", "hash"), ("weakrand", "rng")):
        counts, ambiguous = collections.Counter(), 0
        for name, cat, real in truth:
            if cat != category:
                continue
            fs = [f for f in by.get(name, []) if f.get("role") == role]
            hit = any(f["status"] == "resolved" and WEAK & set(f.get("flags", [])) for f in fs)
            key = outcome(real == "true", hit)
            counts[key] += 1
            if key == "FN" and any(f["status"] == "ambiguous" for f in fs):
                ambiguous += 1
        print("  %-9s %s%s" % (category, rates(counts),
                               "  (%d of the missed are ambiguous)" % ambiguous if ambiguous else ""))


def sheet_labels(path):
    """(case files, "vulnerability exists") from the benchmark's spreadsheet."""
    ns = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
    z = zipfile.ZipFile(path)
    shared = ["".join(t.text or "" for t in si.iter(ns + "t"))
              for si in ET.fromstring(z.read("xl/sharedStrings.xml"))]
    labels = []
    for row in ET.fromstring(z.read("xl/worksheets/sheet1.xml")).iter(ns + "row"):
        cells = {}
        for c in row.iter(ns + "c"):
            v = c.find(ns + "v")
            if v is not None:
                column = re.sub(r"\d", "", c.get("r"))
                cells[column] = shared[int(v.text)] if c.get("t") == "s" else v.text
        # a cell may name several files: the case and the classes it calls
        names = cells.get("B", "").split()
        if names and names[0] != "Files" and cells.get("D") in ("0", "1"):
            names = [n if n.endswith(".java") else n + ".java" for n in names]
            labels.append((names, cells["D"] == "1"))
    return labels


def cryptoapi(repo, findings):
    files = {}
    for d, _, names in os.walk(os.path.join(repo, "src")):
        for n in names:
            files[n] = os.path.relpath(os.path.join(d, n), repo).replace("\\", "/")
    by = collections.defaultdict(list)
    for f in findings:
        by[f["file"]].append(f)
    labels = sheet_labels(os.path.join(repo, "CryptoAPI-Bench_details.xlsx"))
    table = collections.defaultdict(collections.Counter)
    variants = collections.defaultdict(collections.Counter)
    absent = 0
    for names, real in labels:
        present = [files[n] for n in names if n in files]
        if not present:
            absent += 1
            continue
        category = present[0].split("/")[-2]
        # plain http is reported as protection that is missing, not as a weak choice
        wanted = WEAK | {"insecure-config"} | ({"missing-crypto"} if category == "http" else set())
        hit = any(f["status"] == "resolved" and
                  (f.get("mode") == "ECB" or wanted & set(f.get("flags", [])))
                  for path in present for f in by.get(path, []))
        key = outcome(real, hit)
        table[category][key] += 1
        if category in ALGORITHM_CHOICE and real:
            m = re.search("BB|ABICross|ABI|ABSCase|ABS|ABPS|ABFS|ABHC|ABMC", names[0])
            variants[m.group(0) if m else "other"][key] += 1
    print("\nCryptoAPI-Bench (%d labelled cases, %d not on disk)" % (len(labels), absent))
    for category in sorted(table):
        print("  %-28s %s" % (category, rates(table[category])))
    print("  weak-algorithm categories, vulnerable cases by shape (BB is the direct call):")
    for v in sorted(variants):
        c = variants[v]
        print("    %-10s found %2d of %2d" % (v, c["TP"], c["TP"] + c["FN"]))


def coverage(project, results):
    families = collections.defaultdict(set)
    for p in glob.glob(os.path.join(project, "tests/core/testdata/families/*/*")):
        with open(p, encoding="utf-8") as f:
            for m in re.finditer(r"(?:want|gap): (\S+)", f.read()):
                families[os.path.basename(os.path.dirname(p))].add(m.group(1))

    def norm(s):
        return s.lower().replace("_", "-").replace(" ", "-")

    seen = set()
    for findings in results.values():
        for f in findings:
            if f["status"] != "resolved" or f.get("evidence") == "mentioned":
                continue
            a, m, p, bits, h = (f.get(k, "") for k in ("algorithm", "mode", "padding", "key_bits", "hash"))
            keys = [a, m, p]
            if m:
                keys.append(a + "-" + m)
            if bits:
                keys.append("%s-%s" % (a, bits))
            if h:
                keys += [a + "-" + h, a + "-HMAC-" + h]
            seen.update(norm(k) for k in keys if k)
    print("\nAlgorithms of the family tests that were reported somewhere in these repositories")
    total = found = 0
    for name in sorted(families):
        missing = sorted(x for x in families[name] if norm(x) not in seen)
        total += len(families[name])
        found += len(families[name]) - len(missing)
        print("  %-16s %3d of %3d   not seen: %s" % (
            name, len(families[name]) - len(missing), len(families[name]), ", ".join(missing) or "-"))
    print("  total %d of %d" % (found, total))


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    exe, repos, out = (os.path.abspath(a) for a in sys.argv[1:])
    os.makedirs(out, exist_ok=True)
    results = scan(exe, repos, out)
    if "owasp-benchmark-java" in results:
        owasp(os.path.join(repos, "owasp-benchmark-java"), results["owasp-benchmark-java"])
    if "cryptoapi-bench" in results:
        cryptoapi(os.path.join(repos, "cryptoapi-bench"), results["cryptoapi-bench"])
    coverage(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), results)


if __name__ == "__main__":
    main()
