import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import heldout_score
import heldout_freeze
import heldout_select


class HeldoutScoreTest(unittest.TestCase):
    def test_candidate_expansion_keeps_random_sample(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            for i in range(120):
                (repo / f"crypto_auth_key_{i:03}.py").write_text("# fixture\n")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture"], check=True)
            first = heldout_select.select(repo, 0)
            extended = heldout_select.select(repo, 1)
            self.assertEqual(first["random_files"], extended["random_files"])
            self.assertEqual(first["candidate_files"], extended["candidate_files"][:50])
            self.assertEqual(len(extended["candidate_files"]), 75)

    def test_exact_composite_and_determinism(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            selection = root / "selection.json"
            labels = root / "labels.jsonl"
            scan = root / "scan.json"
            selection.write_text(json.dumps({"repository": "sample", "commit": "a" * 40, "label_status": "unlabeled", "candidate_files": ["app.py"], "random_files": []}))
            labels.write_text("".join(json.dumps({"file": "app.py", "line": i, "kind": "crypto-operation", "status": "resolved", "algorithms": ["X25519", "Ed25519"] if i == 1 else ["AES"], "triage": "review", "severity": "medium"}) + "\n" for i in range(1, 31)))
            reviewed = root / "reviewed.jsonl"
            heldout_freeze.freeze(selection, labels, labels, labels, reviewed)
            labels = reviewed
            findings = []
            for i in range(1, 31):
                for alg in (["X25519", "Ed25519"] if i == 1 else ["AES"]):
                    findings.append({"file": "app.py", "line": i, "kind": "crypto-operation", "algorithm": alg, "triage": "review", "severity": "medium", "status": "resolved"})
            scan.write_text(json.dumps({"schema": "encryp-inv/findings/v1", "findings": findings}))
            first = heldout_score.score_product(selection, labels, scan)
            second = heldout_score.score_product(selection, labels, scan)
            self.assertEqual(first, second)
            self.assertEqual((first["tp"], first["fp"], first["fn"]), (30, 0, 0))
            self.assertEqual(first["quantum_algorithm_accuracy"], 1)
            findings.pop(0)
            scan.write_text(json.dumps({"schema": "encryp-inv/findings/v1", "findings": findings}))
            changed = heldout_score.score_product(selection, labels, scan)
            self.assertEqual((changed["tp"], changed["fp"], changed["fn"]), (29, 1, 1))
            labels.write_text(labels.read_text() + '\n')
            # Whitespace alone is canonicalized; a real label change is refused.
            rows = labels.read_text().splitlines()
            first_row = json.loads(rows[0])
            first_row["severity"] = "high"
            rows[0] = json.dumps(first_row)
            labels.write_text("\n".join(rows) + "\n")
            with self.assertRaisesRegex(ValueError, "changed after review"):
                heldout_score.score_product(selection, labels, scan)


if __name__ == "__main__":
    unittest.main()
