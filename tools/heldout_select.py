"""Deterministic, scanner-independent file sampling for held-out product review.

This tool reads tracked file names and text only. It never imports or executes
repository code. Labels must be made independently and frozen before scanning.
"""
import argparse
import hashlib
import json
import random
import subprocess
from pathlib import Path

VOCAB = (
    "aes", "argon2", "auth", "bcrypt", "cert", "cipher", "crypto",
    "decrypt", "dh", "ecdsa", "ecdh", "ed25519", "encrypt", "fernet",
    "hash", "hmac", "https", "jwt", "key", "login", "nonce", "oauth",
    "otp", "password", "pbkdf", "private", "random", "rsa", "secret",
    "session", "sha", "sign", "ssh", "tls", "token", "verify", "x25519",
)
CONFIG_EXT = {".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".xml", ".properties", ".env", ".hcl", ".tf"}
SOURCE_EXT = {".go", ".java", ".kt", ".py", ".ts", ".tsx", ".js", ".jsx", ".rs", ".c", ".cc", ".cpp", ".cs", ".sh", ".bat", ".cmd", ".vue", ".svelte"}
SEED = 20261211


def git(repo: Path, *args: str) -> bytes:
    return subprocess.check_output(["git", "-C", str(repo), *args])


def category(path: str) -> str:
    ext = Path(path).suffix.lower()
    if ext in CONFIG_EXT or Path(path).name.lower() in {"dockerfile", "makefile", "pom.xml", "go.mod", "package.json"}:
        return "config"
    if ext in SOURCE_EXT:
        return "source"
    return "other"


def score(path: str) -> int:
    # Tracked paths are scanner-independent metadata. Filename selection
    # cannot be influenced by scanner findings or by unreviewed code content.
    text = path.lower()
    return sum(text.count(term) for term in VOCAB)


def select(repo: Path, extra_blocks: int) -> dict:
    sha = git(repo, "rev-parse", "HEAD").decode().strip()
    paths = sorted(p.decode("utf-8", "surrogateescape") for p in git(repo, "ls-files", "-z").split(b"\0") if p)
    scored = [(score(p), p) for p in paths if category(p) in {"source", "config"}]
    scored.sort(key=lambda pair: (-pair[0], pair[1]))
    picked = []
    for kind, quota in (("source", 35), ("config", 15)):
        picked += [p for n, p in scored if n > 0 and category(p) == kind][:quota]
    for n, p in scored:
        if len(picked) >= 50:
            break
        if n > 0 and p not in picked:
            picked.append(p)
    remaining = [p for p in paths if p not in picked]
    rng = random.Random(SEED)
    rng.shuffle(remaining)
    sampled = remaining[:25]
    extra_candidates = [p for n, p in scored if n > 0 and p not in picked and p not in sampled][:25 * extra_blocks]
    picked += extra_candidates
    return {
        "repository": repo.name, "commit": sha, "seed": SEED,
        "vocabulary_sha256": hashlib.sha256("\n".join(VOCAB).encode()).hexdigest(),
        "candidate_files": picked, "random_files": sampled,
        "extra_blocks": extra_blocks, "total_tracked": len(paths),
        "label_status": "unlabeled",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", type=Path)
    parser.add_argument("--extra-blocks", type=int, default=0)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--knowledge-lock", type=Path, required=True)
    args = parser.parse_args()
    if args.extra_blocks < 0:
        parser.error("--extra-blocks must be nonnegative")
    manifest = select(args.repository.resolve(), args.extra_blocks)
    manifest["knowledge_lock_sha256"] = hashlib.sha256(args.knowledge_lock.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
