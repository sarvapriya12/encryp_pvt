import json, os, sys, collections
from common import *
import spec_go, spec_python, spec_java

ROOT = r"D:\Encryp\Encryp"
EXT = {"go": "go.txt", "python": "py.txt", "java": "java.txt"}
LANGS = {"go": spec_go, "python": spec_python, "java": spec_java}


def w(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def dump(path, obj):
    w(path, json.dumps(obj, indent=1, ensure_ascii=False) + "\n")


def uniq(xs):
    seen, out = set(), []
    for x in xs:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def last(sym):
    return sym.replace("/", ".").split(".")[-1]


# ------------------------------------------------------------ fixtures
def go_file(imports, bodies):
    out = ["package fixture", ""]
    if imports:
        out.append("import (")
        out += ["\t" + i for i in imports]
        out.append(")")
        out.append("")
    for n, lines in enumerate(bodies, 1):
        out.append(f"func f{n}() {{")
        out += ["\t" + l for l in lines]
        out.append("}")
        out.append("")
    return "\n".join(out)


def py_file(imports, bodies):
    out = list(imports) + [""]
    for n, lines in enumerate(bodies, 1):
        out.append(f"def f{n}():")
        out += ["    " + l for l in lines]
        out.append("")
    return "\n".join(out)


def java_file(imports, bodies):
    out = ["package fx;", ""] + list(imports) + ["", "public class Fixture {", '    static final String MODE = "CBC";', ""]
    for n, lines in enumerate(bodies, 1):
        out.append(f"    void f{n}() throws Exception {{")
        out += ["        " + l for l in lines]
        out.append("    }")
        out.append("")
    out.append("}")
    return "\n".join(out)


def render(lang, imports, bodies):
    return {"go": go_file, "python": py_file, "java": java_file}[lang](imports, bodies)


def pos_file(g):
    lang = g.lang
    imports = list(g.imports)
    bodies = []
    for b in g.bindings:
        if b.toplevel:
            path = b.pos.split('"')[1]
            imports.append(f'"{path}"')
            continue
        lines = [b.pos] + [c for c, _ in b.more]
        bodies.append(lines)
    if g.bindings and g.bindings[0].toplevel:
        return render(lang, uniq(imports), [])
    return render(lang, uniq(imports), bodies)


def comment(lang, text):
    return ("# " if lang == "python" else "// ") + text


def neg_file(g):
    lang = g.lang
    imports = uniq(list(g.imports) + list(g.neg_imports))
    bodies = []
    toplevel = g.bindings and g.bindings[0].toplevel
    if lang == "go":
        imports = uniq([i for i in imports] + ['lookalike "example.com/lookalike"'])
    elif lang == "python":
        imports = uniq(imports + ["import lookalike"])
    if toplevel:
        return render(lang, imports, [])
    for code, _ in g.neg:
        if code:
            bodies.append([code])
    for b in g.bindings:
        bodies.append([b.neg])
    first = g.bindings[0]
    nm = last(first.sym)
    first_code = first.pos.splitlines()[0]
    if lang == "go":
        bodies.append([comment(lang, first_code), f"{nm} := 1", f'_ = {json.dumps(first_code)}'])
    elif lang == "python":
        bodies.append([comment(lang, first_code)])
        bodies.append([f"{nm} = 1"])
        bodies.append(["x = " + repr(first_code)])
    else:
        bodies.append([comment(lang, first_code), f"int {nm} = 1;", 'String s = ' + json.dumps(first_code) + ';'])
    return render(lang, imports, bodies)


# ------------------------------------------------------------ main build
bindings_by_lang = {}
manifests = {}
all_groups = {}
for lang, mod in LANGS.items():
    bl = []
    mg = []
    for g in mod.GROUPS:
        for b in g.bindings:
            bl.append(b)
        pf = f"{g.id}.pos.{EXT[lang]}"
        nf = f"{g.id}.neg.{EXT[lang]}"
        base = os.path.join(ROOT, "tests", "core", "testdata", "bindings", lang)
        w(os.path.join(base, pf), pos_file(g))
        w(os.path.join(base, nf), neg_file(g))
        toplevel = bool(g.bindings and g.bindings[0].toplevel)
        pos_hits = []
        for b in g.bindings:
            pos_hits.append(f"{b.id}={b.exp}")
            for c, e in b.more:
                pos_hits.append(f"{b.id}={e}")
            for (lb, sy, en) in b.also:
                pos_hits.append(f"{bid(lang, lb, sy)}={en}")
        neg_hits = []
        for code, hs in g.neg:
            for (lb, sy, en) in hs:
                neg_hits.append(f"{bid(lang, lb, sy)}={en}")
        mg.append({
            "id": g.id, "title": g.title,
            "lookup_library": g.lookup_lib,
            "kinds": ["import"] if toplevel else ["call", "config-key"],
            "bindings": [b.id for b in g.bindings],
            "positive": {"file": pf, "hits": sorted(set(pos_hits))},
            "negative": {"file": nf, "hits": sorted(set(neg_hits)), "forbid_entities": g.forbid},
        })
    ids = [b.id for b in bl]
    dup = [i for i, c in collections.Counter(ids).items() if c > 1]
    assert not dup, dup
    bindings_by_lang[lang] = bl
    manifests[lang] = {"schema": 1, "language": lang, "groups": mg}
    dump(os.path.join(ROOT, "tests", "core", "testdata", "bindings", lang, "manifest.json"), manifests[lang])
    dump(os.path.join(ROOT, "data", "knowledge", "bindings", f"{lang}.json"),
         {"schema_version": 1, "bindings": [b.to_json() for b in bl]})

# ------------------------------------------------------- extra entities
def src(title, url, verify=False):
    d = {"title": title, "url": url, "accessed": ACC}
    if verify:
        d["verify"] = True
    return d


jstd = src("Java Security Standard Algorithm Names (Java SE 21)",
           "https://docs.oracle.com/en/java/javase/21/docs/specs/security/standard-names.html")
extra = [
    {"id": "XChaCha20-Poly1305", "type": "aead", "parent": "ChaCha20-Poly1305", "aliases": ["XChaCha20Poly1305"],
     "quantum": "grover-reduced", "key_bits": [256],
     "notes": "Extended-nonce (24-byte) variant of ChaCha20-Poly1305; a different construction from ChaCha20-Poly1305. Added so a binding can tell chacha20poly1305.NewX from New.",
     "sources": [src("Go package golang.org/x/crypto/chacha20poly1305 (NewX)", "https://pkg.go.dev/golang.org/x/crypto/chacha20poly1305"),
                 src("draft-irtf-cfrg-xchacha: XChaCha20-Poly1305 (Internet-Draft, not read for this entry)",
                     "https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/", True)],
     "review_by": REVIEW},
    {"id": "Fernet", "type": "composite-cipher", "quantum": "grover-reduced",
     "notes": "Symmetric authenticated format: AES-128-CBC with PKCS7 padding plus HMAC-SHA256, per the cryptography documentation.",
     "sources": [src("cryptography: Fernet", "https://cryptography.io/en/latest/fernet/"),
                 src("Fernet specification (repository, not read)", "https://github.com/fernet/spec/blob/master/Spec.md", True)],
     "review_by": REVIEW},
    {"id": "Keccak-512", "type": "hash", "aliases": ["Keccak512"], "quantum": "grover-reduced", "output_bits": 512,
     "notes": "Original Keccak submission with the pre-standard padding. Not SHA3-512: the digests differ for every input. Padding difference not re-read in FIPS 202 text.",
     "sources": [src("Keccak Team: Keccak", "https://keccak.team/keccak.html", True),
                 src("Go package golang.org/x/crypto/sha3 (NewLegacyKeccak512)", "https://pkg.go.dev/golang.org/x/crypto/sha3")],
     "review_by": REVIEW},
]
for n, h in [("1", "SHA1"), ("224", "SHA224"), ("256", "SHA256"), ("384", "SHA384"), ("512", "SHA512")]:
    extra.append({"id": f"PBKDF2-HMAC-SHA-{n}", "type": "kdf", "parent": "PBKDF2", "quantum": "grover-reduced",
                  "names": {"jca": [f"PBKDF2WithHmac{h}"]},
                  "notes": f"JCA SecretKeyFactory name PBKDF2WithHmac{h}: PBKDF2 with HMAC-SHA-{n} as the PRF. The iteration count is a parameter.",
                  "sources": [jstd], "review_by": REVIEW})
dump(os.path.join(ROOT, "data", "knowledge", "entities", "library-bindings-extra.json"),
     {"schema_version": 1, "entities": extra})

# ------------------------------------------------------------ coverage
cov = ["# Binding coverage (stage 06, step 1)", "",
       f"Authored from API documentation; every source below was accessed {ACC}. A source marked `verify` was not read in primary form for this entry (page not fetched, or only the list of names read) and is flagged `verify` in the data.",
       "",
       "Conventions: `library` is the Go import path, the Python distribution or stdlib module, or the Java package. `symbol` is exactly what the stage 05 reader emits (Go `<import path>.<Name>`, Python resolved dotted path, Java qualified class + method). `Library` entities are matched by whole name only. Evidence is not a binding field: a call observation is `called`, an import observation is `mentioned` (the Go import bindings exist for that).", ""]
for lang, bl in bindings_by_lang.items():
    cov += [f"## {lang}", "", f"{len(bl)} bindings.", "", "| Library | Bindings | Symbols (short) | Sources (accessed " + ACC + ") |", "|---|---|---|---|"]
    bylib = collections.OrderedDict()
    for b in bl:
        bylib.setdefault(b.lib, []).append(b)
    for lib, bs in bylib.items():
        syms = ", ".join(sorted({last(b.sym) for b in bs}))
        if len(syms) > 160:
            syms = syms[:157] + "..."
        srcs = []
        for b in bs:
            for k in b.srcs:
                t, u, v = SOURCES[k]
                item = f"{u}{' (verify)' if v else ''}"
                if item not in srcs:
                    srcs.append(item)
        cov.append(f"| {lib} | {len(bs)} | {syms} | " + "<br>".join(srcs) + " |")
    cov.append("")
w(os.path.join(ROOT, "stages", "06-scanner-core", "answers", "bindings", "coverage.md"), "\n".join(cov) + "\n")
print({k: len(v) for k, v in bindings_by_lang.items()})
