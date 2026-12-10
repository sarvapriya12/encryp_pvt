"""Shared model for the stage 06 bindings generator (scratch tool, not shipped)."""
import re

ACC = "2026-12-09"
REVIEW = "2027-06-01"

# source key -> (title, url, verify)
SOURCES = {}


def S(key, title, url, verify=False):
    SOURCES[key] = (title, url, verify)
    return key


def slug(s):
    return re.sub(r"[^A-Za-z0-9]+", "-", s).strip("-")


def bid(lang, lib, sym):
    ss, ls = slug(sym), slug(lib)
    if ss.startswith(ls):
        return f"{lang}-{ss}"
    return f"{lang}-{ls}-{ss}"


class Binding:
    def __init__(self, lang, lib, sym, role, ent=None, ef=None, params=None,
                 pos=None, exp=None, notes="", srcs=(), also=(), toplevel=False,
                 neg=None, more=()):
        assert (ent is None) != (ef is None), (lib, sym)
        self.lang, self.lib, self.sym, self.role = lang, lib, sym, role
        self.ent, self.ef = ent, ef
        self.params = params or []
        self.pos = pos
        self.exp = exp if exp is not None else ent
        assert self.exp, (lib, sym)
        self.notes = notes
        self.srcs = list(srcs)
        assert self.srcs, (lib, sym)
        self.also = list(also)  # extra (lib, sym, entity) hits caused by this line
        self.toplevel = toplevel
        self.neg = neg
        self.more = list(more)  # extra (code, entity) positives, entity '?' = unresolved
        self.id = bid(lang, lib, sym) + ("-unqualified" if sym == "Math.random" else "")

    def to_json(self):
        d = {"id": self.id, "language": self.lang, "library": self.lib,
             "symbol": self.sym, "role": self.role}
        if self.ent:
            d["entity"] = self.ent
        else:
            d["entity_from"] = {"arg": self.ef[0], "parse": self.ef[1]}
        if self.params:
            ps = []
            for p in self.params:
                e = {"arg": p[0], "as": p[1]}
                if len(p) > 2:
                    e["parse"] = p[2]
                ps.append(e)
            d["params"] = ps
        d["tests"] = {
            "positive": [{"code": self.pos, "expect": self.exp}] + [{"code": c, "expect": e} for c, e in self.more if e != "?"],
            "negative": [{"code": self.neg, "expect": "none"}],
        }
        if self.notes:
            d["notes"] = self.notes
        d["sources"] = [{"title": SOURCES[k][0], "url": SOURCES[k][1], "accessed": ACC,
                         **({"verify": True} if SOURCES[k][2] else {})} for k in self.srcs]
        d["review_by"] = REVIEW
        return d


class Group:
    def __init__(self, lang, gid, title, imports, bindings, neg=(), neg_imports=(), forbid=(),
                 lib_note="", lookup_lib=""):
        self.lang, self.id, self.title = lang, gid, title
        self.imports = list(imports)
        self.bindings = list(bindings)
        self.neg = list(neg)  # (code, [(lib, sym, entity)])
        self.neg_imports = list(neg_imports)
        self.forbid = list(forbid)
        self.lookup_lib = lookup_lib
