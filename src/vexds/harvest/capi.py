"""Rank c.api candidates: the call a consumer makes to reach the vulnerable code.

The public callable is usually named in advisory prose ("the full_load method",
"yaml.load"), while the fix commit changes the internal sink. Two rankers,
ported from qcri/vex-ds `tools/enrich/`:

- `propose_baseline` (capi.py): prose symbols + fix-commit functions, scored
  +4 dotted in prose, +3 named in prose, +3 changed by the fix, +1 public.
- `propose` (capi_v2.py): re-ranks the baseline set. Adds the class's
  canonical sinks when their trigger appears (recall), demotes the fix signal
  (it marks the internal sink), penalises private and dunder names, and prefers
  a public `Class.method`.

`reanchor` (reanchor.py) lifts a raw stdlib sink (eval, pickle.loads,
subprocess.*) to the library function the fix changed: a raw sink fires on every
version, so a patch can never bind it to the CVE.

Measured on 38 seeds (issue #7): baseline 23.7% top-1, improved 31.6%; an LLM
judge given resolved signatures reaches 52.6%: `harvest/judge.py`, behind
`vexds seed harvest --judge`, with `ground` (behind `--resolve`) grounding the
candidates in the installed package first.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .fixcommit import Changed

_DOTTED = re.compile(r"\b([a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)+)\b")
_FILE_EXT = {"py", "ts", "js", "gz", "zip", "tar", "yaml", "yml", "json", "txt",
             "md", "html", "htm", "xml", "cfg", "ini", "toml", "so", "c", "cpp",
             "h", "sh", "csv", "pkl", "png", "jpg", "log", "gitignore",
             "svelte", "vue", "jsx", "tsx", "css", "scss", "php", "rb", "go",
             "exe", "dll", "bat", "ps1", "cmd", "bin", "jar", "whl"}
_GENERIC_HEAD = {"self", "cls", "requests", "urllib", "urllib2", "os", "sys",
                 "logging", "re", "json", "http", "socket", "time", "typing",
                 "url", "str", "image", "file", "path", "req", "resp", "response",
                 "request", "data", "result", "obj", "item", "value"}
_MODULE_TAILS = {"urls", "utils", "core", "config", "settings", "models",
                 "views", "api", "client", "server", "base"}
_TLD = {"org", "com", "net", "gov", "io", "edu", "dev", "co", "us", "uk"}
_NEAR = re.compile(
    r"\b([a-z_][a-z0-9_]{2,})\b(?=\s*\(\)|\s+(?:method|function|loader|constructor|call|api|parser))",
    re.I,
)
_STOP = {"e.g", "i.e", "www", "github", "http", "https", "cve"}
_BARE_STOP = {"the", "this", "that", "a", "an", "call", "method", "function",
              "fetch", "open", "get", "post", "run", "load", "parse", "read",
              "write", "send", "request", "response", "value", "input", "data",
              "str", "int", "list", "dict", "format", "replace", "lower", "upper",
              "join", "split", "strip", "encode", "decode"}

# Canonical sinks per class, seeded when their trigger matches prose + patch.
CLASS_SINKS: dict[str, list[tuple[str, str]]] = {
    "deserialization": [
        (r"\bpickle\b", "pickle.loads"),
        (r"\byaml\b", "yaml.load"),
        (r"\bmarshal\b", "marshal.loads"),
        (r"\bjsonpickle\b", "jsonpickle.decode"),
        (r"\bdill\b", "dill.loads"),
        (r"\bjoblib\b", "joblib.load"),
        (r"torch\.load", "torch.load"),
        (r"__reduce__", "pickle.loads"),
    ],
    "taint_style": [
        (r"\bsubprocess\b", "subprocess.run"),
        (r"\bsubprocess\b", "subprocess.Popen"),
        (r"os\.system", "os.system"),
        (r"os\.popen", "os.popen"),
        (r"create_subprocess", "asyncio.create_subprocess_exec"),
        (r"shell\s*=\s*true", "subprocess.Popen"),
        (r"\beval\s*\(", "eval"),
        (r"\bexec\s*\(", "exec"),
        (r"\byaml\b", "yaml.load"),
        (r"os\.path\.join|traversal|\.\./", "os.path.join"),
    ],
}
_DUNDER = re.compile(r"^__\w+__$")


def _looks_like_callable(sym: str) -> bool:
    segs = sym.split(".")
    if any(seg == "" for seg in segs) or segs[0].lower() in _GENERIC_HEAD:
        return False
    last = segs[-1].lower()
    if last in _TLD or last in _MODULE_TAILS or last in _FILE_EXT:
        return False
    if any(seg.lower() in _FILE_EXT for seg in segs[:-1]):
        return False
    head, tail = segs[0], segs[-1]
    if len(head) == 1:                                   # `p.text`: a local variable
        return False
    if len(segs) >= 3 and all(seg[:1].isupper() for seg in segs):
        return False                                     # a namespace (Microsoft.IdentityModel.Tokens)
    return bool(head[:1].isupper() or "_" in sym or tail.islower())


@dataclass
class Cand:
    """One c.api candidate. Scored by the improved ranker; `base` keeps the
    baseline score so the two can be compared."""
    name: str
    in_prose_dotted: bool = False
    in_prose_near: bool = False
    in_fix: bool = False
    class_sink: bool = False
    files: set[str] = field(default_factory=set)
    reanchored_from: str | None = None
    # set by `ground` once the package's public API is known
    public_api: bool = False          # a public callable of the pinned package
    named_in_text: bool = False       # its name appears in the advisory or patch
    unresolved: bool = False          # named in text, but the package has no such symbol
    kind: str | None = None           # set by the kind check (harvest/kind.py) when it ran

    def base(self) -> int:
        return (4 * self.in_prose_dotted + 3 * self.in_prose_near + 3 * self.in_fix
                + (0 if self.name.split(".")[-1].startswith("_") else 1))

    def score(self) -> int:
        tail, head = self.name.split(".")[-1], self.name.split(".")[0]
        s = 4 if ("." in self.name and head[:1].isupper()) else 0
        s += 4 * self.class_sink + 3 * self.in_prose_dotted + 1 * self.in_fix
        if self.public_api:
            s += 6 if self.named_in_text else 2
        if self.unresolved:
            s -= 5
        if _DUNDER.match(tail):
            s -= 8
        elif tail.startswith("_"):
            s -= 4
        return s

    def confidence(self) -> str:
        if self.reanchored_from:
            return "medium"
        sc = self.score()
        return "high" if sc >= 6 else "medium" if sc >= 3 else "low"

    def why(self) -> str:
        bits = []
        if self.reanchored_from: bits.append(f"re-anchored from raw sink {self.reanchored_from}")
        if self.public_api: bits.append("public-api" + ("+in-advisory" if self.named_in_text else ""))
        if self.unresolved: bits.append("NOT-in-pinned-package")
        if self.class_sink: bits.append("class-canonical-sink")
        if self.in_prose_dotted: bits.append("dotted-in-prose")
        if self.in_prose_near: bits.append("named-in-prose")
        if self.in_fix: bits.append("changed-by-fix")
        if "." in self.name and self.name.split(".")[0][:1].isupper(): bits.append("public-method")
        return ",".join(bits) or "weak"


def propose_baseline(text: str, fix: dict[str, Changed]) -> list[Cand]:
    cands: dict[str, Cand] = {}
    for sym in _DOTTED.findall(text):
        low = sym.lower()
        if any(low.startswith(p) for p in _STOP) or sym.count(".") >= 3 or not _looks_like_callable(sym):
            continue
        cands.setdefault(sym, Cand(sym)).in_prose_dotted = True
    for name in _NEAR.findall(text):
        if name.lower() in _STOP or name.lower() in _BARE_STOP or len(name) < 4:
            continue
        cands.setdefault(name, Cand(name)).in_prose_near = True
    for name, ch in fix.items():
        c = cands.setdefault(name, Cand(name))
        c.in_fix = True
        c.files |= ch.files
    return sorted(cands.values(), key=lambda c: c.base(), reverse=True)


def propose(text: str, patch_text: str, fix: dict[str, Changed], category: str | None) -> list[Cand]:
    cands = {c.name: c for c in propose_baseline(text, fix)}
    haystack = (text + "\n" + patch_text).lower()
    for trig, sink in CLASS_SINKS.get(category or "", []):
        if re.search(trig, haystack):
            cands.setdefault(sink, Cand(sink)).class_sink = True
    return sorted(cands.values(), key=lambda c: c.score(), reverse=True)


_ROOT_DIRS = {"src", "lib", "lib2", "lib3", "python", "python3", "pkg", "packages"}


def import_names(pypi_name: str | None, fix: dict[str, Changed]) -> list[str]:
    """Top-level module names the library installs, best first.

    The dist name often differs from the import name (pyyaml -> yaml, pyjwt ->
    jwt). The fix commit's source paths are the best evidence (`lib/yaml/
    constructor.py` -> yaml). Without them the dist name comes first: stripping
    a `py` prefix is right for pyjwt but wrong for pydantic or pytest, so the
    stripped forms are only extra candidates (they still count as the library's
    own modules in `is_raw_sink`).
    """
    seen: dict[str, int] = {}
    for ch in fix.values():
        for path in ch.files:
            dirs = [s for s in path.split("/")[:-1] if s not in _ROOT_DIRS]
            if dirs and dirs[0].isidentifier():
                seen[dirs[0]] = seen.get(dirs[0], 0) + 1
    out = sorted(seen, key=lambda k: -seen[k])
    if pypi_name:
        n = pypi_name.replace("-", "_").lower()
        for alt in (n, n.removeprefix("python_"), n.removeprefix("py")):
            if alt and alt not in out:
                out.append(alt)
    return out


def ground(ranked: list[Cand], api: list[str], haystack: str,
           own_modules: list[str] | None = None) -> list[Cand]:
    """Re-rank against the pinned package's real public API (from `resolve`).

    A candidate that is a public callable goes up (most when the advisory or
    patch names it); one the package does not have goes down (prose leaks such
    as another ecosystem's names), except the class's canonical stdlib sinks,
    which are not the package's own. Public symbols named in the text but missed
    by the regexes are added (recall: configure_upload, call_tool, PyJWKClient).

    A dotted candidate counts as public only if that exact name is in the API
    (after dropping a leading module of the package, `yaml.load` -> `load`): a
    matching last segment alone would make `WrongClass.load` public because the
    package has `RightClass.load`. A bare name may match a method's last segment,
    since it claims no class.
    """
    if not api:
        return ranked
    api_set = set(api)
    by_tail: dict[str, str] = {}
    for n in sorted(api, key=len):                    # shortest qualified name per tail
        by_tail.setdefault(n.split(".")[-1], n)
    tokens = set(re.findall(r"[A-Za-z_]\w+", haystack))
    cands = {c.name: c for c in ranked}
    own = set(own_modules or [])

    def is_public(name: str) -> bool:
        if name in api_set:
            return True
        if "." not in name:
            return name in by_tail
        head, rest = name.split(".", 1)
        return head in own and rest in api_set

    for c in ranked:
        tail = c.name.split(".")[-1]
        if is_public(c.name):
            c.public_api = True
            c.named_in_text = tail in tokens
        elif not c.class_sink and not c.in_fix:
            c.unresolved = True
    for tail, qualified in by_tail.items():
        if tail in tokens and len(tail) >= 4 and qualified not in cands and tail not in cands:
            cands[qualified] = Cand(qualified, public_api=True, named_in_text=True)
    return sorted(cands.values(), key=lambda c: c.score(), reverse=True)


def is_raw_sink(fq_call: str, own_modules: list[str] | None = None) -> bool:
    """True when the call is not the target library's own code, so a patch to
    the library cannot change it: a bare builtin, or a dotted call rooted in
    another module. A capitalised root is a library-defined class."""
    head = fq_call.split(".")[0]
    if head[:1].isupper():
        return False
    if fq_call in {"eval", "exec", "compile"}:
        return True
    if head in (own_modules or []):
        return False
    return "." in fq_call and head.islower()


def reanchor(ranked: list[Cand], fix: dict[str, Changed], own_modules: list[str]) -> list[Cand]:
    """If the top candidate is a raw sink, put the fix-touched library function
    (public first, no dunders) on top instead, keeping the rest as alternatives."""
    if not ranked or not is_raw_sink(ranked[0].name, own_modules):
        return ranked
    lib = sorted((n for n in fix if not n.startswith("__")), key=lambda n: (n.startswith("_"), len(n)))
    if not lib or is_raw_sink(lib[0], own_modules):
        return ranked
    top = next((c for c in ranked if c.name == lib[0]), None) or Cand(lib[0], in_fix=True,
                                                                     files=set(fix[lib[0]].files))
    top.reanchored_from = ranked[0].name
    return [top] + [c for c in ranked if c is not top]
