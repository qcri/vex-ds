"""Harvester-rethink diagrams: h1 the harvester as it runs today, h2 our root-cause tool and its accuracy,
h3 the proposed harvester. Facts from harvester-rethink-2026-12-16/out/{harvester,vulnfuncs,paper-*}.md."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from svgkit import svg, C, INK, INK2, LINE, MONO, PIN, SANS

KIND = {"network": ("#e0f2f1", "#0b7a75"), "code": ("#eef1f4", "#5a616c"), "sandbox": ("#f6ecd9", "#8a5a00"),
        "LLM": ("#ece8fc", "#6a4ce2"), "gate": ("#e3eefc", "#1f6fd1"), "output": ("#e2f4e5", "#0a8a1e")}
AMBER = "#a86f00"


def wrap(t, n):
    out, cur = [], ""
    for w in t.split():
        if len(cur) + len(w) + 1 > n: out.append(cur); cur = w
        else: cur = (cur + " " + w).strip()
    return out + [cur]


def chip(s, x, y, text, kind, w=None):
    f, st = KIND[kind]
    w = w or 14 + len(text) * 7
    s.rect(x, y, w, 22, f, st, 11, 1.1)
    s.text(x + w / 2, y + 15.5, text, 11.5, 600, st)
    return w


# ============================================================ h1: the harvester today
steps = [
 ("Collect advisories", "CVE.org, NVD, OSV, GHSA, gemnasium, PyPI; pin the affected version", "network", False,
  "Affected = newest listed release; not checked against the code (airflow-google 22.2.0 already fixed)."),
 ("Find fix commits", "every GitHub commit URL in the references; fetch the .patch", "network", True,
  "Nothing checks that the commit is the fix."),
 ("Changed functions", "regex on hunk headers and added defs", "code", True,
  "Computed, then never written: vulnerable_functions and harmful_calls stay empty."),
 ("Classify", "CWE table and prose regex: category, effect", "code", False, None),
 ("Propose and score candidates", "names in the advisory and patch, fix names, class default sinks", "code", True,
  "Public top-level names win (+6, Class.method +4). Changed by the fix adds +1; internal helpers lose."),
 ("Ground in the public API", "Docker probe of the pinned wheel", "sandbox", True,
  "Checks that a name exists, not what it is."),
 ("Re-anchor a raw sink", "a builtin like eval becomes the shortest fix-changed name", "code", True, None),
 ("LLM judge re-ranks the top 8", "claude-opus-4-6; gets a changed_by_fix flag, no diff", "LLM", True,
  "Cannot add a name. In 11 of 43 seeds it says none fits, and picks one anyway."),
 ("Resolve the pick", "find it in the wheel; write Head.name", "sandbox", False,
  "Not found does not stop it: 19 of 104 eligible picks never resolved."),
 ("Selection gate", "needs a category and medium+ confidence", "gate", False,
  "Resolution, the recipe and the fix play no part."),
 ("Recipe", "the LLM writes a call to the pick; the sandbox runs it", "LLM", False,
  "Reach = the pick itself, so none of the 25 verified recipes checks a path to the fix."),
 ("Write the v2 seed", "fq_call, witness from the CWE number, provenance", "output", False,
  "file_read is never chosen as witness."),
 ("Review gate", "a person verifies the LLM fields before a build", "gate", False,
  "Option A switched it off; the witness is not a reviewed field."),
]
top, rh, gap = 96, 56, 10
s = svg(1240, top + len(steps) * (rh + gap) + 30)
s.title("How the harvester works today (vexds seed harvest)",
        "The run: --format v2 --judge --recipe --transitive, claude-opus-4-6. The coloured tag is the kind of step; amber = uses the fix diff.")
for i, (name, sub, kind, fixd, fault) in enumerate(steps):
    y = top + i * (rh + gap)
    s.rect(24, y, 600, rh, "#ffffff", LINE, 8, 1.3)
    s.add(f'<circle cx="48" cy="{y + rh / 2}" r="13" fill="#5a616c"/>')
    s.text(48, y + rh / 2 + 5, str(i + 1), 12.5, 700, "#fff")
    s.text(72, y + 23, name, 14.5, 600, INK, "start")
    s.text(72, y + 42, sub, 12, 400, INK2, "start")
    w = chip(s, 616 - 14 - (14 + len(kind) * 7), y + 8, kind, kind)
    if fixd:
        s.rect(616 - 14 - 76, y + 32, 76, 18, "#fbf0d6", AMBER, 9, 1)
        s.text(616 - 14 - 38, y + 45, "fix diff", 10.5, 600, AMBER)
    if i < len(steps) - 1: s.arrow(48, y + rh, 48, y + rh + gap - 1, INK2, 1.4)
    if fault:
        s.arrow(626, y + rh / 2, 652, y + rh / 2, PIN, 1.4, head=False)
        s.rect(654, y + 6, 562, rh - 12, C["bad"][0], PIN, 7, 1.1)
        ls = wrap(fault, 82)
        for j, ln in enumerate(ls):
            s.text(668, y + rh / 2 + 5 - (len(ls) - 1) * 8 + j * 16, ln, 12, 500 if j == 0 else 400, INK, "start")
s.save("h1-harvester-today")

# ============================================================ h2: our root-cause tool
s = svg(1240, 700)
s.title("Our root-cause tool: vexds seed vulnerable-functions (#146)",
        "Proposes sink.vulnerable_functions from an AST diff of the fix. Prints only; vexds seed harvest never calls it.")
flow = [("Pick the fix", ["upstream_fix, else the", "fixed release, else", "a linked commit"]),
        ("Get both wheels", ["affected and fixed", "release from PyPI"]),
        ("AST diff per def", ["body, signature or", "decorators changed;", "removed defs count"]),
        ("Narrow", ["linked fix commit, then", "named in the advisory,", "then CWE keywords"]),
        ("Check-only fix?", ["a guard that only raises", "is replaced by the", "functions it protects"]),
        ("Proposal", ["printed, with", "needs_human reasons"])]
bw, x0 = 182, 24
for i, (t, sub) in enumerate(flow):
    x = x0 + i * (bw + 22)
    s.rect(x, 90, bw, 112, "#ffffff", C["root"][1], 9, 1.4)
    s.text(x + bw / 2, 118, t, 14, 600, C["root"][1])
    for j, ln in enumerate(sub): s.text(x + bw / 2, 142 + j * 17, ln, 12, 400, INK2)
    if i < len(flow) - 1: s.arrow(x + bw, 146, x + bw + 20, 146, INK2, 1.8)
s.text(24, 250, "Run on the 16 seeds the auditors solved by hand (read-only, on copies):", 15, 600, INK, "start")
res = [("mlflow", "e"), ("gradio", "e"), ("datamodel-cg", "e"), ("litellm", "e"), ("termux-sync", "e"), ("dagster", "e"),
       ("nbconvert", "e"), ("transformers", "e"), ("wsgidav", "e"), ("octoprint", "e"), ("thumbor", "e"),
       ("python-liquid", "p"), ("prefect", "p"), ("llama-index-cli", "p"), ("airflow-google", "m"), ("apache-airflow", "n")]
col = {"e": C["good"], "p": ("#fbf0d6", AMBER), "m": C["bad"], "n": ("#f1f3f5", "#8a94a3")}
for i, (n, k) in enumerate(res):
    x, y = 24 + (i % 8) * 149, 268 + (i // 8) * 46
    f, st = col[k]
    s.rect(x, y, 140, 36, f, st, 7, 1.3)
    s.text(x + 70, y + 23, n, 12, 600, st)
for i, (lab, n, k) in enumerate((("exact", 11, "e"), ("partial", 3, "p"), ("miss", 1, "m"), ("no output", 1, "n"))):
    f, st = col[k]
    x = 24 + i * 150
    s.rect(x, 370, 18, 18, f, st, 4, 1.3); s.text(x + 26, 384, f"{lab}  {n}", 13, 600, INK, "start")
notes = ["Exact on 11 of 16. Every proposal without a needs_human flag (11) contained the right function.",
         "What makes it work: a linked fix commit (13 of 16 had one). Without one it falls back to names in the advisory.",
         "Misses: airflow-google's pinned version is already patched; apache-airflow is a meta wheel with no code.",
         "For comparison, the harvester's own fq_call was the fix function in 3 of these 16 seeds."]
for j, t in enumerate(notes): s.text(24, 420 + j * 22, t, 12.8, 400 if j < 3 else 600, INK if j < 3 else C["entry"][1], "start")
# extensions
s.rect(24, 518, 592, 160, "#ffffff", C["sink"][1], 10, 1.3)
s.text(42, 546, "Down to the sink: harmful_calls", 14.5, 600, C["sink"][1], "start")
for j, t in enumerate(["A dangerous call (open, os.system, tf.extract, ...)", "sits inside the fix function in 9 of 16 seeds.",
                       "In the other 7 the fix function only builds or checks", "a path; the harm runs in a caller."]):
    s.text(42, 572 + j * 22, t, 12.8, 400, INK, "start")
s.rect(632, 518, 584, 160, "#ffffff", C["entry"][1], 10, 1.3)
s.text(650, 546, "Up to the entry point: fq_call", 14.5, 600, C["entry"][1], "start")
for j, t in enumerate(["No code walks up the library's callers yet.", "About 8 of 16 seeds need 0 or 1 hop to a public function.",
                       "The rest enter through REST, gRPC, a scheduler or a", "framework callback: needs CodeQL or a person."]):
    s.text(650, 572 + j * 22, t, 12.8, 400, INK, "start")
s.save("h2-root-cause-tool")

# ============================================================ h3: proposed harvester
s = svg(1240, 820)
s.title("Proposed: fill the chain from the fix, then pick the entry point",
        "Tags: exists = already in VEX-DS, change = edit existing code, new = to build. Evidence in brackets.")
TAG = {"exists": C["good"], "change": ("#fbf0d6", AMBER), "new": C["bad"]}


def box(x, y, w, h, title, lines, role, tag):
    f, st = C[role] if role in C else ("#ffffff", "#8a94a3")
    s.rect(x, y, w, h, f, st, 10, 1.6)
    s.text(x + 14, y + 25, title, 14, 600, st if role not in ("app",) else INK, "start")
    for j, ln in enumerate(lines): s.text(x + 14, y + 46 + j * 17, ln, 12, 400, INK2, "start")
    tf, ts = TAG[tag]
    tw = 14 + len(tag) * 7
    s.rect(x + w - tw - 10, y + 9, tw, 20, tf, ts, 10, 1)
    s.text(x + w - 10 - tw / 2, y + 23, tag, 11, 600, ts)


box(24, 90, 280, 96, "Validated fix", ["commit touches the package's repo", "and .py sources; fix chain"], "app", "change")
box(340, 90, 280, 96, "AST diff of the fix", ["changed and removed defs", "(vulnfuncs.py: 11/16 exact)"], "app", "exists")
box(656, 90, 300, 96, "Label each changed def", ["root cause / supporting / incidental", "(LLM, as in PrismVul: 92-97%)"], "app", "new")
box(992, 90, 224, 96, "Root cause", ["sink.vulnerable_functions", "unblocks VCNP"], "root", "change")
for x1, x2 in ((304, 340), (620, 656), (956, 992)): s.arrow(x1, 138, x2 - 2, 138, INK2, 2)
box(820, 240, 396, 110, "Down: the sink", ["dangerous calls inside the root cause, or the", "calls the fix guards: sink.harmful_calls",
                                             "(prototype: 9 of 16; else add the caller)"], "sink", "new")
s.path("M1104,186 L1104,238", INK2, 2)
box(24, 240, 760, 110, "Up: the entry point", ["walk callers of the root cause up to a public function (context.py callers + resolve.public_api",
                                                "as the stop; CodeQL for REST, gRPC and framework entries). About 8 of 16 need 0-1 hop.",
                                                "Hand the judge real candidates: “extract_archive calls _check_member_root in 1 hop”."], "entry", "new")
s.path("M1010,186 C1010,222 802,212 802,250 L802,282 C802,292 798,295 788,295", INK2, 2)
box(24, 392, 560, 110, "Judge picks, or answers none", ["gets the diff and the caller list; one verdict per role", "(supported / possible / not found, as in CLEAR)",
                                                          "“none” sends the seed to review, not to the build"], "entry", "change")
s.path("M300,350 L300,390", INK2, 2)
box(620, 392, 596, 110, "Witness from the effect", ["classifier effect + what the diff guards + quoted impact text", "(read -> file_read, write -> filesystem, SSRF -> canary)",
                                                    "instead of the CWE number alone (facts.py:125)"], "effect", "change")
box(24, 544, 1192, 128, "Checks before a seed is eligible", [], "app", "change")
checks = [("fq_call resolves and is a function", "not a class, exception, re-export or stub", "change"),
          ("a call path fq_call -> root cause exists", "static walk; else needs review", "new"),
          ("affected version has the bug", "the fix's '-' lines are in the pinned wheel", "new"),
          ("recipe reaches the root cause", "reach = vulnerable function; the probe exists", "change")]
for i, (t, sub, tag) in enumerate(checks):
    x = 40 + i * 294
    s.rect(x, 584, 280, 74, "#ffffff", LINE, 8, 1.1)
    s.text(x + 12, 608, t, 12.5, 600, INK, "start"); s.text(x + 12, 628, sub, 11.5, 400, INK2, "start")
    tf, ts = TAG[tag]; tw = 14 + len(tag) * 7
    s.rect(x + 280 - tw - 8, 636, tw, 18, tf, ts, 9, 1); s.text(x + 280 - 8 - tw / 2, 649, tag, 10.5, 600, ts)
s.path("M300,502 L300,542", INK2, 2); s.path("M918,502 L918,542", INK2, 2)
box(24, 712, 1192, 84, "Review gate, then build", ["all four roles and the witness are listed unverified; a person confirms them (the witness joins the reviewed fields).",
                                                  "Option A stays a test switch, not the default."], "gate" if "gate" in C else "app", "change")
s.path("M620,672 L620,710", INK2, 2)
s.save("h3-harvester-proposed")
