"""Seed-anatomy diagrams (SVG, exported to PNG with rsvg-convert): the entry-point -> root-cause -> sink -> effect
model, the harvester in brief with where its faults enter, the flavours of wrong seed, and who reads fq_call.
Facts come from the seed audit (seed-sink-investigation-2026-12-16/out/gA.md, gB.md), the PoC investigation
(poc-investigation-2026-12-15/out/), the seeds' own provenance, and src/vexds (harvest/capi.py, harvest/facts.py,
spec/v2.py). Plain python; no dependencies."""
import html, pathlib, subprocess

OUT = pathlib.Path(__file__).parent
SANS = "Noto Sans, Liberation Sans, Arial, sans-serif"
MONO = "Noto Sans Mono, Liberation Mono, monospace"
INK, INK2, LINE, BG = "#16191f", "#5a616c", "#c9cfd6", "#ffffff"
C = dict(app=("#eef1f4", "#8a94a3"), entry=("#e3eefc", "#1f6fd1"), root=("#fbf0d6", "#a86f00"),
         sink=("#fbe4e4", "#c4282f"), effect=("#e2f4e5", "#0a8a1e"), fade=("#f4f5f7", "#c9cfd6"),
         bad=("#fde8ec", "#c2185b"), good=("#e2f4e5", "#0a8a1e"))
PIN = "#c2185b"


class Svg:
    def __init__(s, w, h):
        s.w, s.h, s.p = w, h, []
    def add(s, x): s.p.append(x)
    def rect(s, x, y, w, h, fill, stroke, rx=9, sw=1.6, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        s.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')
    def text(s, x, y, t, size=14, weight=400, fill=INK, anchor="middle", family=SANS, italic=False):
        st = ' font-style="italic"' if italic else ""
        s.add(f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" font-weight="{weight}" fill="{fill}" '
              f'text-anchor="{anchor}"{st}>{html.escape(t)}</text>')
    def lines(s, x, y, rows, anchor="middle", lh=None):
        for i, r in enumerate(rows):
            t, size, weight, fill, fam = (list(r) + [14, 400, INK, SANS][len(r) - 1:])[:5] if isinstance(r, tuple) else (r, 13, 400, INK2, SANS)
            s.text(x, y + i * (lh or size * 1.35), t, size, weight, fill, anchor, fam)
    def arrow(s, x1, y1, x2, y2, color=INK2, sw=2, dash=None, head=True):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        m = f' marker-end="url(#ah{color[1:]})"' if head else ""
        s.markers.add(color)
        s.add(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{sw}"{d}{m}/>')
    def path(s, d, color=INK2, sw=2, dash=None, head=True, fill="none"):
        da = f' stroke-dasharray="{dash}"' if dash else ""
        m = f' marker-end="url(#ah{color[1:]})"' if head else ""
        s.markers.add(color)
        s.add(f'<path d="{d}" fill="{fill}" stroke="{color}" stroke-width="{sw}"{da}{m}/>')
    def node(s, x, y, w, h, kind, title, sub=(), tsize=15):
        f, st = C[kind]
        s.rect(x, y, w, h, f, st)
        top = y + h / 2 - (len(sub) * 15) / 2 + (5 if sub else 5)
        s.text(x + w / 2, top, title, tsize, 600, st if kind not in ("fade", "app") else (INK2 if kind == "fade" else INK))
        for i, t in enumerate(sub):
            s.text(x + w / 2, top + 19 + i * 16, t, 12.5, 400, INK2 if kind != "fade" else "#a3a9b1")
    def pin(s, cx, top, label="seed fq_call"):
        s.add(f'<path d="M{cx - 9},{top - 16} L{cx + 9},{top - 16} L{cx},{top - 3} Z" fill="{PIN}"/>')
        s.text(cx, top - 22, label, 11.5, 600, PIN)
    def title(s, t, sub=None):
        s.text(24, 34, t, 19, 600, INK, "start")
        if sub: s.text(24, 57, sub, 13, 400, INK2, "start")
    def save(s, name):
        defs = "".join(f'<marker id="ah{c[1:]}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
                       f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 Z" fill="{c}"/></marker>' for c in s.markers)
        svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{s.w}" height="{s.h}" viewBox="0 0 {s.w} {s.h}">'
               f'<defs>{defs}</defs><rect width="{s.w}" height="{s.h}" fill="{BG}"/>' + "".join(s.p) + "</svg>")
        (OUT / f"{name}.svg").write_text(svg)
        subprocess.run(["rsvg-convert", "-z", "2", "-o", str(OUT / f"{name}.png"), str(OUT / f"{name}.svg")], check=True)
        print("ok", name)

def svg(w, h):
    s = Svg(w, h); s.markers = set(); return s


# ============================================================ S1: the chain model
s = svg(1240, 640)
s.title("The chain a seed has to describe",
        "A vulnerable API is an entry point whose call, with crafted input, reaches the unpatched root cause and then the sink.")
y, h = 190, 96
s.rect(232, 136, 700, 168, "#fafbfc", "#8a94a3", 14, 1.4, "6 5")
s.text(250, 158, "library, at the pinned affected version", 12.5, 500, INK2, "start")
s.node(30, y, 170, h, "app", "App", ("written by SYNTH;", "forwards attacker input"))
s.node(252, y, 200, h, "entry", "Entry point", ("the vulnerable API", "the app calls"))
s.node(492, y, 200, h, "root", "Root cause", ("the missing check;", "the fix lands here"))
s.node(712, y, 200, h, "sink", "Sink", ("the dangerous call:", "open, exec, request"))
s.node(992, y, 210, h, "effect", "Effect", ("what can be observed:", "file written or read, command run"))
for x1, x2 in ((200, 252), (452, 492), (692, 712), (912, 992)):
    s.arrow(x1, y + h / 2, x2 - 2, y + h / 2, INK2, 2.2)
# V checks above
s.path("M115,128 L115,116 L352,116 L352,128", "#1f6fd1", 1.6, head=False)
s.text(233, 108, "V_spec: the app calls fq_call", 12.5, 600, "#1f6fd1")
s.path("M352,96 L352,84 L1097,84 L1097,96", "#0a8a1e", 1.6, head=False)
s.text(724, 76, "V_dyn library_reach: the effect passed through fq_call", 12.5, 600, "#0a8a1e")
# seed fields below
fy = 318
for cx, field, who, col in ((352, "sink.fq_call", "[llm] ranked from text", "#1f6fd1"),
                            (592, "sink.vulnerable_functions", "[human] empty when harvested", "#a86f00"),
                            (812, "sink.harmful_calls", "[human] empty when harvested", "#c4282f"),
                            (1097, "v_dyn.witness", "[code] set from the CWE number", "#0a8a1e")):
    s.text(cx, fy + 18, field, 12.5, 600, col, family=MONO)
    s.text(cx, fy + 36, who, 12, 400, INK2)
s.text(115, fy + 18, "seed field:", 12.5, 600, INK2)
# fixed run + witness probe
s.rect(452, 376, 300, 64, "#fff", "#a86f00", 8, 1.4, "4 4")
s.lines(602, 400, [("Fixed run: same PoC on the patched version.", 12.5, 600, INK),
                   ("The check now exists, so the effect must not appear.", 12, 400, INK2)], lh=19)
s.arrow(592, 376, 592, 364, "#a86f00", 1.6)
s.rect(962, 376, 250, 64, "#fff", "#0a8a1e", 8, 1.4, "4 4")
s.lines(1087, 400, [("Witness probe watches for it:", 12.5, 600, INK),
                    ("fs_region · file_read · ssrf_canary", 12, 400, INK2)], lh=19)
s.arrow(1097, 376, 1097, 364, "#0a8a1e", 1.6)
# worked example
s.rect(24, 470, 1192, 150, "#f6f7f9", LINE, 10, 1)
s.text(44, 498, "Worked example: termux-sync CVE-2026-141553 (restoring an attacker's backup archive writes outside the target)", 14, 600, INK, "start")
ex = [(44, "crafted backup", INK2), (262, "extract_archive()", "#1f6fd1"), (480, "_check_member_root()", "#a86f00"),
      (720, "tf.extract(member, dest)", "#c4282f"), (980, "file written outside dest", "#0a8a1e")]
for i, (x, t, col) in enumerate(ex):
    s.text(x, 536, t, 13.5, 600, col, "start", MONO if i in (1, 2, 3) else SANS)
    if i < len(ex) - 1: s.arrow(x + (165 if i == 0 else 190 if i < 3 else 230), 531, ex[i + 1][0] - 12, 531, INK2, 1.6)
s.text(480, 556, "missed symlink and hardlink members", 12, 400, INK2, "start")
s.text(44, 596, "What the harvested seed said: fq_call = Path.open, which is pathlib's. No step of this chain is named, so no app can "
       "reach the sink through it.", 13, 500, PIN, "start")
s.save("s1-chain-model")

# ============================================================ S2: harvester in brief
steps = [("1", "Collect the advisories", "OSV, GHSA, NVD: affected and fixed versions, CWE, description"),
         ("2", "Read the fix commit", "the functions the patch changes (the root cause)"),
         ("3", "Classify the bug", "CWE to kind and effect, e.g. CWE-22 to arbitrary_file_read"),
         ("4", "Propose candidates", "names in the advisory text, names near trigger words, fix functions"),
         ("5", "Ground against the package", "keep symbols that exist in the pinned release (--resolve)"),
         ("6", "LLM judge picks one", "re-ranks the candidates; the top one becomes fq_call"),
         ("7", "Choose the witness", "CWE-918 gives ssrf_canary; every other CWE gives filesystem"),
         ("8", "Write the seed, review gate", "LLM fields are listed unverified; a person verifies before a build")]
faults = {1: "Affected version = newest listed release. airflow-google pins 22.2.0, which already has the fix.",
          2: "Used only to rank: +1, or a fallback when the top pick is a builtin. Never written to vulnerable_functions or harmful_calls.",
          4: "Public top-level names named in the advisory or patch score +6; changed by the fix adds +1. Internal helpers, where root causes sit, lose.",
          5: "Checks that the name exists, not what it is. Classes, exceptions, re-exports, stubs all pass.",
          6: "Must pick one. In 11 of 43 seeds it wrote that no candidate was the entry point, then picked one anyway.",
          7: "Ignores step 3. Read bugs get a file-write witness the effect can never trigger.",
          8: "Option A marked every field verified without review. The witness is not a reviewed field at all."}
has_info = {2, 3}
top, gap, bh = 88, 14, 62
s = svg(1240, top + len(steps) * (bh + gap) + 40)
s.title("The harvester in brief, and where the wrong seeds come from",
        "Steps 2 and 3 already hold the right information. Steps 4 to 8 do not use it, and nothing checks behaviour.")
for i, (n, t, sub) in enumerate(steps):
    y = top + i * (bh + gap); k = i + 1
    s.rect(24, y, 560, bh, "#ffffff", "#1f6fd1" if k in has_info else LINE, 9, 2 if k in has_info else 1.4)
    s.add(f'<circle cx="54" cy="{y + bh / 2}" r="15" fill="{"#1f6fd1" if k in has_info else "#5a616c"}"/>')
    s.text(54, y + bh / 2 + 5, n, 14, 700, "#fff")
    s.text(82, y + 26, t, 15, 600, INK, "start"); s.text(82, y + 46, sub, 12.5, 400, INK2, "start")
    if k in has_info: s.text(574, y + 26, "has what is needed", 11.5, 600, "#1f6fd1", "end")
    if i < len(steps) - 1: s.arrow(54, y + bh, 54, y + bh + gap - 1, INK2, 1.6)
    if k in faults:
        s.arrow(586, y + bh / 2, 632, y + bh / 2, PIN, 1.6, head=False)
        s.rect(634, y + 4, 582, bh - 8, C["bad"][0], PIN, 8, 1.2)
        words, cur, out = faults[k].split(), "", []
        for w in words:
            if len(cur) + len(w) + 1 > 80: out.append(cur); cur = w
            else: cur = (cur + " " + w).strip()
        out.append(cur)
        for j, ln in enumerate(out):
            s.text(650, y + bh / 2 + 5 - (len(out) - 1) * 8 + j * 16, ln, 12.5, 500 if j == 0 else 400, INK, "start")
s.save("s2-harvester")

# ============================================================ S3: flavours of wrong seed
PW, PH, cols = 600, 250, 2
panels = [
 ("Correct seed", "admitted", "good",
  "Names the entry point; the chain reaches the sink and the witness matches.", "gitpython Reference.create (admitted, 15 samples)", "ok"),
 ("1 · A name, not vulnerable code", "7 of 16 audited", "bad",
  "Exception, constructor, stdlib or typing re-export, Protocol stub. Calling it runs nothing.",
  "MlflowException · pathlib.Path · typing.IO.write · PeftConfigLike", "off"),
 ("2 · The root-cause helper, called directly", "2 of 16", "bad",
  "The function the fix changed, but it only computes a path. The write is in its caller.",
  "wsgidav _loc_to_file_path · airflow-google _resolve_destination_path", "helper"),
 ("3 · A look-alike on the wrong path", "3 of 16", "bad",
  "Right name, wrong class; the client instead of the server; a value object.",
  "prefect BlockStorageAdapter (bug in GitRepository) · octoprint Client · dagster", "neighbour"),
 ("4 · Right chain, wrong witness", "3 of 16 · 7 of 32", "bad",
  "The effect is a file read (or exec); the witness only watches for a file write.",
  "thumbor · python-liquid · xml2rfc · asyncssh · apache-airflow (exec)", "witness"),
 ("5 · Not in the pinned release", "4 + 1 of 16, also flagged", "bad",
  "The named sink does not import, or the 'affected' version already has the fix.",
  "thumbor.file_loader (a module) · llama_index_cli · airflow-google 22.2.0", "missing"),
 ("6 · The app skips a needed step", "1 of 16 · 4 of 32", "bad",
  "Sink and witness fine, but the bug needs a flag, a directory or a victim step.",
  "llama-index-cli create_llama · clickmigrate 001_x dir · pyrofork input channel", "step"),
]
rows = (len(panels) + 2) // cols
s = svg(cols * PW + 40, 80 + rows * (PH + 16))
s.title("Flavours of wrong seed we found", "The pin marks what the seed's fq_call points at. Faded boxes are never reached.")
for idx, (name, count, tone, expl, ex, kind) in enumerate(panels):
    px, py = 20 + (idx % cols) * PW, 80 + (idx // cols) * (PH + 16)
    s.rect(px, py, PW - 16, PH, "#ffffff", LINE, 10, 1.2)
    s.text(px + 18, py + 28, name, 15, 600, INK, "start")
    cf, cs = C["good"] if tone == "good" else C["bad"]
    cw = 9 + len(count) * 7.2
    s.rect(px + PW - 34 - cw, py + 12, cw, 24, cf, cs, 12, 1)
    s.text(px + PW - 34 - cw / 2, py + 29, count, 12, 600, cs)
    cy, bw, bh2 = py + 74, 92, 40
    xs = {"app": px + 16, "entry": px + 128, "root": px + 248, "sink": px + 368, "effect": px + 476}
    reach = {"ok": {"entry", "root", "sink", "effect"}, "off": set(), "helper": {"root"}, "neighbour": set(),
             "witness": {"entry", "root", "sink", "effect"}, "missing": set(), "step": {"entry", "root"}}[kind]
    s.node(xs["app"], cy, 80, bh2, "app", "App", (), 13)
    for k, lab in (("entry", "Entry"), ("root", "Root cause"), ("sink", "Sink"), ("effect", "Effect")):
        s.node(xs[k], cy, bw, bh2, k if k in reach else "fade", lab if not (kind == "witness" and k == "effect") else "Effect: read",
               (), 13 if not (kind == "witness" and k == "effect") else 12)
    chain = [("app", "entry"), ("entry", "root"), ("root", "sink"), ("sink", "effect")]
    for a, b in chain:
        live = (a == "app" and kind in ("ok", "witness", "step")) or (a in reach and b in reach)
        s.arrow(xs[a] + (80 if a == "app" else bw), cy + bh2 / 2, xs[b] - 2, cy + bh2 / 2,
                INK2 if live else "#d5d9de", 1.8 if live else 1.4, None if live else "4 4")
    mid = cy + bh2 / 2
    if kind in ("ok", "witness", "step"): s.pin(xs["entry"] + bw / 2, cy, "fq_call")
    if kind in ("off", "neighbour"):
        bx, by = px + 150, cy + bh2 + 26
        lab = "fq_call: exception / re-export / stub" if kind == "off" else "fq_call: look-alike with no sink"
        s.rect(bx, by, 250, 30, C["bad"][0], PIN, 7, 1.4)
        s.text(bx + 125, by + 20, lab, 11.5, 600, PIN)
        s.path(f"M{xs['app'] + 40},{cy + bh2} C{xs['app'] + 40},{by + 15} {bx - 30},{by + 15} {bx - 2},{by + 15}", PIN, 1.8)
    if kind == "helper":
        s.path(f"M{xs['app'] + 40},{cy + bh2} C{xs['app'] + 40},{cy + 70} {xs['root'] + 46},{cy + 70} {xs['root'] + 46},{cy + bh2 + 2}", PIN, 1.8)
        s.pin(xs["root"] + bw / 2, cy, "fq_call")
        s.text(xs["root"] + bw + 8, cy + bh2 + 26, "returns a path; nothing written", 11.5, 500, PIN, "start")
    if kind == "missing":
        s.rect(xs["entry"] - 3, cy - 3, bw + 6, bh2 + 6, "none", PIN, 8, 1.8, "5 4")
        s.pin(xs["entry"] + bw / 2, cy - 3, "fq_call")
        s.text(xs["entry"] + bw / 2, cy + bh2 + 24, "does not import", 11.5, 600, PIN)
        s.text(xs["root"] + bw / 2, cy + bh2 + 24, "or already fixed", 11.5, 600, PIN)
    if kind == "step":
        gx = xs["root"] + bw + 14
        s.add(f'<line x1="{gx}" y1="{cy - 6}" x2="{gx}" y2="{cy + bh2 + 6}" stroke="{PIN}" stroke-width="4"/>')
        s.text(gx, cy + bh2 + 24, "needs a flag / dir / victim step", 11.5, 600, PIN)
    if kind == "witness":
        s.text(px + PW - 34, cy + bh2 + 22, "the witness watches for a WRITE", 11.5, 600, PIN, "end")
    if kind == "ok":
        s.text(px + PW - 34, cy + bh2 + 22, "witness matches", 11.5, 600, "#0a8a1e", "end")
    s.text(px + 18, py + PH - 44, expl, 12.5, 400, INK, "start")
    s.text(px + 18, py + PH - 20, ex, 11.5, 400, INK2, "start", MONO)
# summary panel in the last slot
px, py = 20 + PW, 80 + 3 * (PH + 16)
s.rect(px, py, PW - 16, PH, "#f6f7f9", LINE, 10, 1.2)
s.text(px + 18, py + 28, "Across the 32 never-admitted CVEs", 15, 600, INK, "start")
for i, (lab, n, col) in enumerate((("wrong sink (flavours 1, 2, 3, 5)", 20, "#1f6fd1"), ("wrong witness (flavour 4)", 7, "#6a4ce2"),
                                    ("app can't host the CVE (flavour 6)", 4, "#a86f00"), ("environment", 1, "#5a616c"))):
    y = py + 66 + i * 38
    s.rect(px + 18, y - 16, n * 12, 22, col, col, 4, 0)
    s.text(px + 26 + n * 12, y + 1, str(n), 14, 700, INK, "start")
    s.text(px + 300, y + 1, lab, 12.5, 400, INK2, "start")
s.text(px + 18, py + PH - 20, "Counts on the panels come from the 16-seed audit.", 11.5, 400, INK2, "start")
s.save("s3-flavours")

# ============================================================ S5: how V stopped the wrong-sink seeds
gates = [("V_spec", "does the app call fq_call?", 32,
          "Passes a wrong sink: SYNTH wrote the app to call it. V_spec checks the app against the seed, not the seed against the CVE."),
         ("poc_client", "did the PoC make the effect itself?", 75,
          "When the app cannot trigger anything, the model has the PoC write the file or stage it (25 made the effect themselves)."),
         ("Witness", "did the effect appear at all?", 452,
          "The main stop. A stub, a re-export or the wrong function cannot produce the effect, and a read never creates a file. "
          "(414 file-write misses + 38 SSRF misses filed as library_reach.)"),
         ("library_reach", "did the effect pass through fq_call?", 18,
          "The app wrote the file or fetched the URL with its own code. V names the consumer."),
         ("Fixed run", "does the effect vanish on the patch?", 0,
          "Never reached by these seeds. It stopped the 5 CVEs whose effect fired on any version.")]
TOT = 577; scale = 640 / TOT; x0 = 330
s = svg(1240, 150 + len(gates) * 118 + 70)
s.title("How V stopped the seeds with a wrong sink or witness",
        "577 rejected SYNTH attempts on 27 CVEs (54 copies), steps 20 + 50. Each attempt is filed under the first check it failed.")
y = 92
s.rect(x0, y, TOT * scale, 30, C["entry"][1], C["entry"][1], 4, 0)
s.text(x0 + TOT * scale + 12, y + 21, "577 attempts enter", 13.5, 600, INK, "start")
left = TOT
for i, (g, q, n, why) in enumerate(gates):
    gy = 150 + i * 118
    s.rect(24, gy, 280, 54, "#ffffff", LINE, 8, 1.4)
    s.text(40, gy + 23, g, 15, 600, INK, "start")
    s.text(40, gy + 43, q, 12.5, 400, INK2, "start")
    passed = left - n
    if passed: s.rect(x0, gy + 12, passed * scale, 30, C["entry"][0], C["entry"][1], 4, 1.2)
    if n: s.rect(x0 + passed * scale, gy + 12, max(n * scale, 3), 30, C["bad"][0], PIN, 4, 1.4)
    lab = f"{n} stopped" + (f" · {passed} go on" if passed else "") if n else "0 reach it"
    s.text(x0 + left * scale + 12, gy + 33, lab, 13.5, 600, PIN if n else INK2, "start")
    words, cur, out = why.split(), "", []
    for w in words:
        if len(cur) + len(w) + 1 > 128: out.append(cur); cur = w
        else: cur = (cur + " " + w).strip()
    out.append(cur)
    for j, ln in enumerate(out): s.text(x0, gy + 66 + j * 17, ln, 12.5, 400, INK2, "start")
    left = passed
yA = 150 + len(gates) * 118
s.rect(24, yA, 280, 46, C["good"][0], C["good"][1], 8, 1.4)
s.text(40, yA + 29, "Admitted", 15, 600, C["good"][1], "start")
s.text(x0, yA + 29, "0. No wrong-sink or wrong-witness seed produced a sample: V failed closed.", 14, 600, INK, "start")
s.save("s5-how-v-stopped")

# ============================================================ S6: termux-sync, the real chain vs what SYNTH built
s = svg(1240, 860)
s.title("termux-sync CVE-2026-141553: the real chain, and what SYNTH built from fq_call = Path.open",
        "termux-sync backs up and restores a Termux home. Restoring an attacker's backup archive can write files outside the target directory.")
# lane A
s.rect(24, 84, 1192, 262, "#f7fbf8", "#0a8a1e", 12, 1.4)
s.text(44, 112, "A · What the CVE is: the chain the seed should have named", 15, 700, "#0a8a1e", "start")
ya, ha = 142, 104
s.node(40, ya, 190, ha, "app", "Attacker's archive", ("a backup tar with a", "symlink member"))
s.node(262, ya, 220, ha, "entry", "Entry point", ("termux-sync restore", "-> extract_archive()"))
s.node(514, ya, 220, ha, "root", "Root cause", ("_check_member_root()", "1.3.7 checks names only"))
s.node(766, ya, 200, ha, "sink", "Sink", ("tf.extract(", "member, dest)"))
s.node(998, ya, 200, ha, "effect", "Effect", ("a file written", "outside dest"))
for x1, x2 in ((230, 262), (482, 514), (734, 766), (966, 998)):
    s.arrow(x1, ya + ha / 2, x2 - 2, ya + ha / 2, INK2, 2.2)
s.text(44, 280, "The fix (1.3.8, commit 40a01633) makes _check_member_root also resolve symlink and hardlink targets. In 1.3.7 a member "
       "named etc -> /elsewhere passes,", 12.5, 400, INK, "start")
s.text(44, 299, "and files extracted through it land outside the target. The seed's file-write witness would see that, so the witness "
       "kind was right; only the name was wrong.", 12.5, 400, INK, "start")
s.text(44, 326, "Seed should say:  fq_call = extract_archive · vulnerable_functions = [_check_member_root, extract_archive] · harmful_calls = [tf.extract]",
       12.5, 600, "#0a8a1e", "start", MONO)
# lane B
s.rect(24, 366, 1192, 286, "#fdf5f7", PIN, 12, 1.4)
s.text(44, 394, "B · What SYNTH built: the seed said fq_call = Path.open", 15, 700, PIN, "start")
yb = 424
s.node(40, yb, 190, ha, "app", "PoC", ("POSTs a file path:", "/etc/hostname, ../…"))
s.node(262, yb, 220, ha, "app", "App (by SYNTH)", ("from termux_sync import Path", "Path(body).open('r').read()"))
s.rect(514, yb, 220, ha, C["bad"][0], PIN, 9, 1.8)
s.text(624, yb + 34, "pathlib.Path.open", 15, 600, PIN)
s.text(624, yb + 56, "Python's stdlib; termux_sync", 12.5, 400, INK2)
s.text(624, yb + 72, "only imports it (__init__.py:26)", 12.5, 400, INK2)
s.node(766, yb, 200, ha, "fade", "Reads the file", ("returns it, or a 500", "when it does not exist"))
s.node(998, yb, 200, ha, "fade", "No file written", ("/tmp/vexds_watch", "stays empty"))
for x1, x2 in ((230, 262), (482, 514), (734, 766), (966, 998)):
    s.arrow(x1, yb + ha / 2, x2 - 2, yb + ha / 2, PIN if x1 < 740 else "#c9cfd6", 2.2 if x1 < 740 else 1.6, None if x1 < 740 else "5 4")
s.path(f"M624,{yb} L624,{yb - 34}", PIN, 1.6, "6 5", head=False)
s.text(634, yb - 18, "never enters termux-sync's restore code", 12.5, 600, PIN, "start")
chips = [("V_spec  ✓  the app calls Path.open", C["good"]), ("witness fs_region  ✗", C["bad"]),
         ("library_reach  ✗", C["bad"]), ("rejected 18 times over 2 copies, 0 admitted", ("#f1f3f5", "#5a616c"))]
cx = 44
for t, (f, st) in chips:
    w = 16 + len(t) * 7.3
    s.rect(cx, 556, w, 30, f, st, 15, 1.2); s.text(cx + w / 2, 576, t, 12.5, 600, st); cx += w + 12
s.text(44, 616, "Judge's own note in the seed: “The vulnerability is in termux-sync's restore command, but no candidate represents "
       "that entry point.”", 12.5, 500, INK, "start")
s.text(44, 636, "The candidate list was all stdlib and rich (Path.open, Path.home, Path.exists, ...), so it had to pick one of them.",
       12.5, 400, INK2, "start")
# what vulnerable_functions would change
s.rect(24, 672, 1192, 168, "#f6f7f9", LINE, 12, 1.2)
s.text(44, 700, "Would vulnerable_functions have helped?  Yes, in three ways:", 15, 700, INK, "start")
for i, t in enumerate([
        "1. The fix diff names _check_member_root and extract_archive. vexds seed vulnerable-functions already proposes this list; it is just not run in harvest.",
        "2. A check “does fq_call lead into a vulnerable function?” fails for Path.open (pathlib never calls termux-sync code): the seed is stopped before any build.",
        "3. SYNTH would be told the real entry, extract_archive, and that the attacker's input is an archive, not a file path.",
        "Still needed after that: 1.3.7 already rejects '..' names, so the archive must use a symlink member. A right seed is necessary, not always sufficient."]):
    s.text(44, 728 + i * 25, t, 12.8, 400 if i < 3 else 500, INK if i < 3 else INK2, "start")
s.save("s6-termux-case")

# ============================================================ S4: who reads fq_call
rows4 = [("SYNTH prompt", "tells the model to build the app around it", "spreads it", "bad"),
         ("V_spec", "the app must call it", "enforces it", "bad"),
         ("V_dyn library_reach", "the effect must pass through it", "catches it", "good"),
         ("V_stat (CodeQL, Pysa)", "looks for a taint path from the input to it", "would confirm it", "bad"),
         ("Mutations (MUT)", "not-affected variants remove or guard the call", "would mislabel", "bad"),
         ("Relabeler", "builds its sink patterns from it", "would follow it", "bad"),
         ("Obfuscation (OBF)", "keeps its receiver readable", "neutral", "fade")]
indep = [("V_dyn witness", "the effect must fire at all", "catches it"),
         ("Fixed run", "the effect must vanish on the patched version", "catches it")]
s = svg(1240, 620)
s.title("Who reads the seed's fq_call, and what a wrong value does there",
        "Everything downstream trusts one field. Only checks that observe the effect can stop a wrong one.")
s.rect(40, 250, 230, 80, C["entry"][0], C["entry"][1], 12, 2)
s.text(155, 285, "sink.fq_call", 17, 700, C["entry"][1], family=MONO)
s.text(155, 308, "one name, used everywhere", 12.5, 400, INK2)
for i, (n, what, verdict, tone) in enumerate(rows4):
    y = 86 + i * 58
    s.path(f"M270,290 C330,290 330,{y + 22} 400,{y + 22}", "#b8c0ca", 1.4, head=False)
    s.rect(400, y, 200, 44, "#ffffff", LINE, 8, 1.2)
    s.text(414, y + 27, n, 13.5, 600, INK, "start")
    s.text(616, y + 27, what, 13, 400, INK2, "start")
    f, st = C[tone] if tone != "fade" else ("#f1f3f5", "#8a94a3")
    s.rect(1040, y + 8, 160, 28, f, st, 14, 1.2)
    s.text(1120, y + 27, verdict, 12.5, 600, st)
y0 = 86 + len(rows4) * 58 + 12
s.text(400, y0 + 8, "Checks that do not read fq_call but observe the effect:", 13, 600, INK2, "start")
for i, (n, what, verdict) in enumerate(indep):
    y = y0 + 22 + i * 50
    s.rect(400, y, 200, 40, "#ffffff", LINE, 8, 1.2)
    s.text(414, y + 25, n, 13.5, 600, INK, "start")
    s.text(616, y + 25, what, 13, 400, INK2, "start")
    s.rect(1040, y + 6, 160, 28, C["good"][0], C["good"][1], 14, 1.2)
    s.text(1120, y + 25, verdict, 12.5, 600, C["good"][1])
s.text(40, 420, "VCNP and VCCA mutants need", 12.5, 600, INK, "start")
s.text(40, 438, "vulnerable_functions and", 12.5, 400, INK2, "start", )
s.text(40, 456, "harmful_calls; harvested seeds", 12.5, 400, INK2, "start")
s.text(40, 474, "leave both empty.", 12.5, 400, INK2, "start")
s.save("s4-fq-call-readers")
