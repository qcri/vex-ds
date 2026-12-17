"""Corrected meeting figures (steps 20 + 50), all from one source so they cannot disagree.

Mechanical (run data): CVE outcome, per-attempt rejection cause, whether the witness fired
(verdict.evidence.v_dyn.side_effect_observed), attempts per CVE.
Judged (one row per CVE, source cited): the root cause of the 32 never-admitted CVEs, taken from the
investigators' reports (poc-investigation-2026-12-15/out/g1..g5, seed-sink-investigation-2026-12-16/out/gA,gB).
Outputs m1..m4 PNGs + meeting-numbers.json. Run with the scratchpad vizenv python.
"""
import collections, glob, json, os, pathlib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.path import Path
from matplotlib.patches import PathPatch, Rectangle, FancyArrowPatch

D = "/home/user/Documents/Vex-DS/harvest-scale-2026-12-13"
OUT = pathlib.Path(__file__).parent
INK, INK2, GRID = "#191919", "#666666", "#e7e7e7"
BLUE, AQUA, YELLOW, VIOLET = "#257de0", "#00b894", "#f2a600", "#6a4ce2"
GOOD, CRIT, NEUTRAL = "#0aac23", "#dc3c3d", "#9c9c9c"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": "#c2c2c2",
                     "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2})
NO_WITNESS = {"CWE-79", "CWE-89", "CWE-90", "CWE-91", "CWE-915", "CWE-20", "CWE-644", "CWE-184"}

# ---------------------------------------------------------------- mechanical data
copies = []
for b in ("build20", "build50only"):
    for p in sorted(glob.glob(f"{D}/{b}/*/metrics.json")):
        m = json.load(open(p)); d = os.path.dirname(p)
        att = []
        for rj in glob.glob(d + "/D_rej/synth*/rejection.json"):
            vp = os.path.join(os.path.dirname(rj), "verdict.json")
            obs = False
            if os.path.exists(vp):
                ev = json.load(open(vp)).get("verdict", {}).get("evidence", {})
                obs = bool((ev.get("v_dyn") or {}).get("side_effect_observed"))
            att.append((json.load(open(rj))["rej_cause"], obs))
        sid = m["seed_id"]
        copies.append(dict(cve=sid.removesuffix("-transitive"),
                           cwe=[c for c in m["cwe"] if c not in NO_WITNESS] or m["cwe"],
                           admitted=bool(m["synth"]["admitted"]), att=att))
by_cve = collections.OrderedDict()
for c in copies:
    by_cve.setdefault(c["cve"], []).append(c)

def outcome(cs):
    if any(c["admitted"] for c in cs): return "admitted"
    if cs[0]["cwe"][0] in NO_WITNESS: return "nowit"
    if any(cause == "fixed_run" for c in cs for cause, _ in c["att"]): return "fixed"
    return "noeffect"
out = {cve: outcome(cs) for cve, cs in by_cve.items()}
oc = collections.Counter(out.values())
assert (oc["admitted"], oc["fixed"], oc["noeffect"]) == (2, 5, 32), oc
N = json.load(open(OUT / "numbers.json"))           # 55 / 13 / 3 from make_figs.py
acc, nowit, crash = N["n_accepted"], N["no_witness"], N["image_build_failed"]
assert acc == nowit + crash + 39

def attempts(cve):      return [a for c in by_cve[cve] for a in c["att"]]
def fired(cve):         return any(o for _, o in attempts(cve))

# ---------------------------------------------------------------- judged root cause of the 32
S, W, A, E = "Wrong sink", "Wrong witness", "App can't host the CVE", "Environment"
ROOT = {  # cve: (category, what exactly, source report)
 "mlflow-cve-2026-2614": (S, "exception class MlflowException", "gA"),
 "gradio-cve-2026-49119": (S, "UI component constructor", "gA"),
 "datamodel-code-generator-cve-2026-54656": (S, "pathlib.Path re-export", "gA"),
 "litellm-cve-2026-59820": (S, "typing.IO.write re-export", "gA"),
 "termux-sync-cve-2026-141553": (S, "pathlib.Path.open re-export", "gA"),
 "transformers-cve-2026-9856": (S, "Protocol stub PeftConfigLike", "gB"),
 "nbconvert-cve-2026-114140": (S, "base-class no-op", "gA"),
 "dagster-cve-2025-51481": (S, "wrong function (fix in get_notebook_data)", "gA"),
 "prefect-cve-2026-5366": (S, "wrong class (fix in GitRepository)", "gB"),
 "octoprint-cve-2025-58180": (S, "REST client helper, not server code", "gB"),
 "wsgidav-cve-2026-48099": (S, "private path helper", "gB"),
 "apache-airflow-providers-google-cve-2026-49297": (S, "private helper; pinned version already patched", "gB"),
 "pymupdf-cve-2026-3029": (S, "returns bytes; the write is in the CLI", "g2"),
 "wlc-cve-2026-23535": (S, "returns the body; the write is in the CLI", "g2"),
 "magic-wormhole-cve-2026-32116": (S, "cli.go; also needs a relay", "g1"),
 "nltk-cve-2026-12252": (S, "Text.index cannot execute code", "g3"),
 "pymongo-cve-2026-96747": (S, "typing.IO; real effect is an AF_UNIX connect", "g5"),
 "crawlee-cve-2026-46497": (S, "pydantic Request.construct", "g5"),
 "zeep-cve-2026-58501": (S, "Settings class", "g5"),
 "semantic-kernel-cve-2026-25592": (S, "Kernel class (not audited in depth)", "seed + g4"),
 "python-liquid-cve-2026-45017": (W, "read bug, file-write witness", "gA"),
 "thumbor-cve-2026-53502": (W, "read bug, file-write witness", "gB"),
 "xml2rfc-cve-2025-11059": (W, "read bug, file-write witness", "g2"),
 "asyncssh-cve-2026-45309": (W, "read bug, file-write witness", "g1"),
 "llama-index-readers-obsidian-cve-2025-6210": (W, "read bug, file-write witness", "g5"),
 "apache-airflow-cve-2026-45360": (W, "import/exec effect; sink head unresolved", "gB"),
 "virtualenv-cve-2026-115586": (W, "effect only at a later shell activation", "g3"),
 "llama-index-cli-cve-2025-1753": (A, "needs create_llama + a prior ingest", "gB"),
 "pyrofork-cve-2025-67720": (A, "input on the wrong parameter; mocked client", "g2"),
 "pyload-ng-cve-2025-54802": (A, "app cannot call the sink (TypeError)", "g2"),
 "clickmigrate-cve-2026-68549": (A, "needs a 001_x dir the app never creates", "g1, g4"),
 "internetarchive-cve-2025-58438": (E, "needs archive.org (no network)", "g1"),
}
assert set(ROOT) == {c for c, o in out.items() if o == "noeffect"}, set(ROOT) ^ {c for c, o in out.items() if o == "noeffect"}
STAGING = {"clickmigrate-cve-2026-68549"}       # g4 (b): fired through the library; only the staging rule failed
def how(cve):
    if cve in STAGING: return "lib_blocked"
    return "app_or_poc" if fired(cve) else "never"
CATS = [(S, BLUE), (W, VIOLET), (A, YELLOW), (E, NEUTRAL)]
cat_n = collections.Counter(ROOT[c][0] for c in ROOT)
cat_how = {k: collections.Counter(how(c) for c in ROOT if ROOT[c][0] == k) for k, _ in CATS}
cat_att = collections.Counter()
for c in ROOT: cat_att[ROOT[c][0]] += len(attempts(c))
grp_att = {o: sum(len(attempts(c)) for c in by_cve if out[c] == o) for o in ("fixed", "admitted", "nowit")}
n_fired = sum(1 for c in ROOT if fired(c))
print("root:", dict(cat_n), "| how:", {k: dict(v) for k, v in cat_how.items()})
print("attempts:", dict(cat_att), grp_att, "total", sum(cat_att.values()) + sum(grp_att.values()))

# ================================================================ m1: outcome of the 39
fig, ax = plt.subplots(figsize=(9.6, 3.6))
never = sum(1 for c in ROOT if how(c) == "never")
bars = [("Never admitted, never fired\non the fixed release", [(never, CRIT, "effect never fired"),
                                                              (32 - never, "#f0a3a3", "fired, but only via the app or PoC")]),
        ("Effect also fired on\nthe fixed release", [(oc["fixed"], VIOLET, None)]),
        ("Admitted", [(oc["admitted"], GOOD, None)])]
for i, (lab, segs) in enumerate(bars):
    left = 0
    for n, col, _ in segs:
        ax.barh(i, n, left=left, color=col, height=0.6, edgecolor="white", lw=2)
        left += n
    ax.text(left + 0.6, i, f"{left}", va="center", fontsize=13, fontweight="bold", color=INK)
    ax.text(-0.5, i, lab, va="center", ha="right", fontsize=9.4, color=INK)
ax.text(never / 2, 0, f"{never} never fired", ha="center", va="center", color="white", fontsize=8.8, fontweight="bold")
ax.text(never + (32 - never) / 2, 0, f"{32 - never} via app/PoC", ha="center", va="center", color=INK, fontsize=8.4)
ax.text(oc["fixed"] + 3.2, 1, "the app or seed makes the effect on any version", va="center", fontsize=8.6, color=INK2)
ax.text(oc["admitted"] + 3.2, 2, "fpdf2 (SSRF), gitpython (path traversal): 38 samples", va="center", fontsize=8.6, color=INK2)
ax.set_yticks([]); ax.invert_yaxis(); ax.set_xlim(-12, 40); ax.set_xticks([0, 10, 20, 30]); ax.set_xlabel("CVEs")
ax.grid(axis="x", color=GRID, lw=0.8); ax.set_axisbelow(True)
for s in ("top", "right", "left"): ax.spines[s].set_visible(False)
ax.tick_params(length=0)
ax.set_title("Of 39 CVEs V could check, 2 produced samples", loc="left", fontsize=12.5, color=INK, pad=12)
fig.text(0.01, -0.03, "39 = accepted CVEs with a V_dyn witness whose image built. Each seed ran as 2 copies (direct + transitive), "
         "up to 15 SYNTH tries per copy. Admitted = effect on the affected version through the library, and not on the fixed one.",
         fontsize=8.1, color=INK2)
fig.savefig(OUT / "m1-outcome.png", dpi=180, bbox_inches="tight", facecolor="white"); plt.close(fig)

# ================================================================ m2: Sankey
def sankey(ax, cols, links, width=0.038, gap=0.045):
    pos = {}; n = len(cols); xs = [i / (n - 1) for i in range(n)]
    tot = max(sum(v for _, _, v, _, _ in c) for c in cols)
    for x, col in zip(xs, cols):
        avail, y = 1 - gap * (len(col) - 1), 1.0
        for key, label, v, color, side in col:
            h = avail * v / tot
            ax.add_patch(Rectangle((x - width / 2, y - h), width, h, color=color, lw=0)); pos[key] = [x, y, h]
            if side == "l": ax.text(x - width / 2 - 0.012, y - h / 2, f"{v}  {label}", va="center", ha="right", fontsize=9.5, color=INK)
            else: ax.text(x + width / 2 + 0.012, y - h / 2, f"{label}  {v}", va="center", ha="left", fontsize=9.5, color=INK)
            y -= h + gap
    oa = {k: p[1] for k, p in pos.items()}; ib = dict(oa)
    for a, b, v, color in links:
        h = pos[a][2] * v / sum(l[2] for l in links if l[0] == a)
        y0a, y0b = oa[a], ib[b]; oa[a] -= h; ib[b] -= h
        x0, x1 = pos[a][0] + width / 2, pos[b][0] - width / 2; xm = (x0 + x1) / 2
        verts = [(x0, y0a), (xm, y0a), (xm, y0b), (x1, y0b), (x1, y0b - h), (xm, y0b - h), (xm, y0a - h), (x0, y0a - h), (x0, y0a)]
        codes = [Path.MOVETO] + [Path.CURVE4] * 3 + [Path.LINETO] + [Path.CURVE4] * 3 + [Path.CLOSEPOLY]
        ax.add_patch(PathPatch(Path(verts, codes), facecolor=color, alpha=0.32, lw=0))
    return pos
fig, ax = plt.subplots(figsize=(13.2, 5.6))
cols = [[("acc", f"{acc} CVEs accepted", acc, BLUE, "r")],
        [("run", "built, V can check", 39, AQUA, "r"), ("nowit", "no V_dyn witness", nowit, NEUTRAL, "r"),
         ("crash", "image build failed", crash, YELLOW, "r")],
        [("adm", "admitted", 2, GOOD, "l"), ("fix", "effect on fixed release", 5, VIOLET, "l"),
         ("none", "never admitted", 32, CRIT, "l")],
        [(k, k.lower() if k != A else "app can't host the CVE", cat_n[k], col, "r") for k, col in CATS]]
links = [("acc", "run", 39, AQUA), ("acc", "nowit", nowit, NEUTRAL), ("acc", "crash", crash, YELLOW),
         ("run", "adm", 2, GOOD), ("run", "fix", 5, VIOLET), ("run", "none", 32, CRIT)] + \
        [("none", k, cat_n[k], col) for k, col in CATS]
pos = sankey(ax, cols, links)
fx, fy, fh = pos["fix"]; gx = fx + 0.038 / 2 + 0.055
ax.add_patch(FancyArrowPatch((fx + 0.019, fy), (gx, fy), arrowstyle="-", lw=1.0, color=VIOLET, ls=(0, (2, 2))))
ax.add_patch(Rectangle((gx, fy - 0.0425), 0.05, 0.085, facecolor="none", edgecolor=VIOLET, lw=1.4, ls=(0, (3, 2))))
ax.text(gx + 0.025, fy, "0", ha="center", va="center", color=VIOLET, fontsize=13, fontweight="bold")
ax.text(gx + 0.025, fy + 0.0625, "of which harmless\ninput crashed", ha="center", va="bottom", fontsize=8.4, color=INK2)
ax.set_xlim(-0.03, 1.42); ax.set_ylim(-0.06, 1.06); ax.axis("off")
ax.set_title("From accepted CVE to sample, and why 32 were never admitted (steps 20 + 50)", loc="left", fontsize=12.5, color=INK, pad=12)
ax.text(0, -0.055, f"CVEs; a seed's two copies count once. Root cause per CVE from the investigators' reports. {cat_n[S] + cat_n[W]} of 32 are seed "
        "faults (harvester). The 5 fixed-release rejections all fired on the patched version; the harmless input crashed in none of them.",
        transform=ax.transAxes, fontsize=8.2, color=INK2, va="top")
fig.savefig(OUT / "m2-sankey.png", dpi=180, bbox_inches="tight", facecolor="white"); plt.close(fig)

# ================================================================ m3: root cause of the 32, split by what V saw
HOW = [("never", "effect never fired", 1.0), ("app_or_poc", "fired via the app or PoC (V right to reject)", 0.45),
       ("lib_blocked", "fired via the library, blocked by the staging rule", 0.0)]
fig, ax = plt.subplots(figsize=(10.4, 3.7))
for i, (k, col) in enumerate(CATS):
    left = 0
    for hk, _, alpha in HOW:
        n = cat_how[k][hk]
        if not n: continue
        fc = col if hk == "never" else ("white" if hk == "lib_blocked" else col)
        ax.barh(i, n, left=left, color=fc, alpha=1 if hk != "app_or_poc" else 0.45, height=0.6,
                edgecolor=col if hk == "lib_blocked" else "white", lw=2 if hk != "lib_blocked" else 1.6,
                hatch="///" if hk == "lib_blocked" else None)
        left += n
    ax.text(left + 0.3, i, f"{cat_n[k]}", va="center", fontsize=12, fontweight="bold", color=INK)
    ax.text(left + 1.5, i, f"{cat_att[k]} rejected tries", va="center", fontsize=8.6, color=INK2)
    ax.text(-0.3, i, k, va="center", ha="right", fontsize=9.6, color=INK)
ax.set_yticks([]); ax.invert_yaxis(); ax.set_xlim(-6.5, 27); ax.set_xticks([0, 5, 10, 15, 20]); ax.set_xlabel("CVEs")
ax.grid(axis="x", color=GRID, lw=0.8); ax.set_axisbelow(True)
for s in ("top", "right", "left"): ax.spines[s].set_visible(False)
ax.tick_params(length=0)
hs = [Rectangle((0, 0), 1, 1, color=INK2), Rectangle((0, 0), 1, 1, color=INK2, alpha=0.45),
      Rectangle((0, 0), 1, 1, facecolor="white", edgecolor=INK2, hatch="///")]
ax.legend(hs, [h[1] for h in HOW], frameon=False, fontsize=8.4, loc="lower right", bbox_to_anchor=(1.0, 0.02))
ax.set_title(f"Why 32 CVEs were never admitted: {cat_n[S] + cat_n[W]} are seed faults", loc="left", fontsize=12.5, color=INK, pad=12)
fig.text(0.01, -0.04, f"One root cause per CVE, from the investigators' reports. {n_fired} of 32 fired the effect at least once; in all but "
         "clickmigrate the app or the PoC made it, and V rejected it correctly. clickmigrate (4 tries) fired through the library and failed "
         "only because the PoC created a directory the app should have made.", fontsize=8.1, color=INK2)
fig.savefig(OUT / "m3-root-cause.png", dpi=180, bbox_inches="tight", facecolor="white"); plt.close(fig)

# ================================================================ m4: what the rejected PoCs were spent on
rows = [(k, cat_att[k], cat_n[k], col) for k, col in CATS] + \
       [("Fixed-release group", grp_att["fixed"], oc["fixed"], VIOLET),
        ("No-witness run (alerta)", grp_att["nowit"], 1, "#cfcfcf"),
        ("Before admission (fpdf2, gitpython)", grp_att["admitted"], 2, GOOD)]
total = sum(r[1] for r in rows)
fig, ax = plt.subplots(figsize=(10.6, 4.1))
for i, (lab, att, n, col) in enumerate(rows):
    ax.barh(i, att, color=col, height=0.6, edgecolor="white", lw=1.5)
    ax.text(att + 6, i, f"{att}", va="center", fontsize=11.5, fontweight="bold", color=INK)
    ax.text(att + 55, i, f"{n} CVE{'s' if n > 1 else ''}  ·  ~{att / n / 2:.0f} {'try' if round(att / n / 2) == 1 else 'tries'} per copy",
            va="center", fontsize=8.6, color=INK2)
    ax.text(-6, i, lab, va="center", ha="right", fontsize=9.4, color=INK)
ax.set_yticks([]); ax.invert_yaxis(); ax.set_xlim(-190, 560); ax.set_xticks([0, 100, 200, 300, 400]); ax.set_xlabel("rejected SYNTH attempts")
ax.grid(axis="x", color=GRID, lw=0.8); ax.set_axisbelow(True)
for s in ("top", "right", "left"): ax.spines[s].set_visible(False)
ax.tick_params(length=0)
seed_share = (cat_att[S] + cat_att[W]) / total
ax.set_title(f"Where the {total} rejected PoCs went: {seed_share:.0%} on seeds that could not work", loc="left", fontsize=12.5, color=INK, pad=12)
fig.text(0.01, -0.03, "Each rejected attempt is one LLM-written app + PoC that V turned down. Every seed ran as 2 copies. No retry recovered "
         "a wrong-sink or wrong-witness seed: none of their 54 copies was admitted, and 25 of them used the full 15 tries.",
         fontsize=8.1, color=INK2)
fig.savefig(OUT / "m4-poc-cost.png", dpi=180, bbox_inches="tight", facecolor="white"); plt.close(fig)

json.dump({"root_counts": dict(cat_n), "root_attempts": dict(cat_att), "how": {k: dict(v) for k, v in cat_how.items()},
           "n_fired": n_fired, "group_attempts": grp_att, "total_rejected": total,
           "root": {c: list(v) + [how(c), len(attempts(c))] for c, v in ROOT.items()}},
          open(OUT / "meeting-numbers.json", "w"), indent=1)
print("ok; total rejected", total)
