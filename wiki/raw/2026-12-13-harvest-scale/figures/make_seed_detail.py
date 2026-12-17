"""What exactly is wrong with the 16 'seed: wrong sink/witness' CVEs. Two Sonnet auditors resolved each
fq_call in the pinned release and diffed the fix commit (seed-sink-investigation-2026-12-16/out/*.md).
9 precise sub-problems in 4 higher-order faults. Run with vizenv python."""
import pathlib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle

OUT = pathlib.Path(__file__).parent
INK, INK2, GRID = "#191919", "#666666", "#e7e7e7"
G1, G2, G3, G4 = "#257de0", "#7fb1ee", "#6a4ce2", "#f2a600"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": "#c2c2c2",
                     "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2})

# (meta header, color, [(sub-label, count, example CVEs)])
GROUPS = [
    ("Wrong sink: the named symbol is not vulnerable code  —  7", G1, [
        ("stdlib / typing re-export (Path, IO.write)", 3, "datamodel-code-gen, litellm, termux-sync"),
        ("Protocol / base-class no-op (stub)", 2, "transformers, nbconvert"),
        ("exception class", 1, "mlflow (MlflowException)"),
        ("UI-component constructor", 1, "gradio (FileExplorer)")]),
    ("Wrong sink: real code, but not where the bug is  —  5", G2, [
        ("a real function, but not where the bug is", 3, "dagster, prefect, octoprint"),
        ("private helper below the public sink", 2, "wsgidav, airflow-google")]),
    ("Wrong witness: sink about right, wrong effect kind  —  3", G3, [
        ("read bug judged by a file-write witness", 2, "python-liquid, thumbor"),
        ("exec/import effect, file-write witness", 1, "apache-airflow (CWE-502)")]),
    ("App can't host the CVE: a needed step left off  —  1", G4, [
        ("needs a config/victim step SYNTH left off", 1, "llama-index-cli")]),
]

rows, heads = [], []       # rows: (y, sub, n, color, ex) ; heads: (y, text, color)
y = 0.0
for head, col, subs in GROUPS:
    heads.append((y + 0.55, head, col))
    y -= 1.0
    for sub, n, ex in subs:
        rows.append((y, sub, n, col, ex))
        y -= 1.0
    y -= 0.35

fig, ax = plt.subplots(figsize=(11.6, 6.0))
for yy, sub, n, col, ex in rows:
    ax.barh(yy, n, color=col, height=0.62, edgecolor="white", lw=1.5)
    ax.text(n + 0.07, yy, f"{n}", va="center", ha="left", fontsize=11, color=INK, fontweight="bold")
    ax.text(n + 0.33, yy, ex, va="center", ha="left", fontsize=8.6, color=INK2)
    ax.text(-0.07, yy, sub, va="center", ha="right", fontsize=9.3, color=INK)
for yy, text, col in heads:
    ax.text(-3.02, yy, text, va="center", ha="left", fontsize=9.6, color=col, fontweight="bold")
ax.set_xlim(-3.05, 5.2); ax.set_xticks([0, 1, 2, 3])
ax.set_ylim(y + 0.6, 1.3)
ax.set_xlabel("CVEs")
ax.grid(axis="x", color=GRID, lw=0.8); ax.set_axisbelow(True)
for s in ("top", "right", "left"): ax.spines[s].set_visible(False)
ax.tick_params(length=0); ax.set_yticks([])
ax.set_title("16 seeds audited against their fix commits: what exactly is wrong",
             loc="left", color=INK, fontsize=12.5, pad=12, x=-0.26)
fig.text(0.005, -0.015,
         "Each fq_call resolved in the pinned release and compared with the function the fix commit changed (2 auditors, 16/16). "
         "Across the 16: 5 are file-read bugs a file-write witness can never see (file_read exists but facts.py:125 never picks it); "
         "4 name a sink head that does not import in the pinned release; airflow-google's 'affected' 22.2.0 already contains the fix.",
         fontsize=8.0, color=INK2, ha="left")
fig.savefig(OUT / "m5-seed-audit.png", dpi=180, bbox_inches="tight", facecolor="white")
print("ok ->", OUT / "m5-seed-audit.png")
