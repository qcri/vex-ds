"""Shared SVG drawing helpers for the seed-anatomy and harvester-rethink diagrams (rsvg-convert to PNG)."""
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


