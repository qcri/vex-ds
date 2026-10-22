"""Benign check: does WeasyPrint's font subsetting run fontTools' SVG-table code?
Builds a tiny font whose SVG table holds plain rectangles (no entities), renders "AB" with it,
and logs every call into fontTools/subset/svg.py."""
import collections, json, sys, tempfile, os
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import newTable
from fontTools.ttLib.tables.S_V_G_ import SVGDocument
import weasyprint, fontTools

def box():
    p = TTGlyphPen(None); p.moveTo((0, 0)); p.lineTo((0, 500)); p.lineTo((500, 500)); p.lineTo((500, 0)); p.closePath()
    return p.glyph()
d = tempfile.mkdtemp(); font = os.path.join(d, "t.ttf")
fb = FontBuilder(1000, isTTF=True)
fb.setupGlyphOrder([".notdef", "A", "B"]); fb.setupCharacterMap({65: "A", 66: "B"})
fb.setupGlyf({g: box() for g in (".notdef", "A", "B")}); fb.setupHorizontalMetrics({g: (600, 0) for g in (".notdef", "A", "B")})
fb.setupHorizontalHeader(ascent=800, descent=-200); fb.setupNameTable({"familyName": "T", "styleName": "Regular"})
fb.setupOS2(); fb.setupPost()
svg = newTable("SVG ")
svg.docList = [SVGDocument('<svg xmlns="http://www.w3.org/2000/svg"><g id="glyph1"><rect width="500" height="500"/></g>'
                           '<g id="glyph2"><rect width="400" height="400"/></g></svg>', 1, 2, False)]
fb.font["SVG "] = svg; fb.save(font)

calls = collections.Counter()
def prof(frame, event, arg):
    if event == "call" and frame.f_code.co_filename.endswith(os.path.join("fontTools", "subset", "svg.py")):
        calls[frame.f_code.co_name] += 1
html = f'<style>@font-face{{font-family:T;src:url(file://{font})}} body{{font-family:T}}</style><p>AB</p>'
sys.setprofile(prof)
pdf = weasyprint.HTML(string=html).write_pdf()
sys.setprofile(None)
print(json.dumps({"weasyprint": weasyprint.__version__, "fonttools": fontTools.version,
                  "lxml": __import__("lxml.etree").etree.__version__, "pdf_bytes": len(pdf),
                  "svg_subset_calls": dict(calls)}, indent=1))
