"""Readable, citable labels for a CWE, from MITRE's CWE and CAPEC catalogues.

`resources/cwe_catalog.json` holds, for every CWE weakness: its name, status,
Common Consequences (scope and impact, MITRE's fixed vocabulary) and related
CAPEC attack patterns (id and name), plus the catalogue versions so every label
can be cited. It is generated, never edited by hand: `vexds seed import-cwe`
downloads the catalogues (or reads local copies) and rewrites it.

The consequences are what a weakness *can* lead to, not what a given exploit
shows: MITRE's CWE-502 entry does not list code execution, though our
deserialization exploits run code. What a run demonstrated is the V_dyn witness
(issue #19).
"""

from __future__ import annotations

import argparse
import io
import json
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from functools import lru_cache
from pathlib import Path

from ..paths import RESOURCES

CATALOG = RESOURCES / "cwe_catalog.json"
# Versioned releases, so a rebuild reproduces the committed catalogue; pass the
# `_latest` URLs (or newer versions) explicitly to move to a new release.
CWE_URL = "https://cwe.mitre.org/data/xml/cwec_v4.20.xml.zip"
CAPEC_URL = "https://capec.mitre.org/data/xml/capec_v3.9.xml"
_CWE_NS = "{http://cwe.mitre.org/cwe-7}"
_CAPEC_NS = "{http://capec.mitre.org/capec-3}"


def _read(src: str) -> bytes:
    """A local path or a URL; a .zip is unpacked to its single XML file."""
    if src.startswith(("http://", "https://")):
        req = urllib.request.Request(src, headers={"User-Agent": "vexds"})
        with urllib.request.urlopen(req, timeout=120) as r:
            data = r.read()
    else:
        data = Path(src).read_bytes()
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            xml = [n for n in z.namelist() if n.endswith(".xml")]
            data = z.read(xml[0])
    return data


def build_catalog(cwe_xml: bytes, capec_xml: bytes) -> dict:
    capec = ET.fromstring(capec_xml)
    capec_names = {a.get("ID"): a.get("Name") for a in capec.iter(f"{_CAPEC_NS}Attack_Pattern")}
    cwe = ET.fromstring(cwe_xml)
    entries = {}
    for w in cwe.iter(f"{_CWE_NS}Weakness"):
        consequences = []
        for c in w.findall(f"{_CWE_NS}Common_Consequences/{_CWE_NS}Consequence"):
            consequences.append({
                "scope": [s.text for s in c.findall(f"{_CWE_NS}Scope") if s.text],
                "impact": [i.text for i in c.findall(f"{_CWE_NS}Impact") if i.text],
            })
        caps = [r.get("CAPEC_ID") for r in
                w.findall(f"{_CWE_NS}Related_Attack_Patterns/{_CWE_NS}Related_Attack_Pattern")]
        entries[f"CWE-{w.get('ID')}"] = {
            "name": w.get("Name"),
            "status": w.get("Status"),
            "consequences": consequences,
            "capec": [{"id": f"CAPEC-{c}", "name": capec_names.get(c)} for c in caps],
        }
    return {
        "source": {
            "cwe": {"name": cwe.get("Name"), "version": cwe.get("Version"), "date": cwe.get("Date"),
                    "url": "https://cwe.mitre.org/"},
            "capec": {"name": capec.get("Name"), "version": capec.get("Version"),
                      "date": capec.get("Date"), "url": "https://capec.mitre.org/"},
            "generated_by": "vexds seed import-cwe",
        },
        "cwe": dict(sorted(entries.items(), key=lambda kv: int(kv[0].split("-")[1]))),
    }


@lru_cache(maxsize=1)
def catalog() -> dict:
    return json.loads(CATALOG.read_text())


def normalize(cwe: str) -> str:
    """'cwe-78', '78', ' CWE-78 ' -> 'CWE-78'; anything else is returned stripped."""
    c = cwe.strip()
    num = c[4:] if c[:4].upper() == "CWE-" else c
    return f"CWE-{int(num)}" if num.isdigit() else c


def labels(cwes: list[str]) -> dict:
    """The MITRE labels for a seed's CWEs, as written into samples.

    {"catalog": {"cwe": "4.20", "capec": "3.9"},
     "weaknesses": [{"id", "name", "consequences": [...], "capec": [...]}, ...]}
    CWEs the catalogue does not hold as weaknesses (NVD placeholders, CWE
    categories such as CWE-1035) are listed with only their id.
    """
    cat = catalog()
    out = []
    for c in (normalize(c) for c in cwes):
        e = cat["cwe"].get(c)
        out.append({"id": c, **({k: e[k] for k in ("name", "status", "consequences", "capec")} if e else {})})
    src = cat["source"]
    return {"catalog": {"cwe": src["cwe"]["version"], "capec": src["capec"]["version"]},
            "weaknesses": out}


def import_main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vexds seed import-cwe",
        description="Rebuild resources/cwe_catalog.json from MITRE's CWE and CAPEC catalogues "
                    "(the versioned releases the committed file was built from by default, "
                    "CWE 4.20 and CAPEC 3.9; pass newer URLs or local copies to update).")
    ap.add_argument("--cwe", default=CWE_URL, help=f"CWE XML or .zip, path or URL (default {CWE_URL})")
    ap.add_argument("--capec", default=CAPEC_URL, help=f"CAPEC XML, path or URL (default {CAPEC_URL})")
    ap.add_argument("--out", type=Path, default=CATALOG)
    a = ap.parse_args(argv)
    cat = build_catalog(_read(a.cwe), _read(a.capec))
    a.out.write_text(json.dumps(cat, indent=1, ensure_ascii=False) + "\n")
    src = cat["source"]
    print(f"wrote {a.out}: {len(cat['cwe'])} weaknesses, CWE {src['cwe']['version']} "
          f"({src['cwe']['date']}), CAPEC {src['capec']['version']} ({src['capec']['date']})")
    return 0
