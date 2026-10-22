# Transitive taint with the libraries in the database: peddie-hacks -> abjad -> ply (2026-10-21)

App A `mmilunicmobile/peddie-hacks-2024` @ `1a99e9ff3d8ee17512981b71bd3f67285bbedc5e` (`backend/`),
B `abjad 3.19`, C `ply 3.11` (`pip install --no-deps --target`, not run). One CodeQL database over
`app/` + `abjad/` + `ply/`. Static only. Generated with
`make_qll.py --sink abjad.Voice --sink ply.yacc.yacc:picklefile --sink pickle.load`.

| Sink | Request input `q` (FastAPI route, `app/app.py:227`) reaches it? |
|---|---|
| S1, A -> B: `abjad.Voice(rhythmString)`, `app/app.py:185` | yes (`Remote.csv`) |
| S2, B -> C, the dangerous argument: `ply.yacc.yacc(picklefile=...)`, `abjad/parsers/base.py:66` | no |
| S3, C's dangerous call: `pickle.load(in_f)`, `ply/yacc.py:2011-2018` | no from the request; with every threat model (`AnyInput.csv`) its data comes from a **file** source, `open(...)` at `ply/yacc.py:2009` |

Matches Cathrine's manual reading (`wiki/raw/2026-10-14-transitive-pilot-ply-reach/` on
`claude/transitive-discovery`): the request controls the text abjad parses, not the pickle file
(abjad's cache under `$HOME/.abjad`), a VCCA shape. A sink at A's call into B (S1) would have
called it a candidate affected; with B and C in the database and C's dangerous argument as the
sink, CodeQL separates "input reaches the library" from "input controls the dangerous argument".
A "no" is reliable here because the hop was read by hand; in general a missing path is unknown.
