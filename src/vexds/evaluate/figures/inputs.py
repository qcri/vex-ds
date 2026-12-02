"""The inputs file of `vexds report figure`: one JSON file names every data path a figure reads.

Format (`configs/paper-figures/inputs-<date>.json` is the data of record):

    {
      "format": "vexds-figure-inputs/1",
      "description": "free text: which runs these are",
      "paths": {"nat-released": "/abs/or/relative/dir", ...},
      "about": {"nat-released": "free text: what the path holds and which command wrote it", ...}
    }

Only `paths` is read. A relative path is relative to the inputs file's folder; an absolute one is used as written
(it appears as written in the figure's source line and notes). Keys are `<tool>-<version>` for `vexds report rq3`
JSON folders (tool: nat, nat-subset, owasp, ...; version: a `figlib.VERSIONS` key) and short names for other files;
the README of this package lists them.
"""
from __future__ import annotations

import json
import shlex
from dataclasses import dataclass, field
from pathlib import Path

FORMAT = "vexds-figure-inputs/1"


class FigureError(Exception):
    """A figure cannot be built (bad inputs file, missing input, failed assertion on the data)."""


@dataclass
class Inputs:
    file: Path                                      # the inputs file
    paths: dict[str, Path]
    name: str = ""                                  # the figure being built
    argv: list[str] | None = None                   # `vexds report figure` arguments, for the header
    used: list[str] = field(default_factory=list)   # keys read so far, in order

    @classmethod
    def load(cls, file: Path | str, name: str = "", argv: list[str] | None = None) -> "Inputs":
        file = Path(file)
        try:
            raw = json.loads(file.read_text())
        except (OSError, ValueError) as e:
            raise FigureError(f"inputs file {file}: {e}") from e
        if not isinstance(raw, dict) or not isinstance(raw.get("paths"), dict):
            raise FigureError(f"inputs file {file}: needs a \"paths\" object (key -> path)")
        if raw.get("format", FORMAT) != FORMAT:
            raise FigureError(f"inputs file {file}: format {raw['format']!r}, expected {FORMAT!r}")
        paths = {}
        for k, v in raw["paths"].items():
            if not isinstance(v, str) or not v:
                raise FigureError(f"inputs file {file}: path of {k!r} must be a non-empty string")
            paths[k] = Path(v) if Path(v).is_absolute() else file.parent / v
        return cls(file=file, paths=paths, name=name, argv=argv)

    def get(self, key: str) -> Path:
        """A required input: it must be in the file and exist."""
        if key not in self.paths:
            raise FigureError(f"{self.name or 'figure'} needs input {key!r}, which {self.file} does not name")
        p = self.paths[key]
        if not p.exists():
            raise FigureError(f"input {key!r} = {p} (from {self.file}) does not exist")
        self.used.append(key)
        return p

    def opt(self, key: str) -> Path | None:
        """An optional input (a check): None when the file does not name it."""
        return self.get(key) if key in self.paths else None

    def command(self) -> str:
        """The exact command that builds this figure from this inputs file."""
        argv = self.argv if self.argv is not None else [self.name, "--inputs", str(self.file)]
        return "vexds report figure " + " ".join(shlex.quote(a) for a in argv)
