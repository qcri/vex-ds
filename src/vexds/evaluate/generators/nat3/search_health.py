"""vexds nat3 search-health: is the web search of the *-searxng entries working?

Reads GET /usage of the Tavily shim (tavily_shim.py v2, http://127.0.0.1:8091 by default, or
$VEXDS_SHIM_URL) and refuses (exit 1) when
  - the shim does not answer, or is not the version the entry names (`tavily_shim vN` in its
    generator_version, with --generator);
  - search is degraded: SHIM_MAX_ENGINE_FAILURES searches in a row came back empty with
    unresponsive engines (the shim then answers 503);
  - the recent zero-result rate is above --max-zero-rate (default 0.5) over at least
    --min-searches searches (default 10). Healthy SearXNG runs had about 10% empty
    searches; the 2026-11-24 pilot, with its engines suspended, 57 of 58 in ten minutes.

`vexds nat3 run` makes the same check before every sample of an entry that requires the
shim, and stops the run (exit 3) when it fails, so no sample is scored without search.
A shell loop can call this command between samples or phases.

Usage:
    vexds nat3 search-health [--generator nat3-...-searxng-...] [--url URL]
                             [--max-zero-rate 0.5] [--min-searches 10] [--json]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import urllib.request

SHIM_CONTAINER = "vexds-tavily-shim"
DEFAULT_URL = "http://127.0.0.1:8091"
MAX_ZERO_RATE = 0.5
MIN_SEARCHES = 10


def shim_url() -> str:
    return os.environ.get("VEXDS_SHIM_URL", DEFAULT_URL).rstrip("/")


def shim_version_of(generator_version: str) -> str | None:
    """The shim version an entry names ("... via vexds tavily_shim v2 ..." -> "2")."""
    m = re.search(r"tavily_shim v(\d+)", generator_version or "")
    return m.group(1) if m else None


def uses_shim(spec) -> bool:
    return SHIM_CONTAINER in (spec.raw.get("requires_containers") or [])


def fetch_usage(url: str | None = None, timeout: float = 5.0) -> dict:
    with urllib.request.urlopen((url or shim_url()) + "/usage", timeout=timeout) as r:
        return json.loads(r.read())


def problems(usage: dict, want_version: str | None = None, max_zero_rate: float = MAX_ZERO_RATE,
             min_searches: int = MIN_SEARCHES) -> list[str]:
    """Why search is not fit to score with (empty when it is)."""
    out = []
    have = str(usage.get("shim"))
    if want_version is not None and have != want_version:
        out.append(f"the shim is v{have}, the entry names tavily_shim v{want_version}: restart it "
                   "from this checkout (configs/nat/searxng/compose.yml)")
    st = usage.get("search")
    if st is None:                                         # a v1 shim
        return out + ["the shim reports no search statistics: run tavily_shim v2 or later"]
    if st.get("degraded"):
        out.append(f"search degraded: {st.get('consecutive_engine_failures')} searches in a row came "
                   f"back empty with unresponsive engines ({_engines(st)})")
    recent = st.get("recent") or {}
    n, rate = recent.get("searches") or 0, recent.get("zero_rate")
    if n >= min_searches and rate is not None and rate > max_zero_rate:
        out.append(f"{recent.get('empty')} of the last {n} searches returned no results "
                   f"(zero rate {rate:.2f} > {max_zero_rate}; unresponsive: {_engines(st)})")
    return out


def _engines(st: dict) -> str:
    eng = st.get("unresponsive_engines") or {}
    return ", ".join(f"{k} x{v}" for k, v in list(eng.items())[:6]) or "none reported"


def summary(usage: dict) -> str:
    st = usage.get("search") or {}
    recent = st.get("recent") or {}
    rate = recent.get("zero_rate")
    return (f"shim v{usage.get('shim')}: {st.get('searches', '?')} searches, {st.get('empty', '?')} empty "
            f"({st.get('engine_failure_empty', '?')} with unresponsive engines), recent zero rate "
            f"{'-' if rate is None else f'{rate:.2f}'} over {recent.get('searches', 0)}, "
            f"unresponsive: {_engines(st)}")


def check(url: str | None = None, want_version: str | None = None,
          max_zero_rate: float = MAX_ZERO_RATE, min_searches: int = MIN_SEARCHES
          ) -> tuple[bool, str]:
    """(healthy, one line) for the shim at `url`."""
    try:
        usage = fetch_usage(url)
    except Exception as e:                                 # noqa: BLE001 - reported
        return False, f"the shim at {url or shim_url()} does not answer: {e}"
    bad = problems(usage, want_version, max_zero_rate, min_searches)
    return (not bad), ("; ".join(bad) if bad else summary(usage))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--generator", help="check the shim version this entry names")
    ap.add_argument("--url", default=None, help=f"shim URL (default $VEXDS_SHIM_URL or {DEFAULT_URL})")
    ap.add_argument("--max-zero-rate", type=float, default=MAX_ZERO_RATE)
    ap.add_argument("--min-searches", type=int, default=MIN_SEARCHES)
    ap.add_argument("--json", action="store_true", help="print the shim's /usage document too")
    args = ap.parse_args(argv)
    want = None
    if args.generator:
        from vexds.evaluate.generators.registry import load_generator
        want = shim_version_of(load_generator(args.generator).generator_version)
    ok, line = check(args.url, want, args.max_zero_rate, args.min_searches)
    print(("SEARCH-OK " if ok else "SEARCH-UNHEALTHY ") + line, flush=True)
    if args.json:
        try:
            print(json.dumps(fetch_usage(args.url), indent=1))
        except Exception:                                  # noqa: BLE001
            pass
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
