#!/usr/bin/env python3
"""Shared statistics for the RQ scripts -- one implementation, one test target.

  wilson_ci / rate   binomial proportion with a Wilson 95% CI
  cohens_kappa       two-rater agreement with chance correction
                     (+ deterministic percentile-bootstrap CI on kappa itself)
  landis_koch        the conventional kappa band labels
  mcnemar            paired-flip test: continuity-corrected chi^2 + EXACT
                     two-sided binomial p (the small-sample form)

Stdlib only: everything is closed-form or a seeded resampling loop, so the
artifact recomputes without scipy/sklearn. Previously wilson_ci/cohens_kappa
were duplicated across run_relabel.py and table6.py and McNemar existed only
in a hand computation; this module is now the single source.
"""

from __future__ import annotations

import math
import random

Z95 = 1.959963984540054  # two-sided 95%


def wilson_ci(k: int, n: int, z: float = Z95) -> tuple[float, float]:
    """Wilson score 95% CI for a binomial proportion k/n. Implemented directly."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    z2 = z * z
    denom = 1 + z2 / n
    center = (p + z2 / (2 * n)) / denom
    margin = (z * math.sqrt((p * (1 - p) + z2 / (4 * n)) / n)) / denom
    return (max(0.0, center - margin), min(1.0, center + margin))


def rate(k: int, n: int) -> dict:
    """A rate as value + raw n/d + Wilson 95% CI (the paper's reporting rule)."""
    lo, hi = wilson_ci(k, n)
    return {
        "value": round(k / n, 4) if n else None,
        "raw": f"{k}/{n}",
        "wilson95": [round(lo, 4), round(hi, 4)],
    }


def landis_koch(k: float) -> str:
    if k < 0.0:
        return "poor (<0)"
    if k <= 0.20:
        return "slight"
    if k <= 0.40:
        return "fair"
    if k <= 0.60:
        return "moderate"
    if k <= 0.80:
        return "substantial"
    return "almost perfect"


def _kappa_point(a: list[str], b: list[str]) -> float | None:
    """Unrounded kappa for aligned label vectors; None when undefined
    (p_e == 1: both raters degenerate on one shared category, so the chance
    correction is 0/0 -- previously misreported as 1.0)."""
    n = len(a)
    cats = set(a) | set(b)
    p_o = sum(x == y for x, y in zip(a, b)) / n
    p_e = sum((a.count(c) / n) * (b.count(c) / n) for c in cats)
    if p_e == 1.0:
        return None
    return (p_o - p_e) / (1 - p_e)


def cohens_kappa(rater_a: list[str], rater_b: list[str], *,
                 bootstrap_reps: int = 10_000, bootstrap_seed: int = 0) -> dict:
    """Cohen's kappa over two aligned label vectors on a shared category set.

    Reporting: the Wilson CI stays attached to the RAW agreement p_o (a
    binomial), and kappa gets its own percentile-bootstrap 95% CI
    (`kappa_ci95`, seeded => deterministic) -- the two intervals answer
    different questions and are labeled apart. kappa is None with band
    "undefined (single shared category)" in the degenerate p_e == 1 case.
    """
    n = len(rater_a)
    if n == 0:
        return {"kappa": None, "p_o": None, "n_agree": 0, "n": 0, "categories": []}
    cats = sorted(set(rater_a) | set(rater_b))
    agree = sum(1 for a, b in zip(rater_a, rater_b) if a == b)
    p_o = agree / n
    a_marg = {c: rater_a.count(c) / n for c in cats}
    b_marg = {c: rater_b.count(c) / n for c in cats}
    p_e = sum(a_marg[c] * b_marg[c] for c in cats)
    kappa = _kappa_point(list(rater_a), list(rater_b))
    lo, hi = wilson_ci(agree, n)
    out = {
        "kappa": round(kappa, 4) if kappa is not None else None,
        "band": (landis_koch(kappa) if kappa is not None
                 else "undefined (single shared category)"),
        "p_o": round(p_o, 4),
        "p_o_raw": f"{agree}/{n}",
        "p_o_wilson95": [round(lo, 4), round(hi, 4)],
        "p_e": round(p_e, 4),
        "n_agree": agree,
        "n": n,
        "categories": cats,
    }
    if kappa is not None and bootstrap_reps:
        rng = random.Random(bootstrap_seed)
        pairs = list(zip(rater_a, rater_b))
        ks = []
        for _ in range(bootstrap_reps):
            resample = [pairs[rng.randrange(n)] for _ in range(n)]
            k = _kappa_point([p[0] for p in resample], [p[1] for p in resample])
            if k is not None:  # degenerate resample: dropped, counted below
                ks.append(k)
        if ks:
            ks.sort()
            out["kappa_ci95"] = [round(ks[int(0.025 * len(ks))], 4),
                                 round(ks[min(len(ks) - 1, int(0.975 * len(ks)))], 4)]
            out["kappa_ci_method"] = (
                f"percentile bootstrap over pairs, {bootstrap_reps} reps, "
                f"seed {bootstrap_seed}, {bootstrap_reps - len(ks)} degenerate "
                f"resamples dropped")
    return out


def mcnemar(b: int, c: int) -> dict:
    """McNemar test over discordant pair counts (b = flips one way, c = the
    other). chi2 uses Edwards' continuity correction; the p-value is the EXACT
    two-sided binomial (sign test), the right form at the ~20-pair scale where
    the chi^2 asymptotics do not hold."""
    nd = b + c
    if nd == 0:
        return {"b": b, "c": c, "n_discordant": 0, "chi2_cc": None,
                "p_exact_two_sided": None, "note": "no discordant pairs"}
    chi2 = (abs(b - c) - 1) ** 2 / nd
    m = max(b, c)
    p = 2 * sum(math.comb(nd, k) for k in range(m, nd + 1)) / 2 ** nd
    return {"b": b, "c": c, "n_discordant": nd,
            "chi2_cc": round(chi2, 4),
            "p_exact_two_sided": round(min(1.0, p), 4)}
