"""Interval estimates used by the evaluation (SPEC-001 Gathering Results v1.1 §7.2).

Proportions use the Wilson score interval, which behaves sensibly for the
small samples and 0% / 100% results typical of early evaluation. Event rates
(false-alert episodes per endpoint-week) use the exact Poisson (Garwood)
interval over the observed exposure.
"""
from __future__ import annotations

import math

Z95 = 1.959963984540054


def wilson(k: int, n: int, z: float = Z95) -> tuple[float, float] | None:
    """Wilson score interval for k successes in n trials; None when n == 0."""
    if n <= 0:
        return None
    if not 0 <= k <= n:
        raise ValueError(f"successes {k} outside 0..{n}")
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def proportion(k: int, n: int) -> dict:
    """Point estimate with counts and its Wilson interval, in the shape every report uses."""
    ci = wilson(k, n)
    return {"numerator": k, "denominator": n, "value": (k / n) if n else None,
            "ci95": list(ci) if ci else None, "ci_method": "wilson" if ci else None}


def garwood(count: int, exposure: float, alpha: float = 0.05) -> tuple[float, float] | None:
    """Exact Poisson interval for a rate: count events over `exposure` units (e.g. endpoint-weeks)."""
    if exposure <= 0:
        return None
    from scipy.stats import chi2  # scipy ships with scikit-learn, already a ModelLab requirement
    lo = 0.0 if count == 0 else chi2.ppf(alpha / 2, 2 * count) / 2
    hi = chi2.ppf(1 - alpha / 2, 2 * (count + 1)) / 2
    return float(lo) / exposure, float(hi) / exposure


def nearest_rank(values: list[float], q: float) -> float | None:
    """Nearest-rank percentile (q in 0..100): always one of the observed values."""
    if not values:
        return None
    s = sorted(values)
    rank = max(1, math.ceil(q / 100 * len(s)))
    return s[rank - 1]
