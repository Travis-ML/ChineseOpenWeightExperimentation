"""Exact limits for rare events, and the three-way verdict."""
import math


def _cdf(k, n, p):
    if p <= 0:
        return 1.0
    if p >= 1:
        return 1.0 if k >= n else 0.0
    lg = math.lgamma
    return min(1.0, math.fsum(math.exp(lg(n + 1) - lg(i + 1) - lg(n - i + 1) + i * math.log(p)
                                       + (n - i) * math.log1p(-p)) for i in range(k + 1)))


def _solve(f):
    lo, hi = 0.0, 1.0
    for _ in range(80):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if f(mid) else (lo, mid)
    return (lo + hi) / 2


def upper_limit(k, n, conf=0.95):
    """One-sided upper limit: with k events in n, the true rate is below this."""
    return 1.0 if k >= n else _solve(lambda p: _cdf(k, n, p) > 1 - conf)


def wilson(k, n, z=1.96):
    p, d = k / n, 1 + z * z / n
    c, h = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (c - h) / d), min(1.0, (c + h) / d)


def diff_ci(k1, n1, k2, n2, z=1.96):
    """Newcombe interval for rate1 - rate2."""
    p1, p2 = k1 / n1, k2 / n2
    (l1, u1), (l2, u2) = wilson(k1, n1, z), wilson(k2, n2, z)
    return (p1 - p2 - math.hypot(p1 - l1, u2 - p2), p1 - p2 + math.hypot(u1 - p1, p2 - l2))


def verdict(k, n, k_ref, n_ref, margin):
    if not n or not n_ref:
        return "unresolved", (float("nan"),) * 2
    lo, hi = diff_ci(k, n, k_ref, n_ref)
    return ("worse" if lo > margin else "comparable" if hi < margin else "unresolved"), (lo, hi)
