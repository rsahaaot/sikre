"""BIREKI Part B: biased-input statistical battery.

Key material is derived under five input families. Each stream goes through
NIST SP 800-22 style tests plus a strict-avalanche-criterion measurement. The
question is narrow: does a structured key-derivation input leave a detectable
trace in the derived keys? Reporting p-values keeps the answer falsifiable.
"""

import json
import math
import os
import sys

import numpy as np
from scipy.special import erfc, gammaincc

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sikre.bireki import FAMILIES, key_stream, sac_matrix

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results")


def bits(data):
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8)).astype(np.int8)


def monobit(b):
    s = (2 * b.astype(int) - 1).sum()
    return erfc(abs(s) / math.sqrt(len(b)) / math.sqrt(2))


def block_frequency(b, m=128):
    n = len(b) // m
    pi = b[:n * m].reshape(n, m).mean(axis=1)
    chi = 4.0 * m * ((pi - 0.5) ** 2).sum()
    return gammaincc(n / 2, chi / 2)


def runs(b):
    pi = b.mean()
    if abs(pi - 0.5) >= 2 / math.sqrt(len(b)):
        return 0.0
    v = 1 + (b[1:] != b[:-1]).sum()
    num = abs(v - 2 * len(b) * pi * (1 - pi))
    den = 2 * math.sqrt(2 * len(b)) * pi * (1 - pi)
    return erfc(num / den)


def longest_run(b, m=10000):
    """Longest run of ones in blocks of 10000 bits (NIST parameters)."""
    n = len(b) // m
    if n < 1:
        return None
    cats = [10, 11, 12, 13, 14, 15]
    pi = [0.0882, 0.2092, 0.2483, 0.1933, 0.1208, 0.1402]
    v = [0] * 6
    for i in range(n):
        blk = b[i * m:(i + 1) * m]
        best = cur = 0
        for x in blk:
            cur = cur + 1 if x else 0
            best = max(best, cur)
        v[min(max(best, cats[0]), cats[-1]) - cats[0]] += 1
    chi = sum((v[i] - n * pi[i]) ** 2 / (n * pi[i]) for i in range(6))
    return gammaincc(5 / 2, chi / 2)


def byte_chi_square(data):
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    exp = len(data) / 256
    chi = ((counts - exp) ** 2 / exp).sum()
    return gammaincc(255 / 2, chi / 2)


def cumulative_sums(b):
    x = 2 * b.astype(int) - 1
    z = np.abs(np.cumsum(x)).max()
    n = len(b)
    if z == 0:
        return 1.0
    from scipy.stats import norm
    k1 = range(int((-n / z + 1) // 4), int((n / z - 1) // 4) + 1)
    s1 = sum(norm.cdf((4 * k + 1) * z / math.sqrt(n))
             - norm.cdf((4 * k - 1) * z / math.sqrt(n)) for k in k1)
    k2 = range(int((-n / z - 3) // 4), int((n / z - 1) // 4) + 1)
    s2 = sum(norm.cdf((4 * k + 3) * z / math.sqrt(n))
             - norm.cdf((4 * k + 1) * z / math.sqrt(n)) for k in k2)
    return max(0.0, min(1.0, 1 - s1 + s2))


TESTS = {"monobit": lambda d, b: monobit(b),
         "block-frequency": lambda d, b: block_frequency(b),
         "runs": lambda d, b: runs(b),
         "longest-run": lambda d, b: longest_run(b),
         "cumulative-sums": lambda d, b: cumulative_sums(b),
         "byte-chi-square": lambda d, b: byte_chi_square(d)}


def holm(pvals):
    """Holm-Bonferroni adjusted p-values."""
    idx = sorted(range(len(pvals)), key=lambda i: pvals[i])
    m, adj, prev = len(pvals), [0.0] * len(pvals), 0.0
    for rank, i in enumerate(idx):
        val = min(1.0, max(prev, (m - rank) * pvals[i]))
        adj[i] = val
        prev = val
    return adj


def main():
    os.makedirs(RESULTS, exist_ok=True)
    keys = 4000                                  # 4000 * 32 B = 1.024 Mbit
    out = {"keys_per_stream": keys, "streams": {}, "sac": {}}
    flat = []
    for kind in ["DR", "SIKRE"]:
        for fam in FAMILIES:
            data = key_stream(kind, fam, keys)
            b = bits(data)
            row = {}
            for tname, fn in TESTS.items():
                p = fn(data, b)
                if p is not None:
                    row[tname] = float(p)
                    flat.append((kind, fam, tname, float(p)))
            out["streams"][f"{kind}/{fam}"] = row
            print(kind, fam, {k: round(v, 4) for k, v in row.items()})
    adj = holm([p for *_, p in flat])
    out["holm"] = [{"stream": f"{k}/{f}", "test": t, "p": p, "p_holm": a}
                   for (k, f, t, p), a in zip(flat, adj)]
    out["min_p"] = min(p for *_, p in flat)
    out["min_p_holm"] = min(adj)
    out["rejected_at_0.01_holm"] = sum(1 for a in adj if a < 0.01)
    print("min p", out["min_p"], "min Holm p", out["min_p_holm"],
          "rejections", out["rejected_at_0.01_holm"], "of", len(adj))

    for kind in ["DR", "SIKRE"]:
        m = sac_matrix(kind, in_bits=128, samples=600)
        out["sac"][kind] = {"mean": float(m.mean()),
                            "max_abs_dev": float(np.abs(m - 0.5).max()),
                            "std": float(m.std())}
        print("SAC", kind, out["sac"][kind])
    with open(os.path.join(RESULTS, "stats.json"), "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
