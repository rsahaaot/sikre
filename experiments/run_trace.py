"""Trace-driven evaluation on open conversation data, plus a burstiness sweep.

Every conversation is replayed through real sessions, so the byte counts and
times are measured, not modelled.
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from experiments.traces import epoch_count, load_traces
from sikre import dr as drmod
from sikre import sikre as skmod

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results")


def make(kind):
    ss = os.urandom(32)
    if kind == "DR":
        return drmod.DRSession.pair(ss)
    if kind == "SIKRE-S":
        return skmod.SIKRESession.pair(ss, True, None, None, "sig")
    if kind == "SIKRE-E":
        return skmod.SIKRESession.pair(ss, False, None, None, "sig")
    return skmod.SIKRESession.pair(ss, True, None, None, "dvs")


def replay(kind, flags, lens):
    a, b = make(kind)
    wire, payload, delivered = 0, 0, 0
    t0 = time.perf_counter()
    for f, n in zip(flags, lens):
        snd, rcv = (a, b) if f == 0 else (b, a)
        pt = b"x" * n
        w = snd.encrypt(pt)
        wire += len(w)
        payload += n
        try:
            if rcv.decrypt(w) == pt:
                delivered += 1
        except Exception:
            pass
    return {"wire": wire, "payload": payload, "delivered": delivered,
            "msgs": len(flags), "secs": time.perf_counter() - t0}


def run_corpus(kinds, convs):
    agg = {k: {"wire": 0, "payload": 0, "msgs": 0, "secs": 0.0, "delivered": 0}
           for k in kinds}
    for flags, lens in convs:
        for k in kinds:
            r = replay(k, flags, lens)
            for f in agg[k]:
                agg[k][f] += r[f]
    for k in kinds:
        a = agg[k]
        a["overhead_bytes_per_msg"] = (a["wire"] - a["payload"]) / a["msgs"]
        a["expansion"] = a["wire"] / a["payload"]
        a["us_per_msg"] = a["secs"] / a["msgs"] * 1e6
    return agg


def burst_sweep(kinds, burst_levels, msgs=600, payload=64):
    """Overhead as a function of how many messages a party sends per turn."""
    out = {}
    for burst in burst_levels:
        flags = [(i // burst) % 2 for i in range(msgs)]
        lens = [payload] * msgs
        out[burst] = {k: replay(k, flags, lens) for k in kinds}
        for k in kinds:
            r = out[burst][k]
            r["overhead_bytes_per_msg"] = (r["wire"] - r["payload"]) / r["msgs"]
    return out


def main():
    os.makedirs(RESULTS, exist_ok=True)
    kinds = ["DR", "SIKRE-S", "SIKRE-E", "SIKRE-D"]
    convs = load_traces(max_conv=300)
    stats = {"conversations": len(convs),
             "messages": sum(len(f) for f, _ in convs),
             "epochs": sum(epoch_count(f) for f, _ in convs)}
    stats["msgs_per_epoch"] = stats["messages"] / stats["epochs"]
    print("corpus", stats)
    corpus = run_corpus(kinds, convs)
    for k, v in corpus.items():
        print(k, {x: round(y, 3) if isinstance(y, float) else y
                  for x, y in v.items()})
    sweep = burst_sweep(kinds, [1, 2, 3, 4, 6, 8, 12, 16])
    with open(os.path.join(RESULTS, "trace.json"), "w") as f:
        json.dump({"corpus_stats": stats, "corpus": corpus, "sweep": sweep}, f,
                  indent=1)
    for burst, row in sweep.items():
        print("burst", burst,
              {k: round(v["overhead_bytes_per_msg"], 1) for k, v in row.items()})


if __name__ == "__main__":
    main()
