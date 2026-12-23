"""Microbenchmarks: per-message cost, per-epoch cost, attestation cost, sizes."""

import json
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sikre import dr as drmod
from sikre import sikre as skmod
from sikre.primitives import (blind_sign, blind_verify, derive_blind, ed_dh,
                              ed_keypair, epoch_vk, ik_pub, ring_sign,
                              ring_verify, x25519, x25519_keypair)

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results")
REPS = 2000
PAYLOAD = b"x" * 64


def timeit(fn, reps=REPS, warm=50):
    for _ in range(warm):
        fn()
    samples = []
    for _ in range(7):
        t0 = time.perf_counter()
        for _ in range(reps // 7):
            fn()
        samples.append((time.perf_counter() - t0) / (reps // 7) * 1e6)
    return statistics.median(samples), statistics.stdev(samples)


def steady_sessions(kind):
    if kind == "DR":
        a, b = drmod.DRSession.pair(b"\x01" * 32)
    else:
        every = kind != "SIKRE-E"          # mode E carries the attestation once
        mode = "dvs" if kind == "SIKRE-D" else "sig"
        a, b = skmod.SIKRESession.pair(b"\x01" * 32, every, None, None, mode)
    for t in range(4):                      # settle into a steady state
        snd, rcv = (a, b) if t % 2 == 0 else (b, a)
        rcv.decrypt(snd.encrypt(b"warm"))
    return a, b


def bench_protocol(kind):
    out = {}
    a, b = steady_sessions(kind)
    a.encrypt(PAYLOAD)                      # first of the epoch carries the sig
    out["encrypt_us"] = timeit(lambda: a.encrypt(PAYLOAD))
    a, b = steady_sessions(kind)
    a.encrypt(PAYLOAD)
    out["wire_bytes"] = len(a.encrypt(PAYLOAD))
    a, b = steady_sessions(kind)
    out["wire_bytes_first"] = len(a.encrypt(PAYLOAD))

    # in-epoch decrypt: generate then consume one by one
    a, b = steady_sessions(kind)
    q = [a.encrypt(PAYLOAD) for _ in range(REPS + 200)]
    it = iter(q)
    out["decrypt_us"] = timeit(lambda: b.decrypt(next(it)), reps=REPS)

    # Epoch turnover: alternate the sender, so every step is one DH ratchet
    # plus one encrypt and one decrypt.
    x, y = steady_sessions(kind)
    state = {"a": x, "b": y}

    def turn():
        state["a"], state["b"] = state["b"], state["a"]
        state["b"].decrypt(state["a"].encrypt(PAYLOAD))

    out["turnover_us"] = timeit(turn, reps=700)
    # isolate the ratchet itself
    out["ratchet_us"] = (out["turnover_us"][0] - out["encrypt_us"][0]
                         - out["decrypt_us"][0], out["turnover_us"][1])
    return out


def bench_primitives():
    out = {}
    sk, A = ed_keypair()
    ik, IK = ed_keypair()
    rk = b"\x07" * 32
    blind = derive_blind(rk, 5)
    vk = epoch_vk(IK, blind)
    msg = b"m" * 96
    nk = b"\x03" * 32
    sig = blind_sign(blind, vk, msg, nk, ik)
    out["blind_sign_us"] = timeit(lambda: blind_sign(blind, vk, msg, nk, ik))
    out["blind_verify_us"] = timeit(lambda: blind_verify(vk, msg, sig))
    other = epoch_vk(IK, blind)
    rsig = ring_sign(msg, sk, (vk, other), 0, nk * 2)
    out["ring_sign_us"] = timeit(lambda: ring_sign(msg, sk, (vk, other), 0, nk * 2))
    out["ring_verify_us"] = timeit(lambda: ring_verify(msg, rsig, vk, other))
    out["x25519_us"] = timeit(lambda: x25519(sk, A[:32]), reps=500)
    out["ed_dh_us"] = timeit(lambda: ed_dh(sk, A), reps=500)
    out["ed_keygen_us"] = timeit(ed_keypair, reps=500)
    out["sizes"] = {"blind_sig": len(sig), "ring_sig": len(rsig)}
    return out


def bench_pq():
    """Reference cost of a post-quantum epoch attestation (ML-DSA-44).

    The implementation is pure Python, so the timing is an upper bound and is
    reported only for the size comparison and relative ordering.
    """
    try:
        from dilithium_py.ml_dsa import ML_DSA_44
    except Exception:
        return None
    pk, sk = ML_DSA_44.keygen()
    msg = b"m" * 96
    sig = ML_DSA_44.sign(sk, msg)
    return {"sign_us": timeit(lambda: ML_DSA_44.sign(sk, msg), reps=28, warm=2),
            "verify_us": timeit(lambda: ML_DSA_44.verify(pk, msg, sig),
                                reps=28, warm=2),
            "sizes": {"pk": len(pk), "sig": len(sig)}}


def main():
    os.makedirs(RESULTS, exist_ok=True)
    res = {"protocols": {}, "primitives": bench_primitives()}
    for kind in ["DR", "SIKRE-S", "SIKRE-E", "SIKRE-D"]:
        res["protocols"][kind] = bench_protocol(kind)
        print(kind, res["protocols"][kind])
    res["pq"] = bench_pq()
    print("pq", res["pq"])
    print("primitives", res["primitives"])
    with open(os.path.join(RESULTS, "bench.json"), "w") as f:
        json.dump(res, f, indent=1)


if __name__ == "__main__":
    main()
