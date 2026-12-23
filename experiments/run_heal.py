"""Healing experiment on open traces.

A party is compromised at a random point. The adversary keeps a clone of that
session, watches the wire, and at every later message tries to inject a frame
into a copy of the honest receiver. Healing distance is the number of
messages until those attempts stop working.

Three compromise classes:
  chain-key        the sending chain key only
  session-state    the whole session state minus the long-term identity key
  session+identity the whole state including the identity key
"""

import copy
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from experiments.traces import load_traces
from sikre import dr as drmod
from sikre import sikre as skmod
import nacl.bindings as nb

from sikre.primitives import (aead_decrypt, aead_encrypt, blind_sign,
                              derive_blind, ed_keypair, epoch_vk,
                              ik_pub, kdf_ck, kdf_rk, ring_sign, sha256,
                              x25519, x25519_keypair)

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results")
MODELS = ["chain-key", "session-state", "session+identity"]
PT = b"PAYLOAD-" * 4


def make(kind):
    ss = os.urandom(32)
    if kind == "DR":
        return drmod.DRSession.pair(ss)
    return skmod.SIKRESession.pair(ss, True, None, None,
                                   "sig" if kind == "SIKRE-S" else "dvs")


def inject(kind, clone, victim, model):
    """Try to open an epoch toward the victim from the cloned state."""
    rk = clone.st.rk_after_recv or clone.st.rk
    target = copy.deepcopy(victim)
    try:
        if kind == "DR":
            sk, pk = x25519_keypair()
            dh = x25519(sk, victim.st.dhs[1])
            _, ck = kdf_rk(rk, dh)
            _, seed = kdf_ck(ck)
            hdr = drmod.HDR.pack(1, clone.st.epoch + 1, 0, 0, pk)
            wire = hdr + aead_encrypt(seed, sha256(b"n", seed)[:12], b"x", hdr)
        else:
            S = skmod.SIKRESession
            sk, pk = x25519_keypair()
            ep = clone.st.epoch + 1
            blind = derive_blind(rk, ep)
            if model == "session+identity":
                ik_sec = clone.st.ik_sec
            else:                       # identity key out of reach
                ik_sec = sha256(b"guess", rk)
            vk = epoch_vk(ik_pub(ik_sec), blind)
            msg = S._epoch_msg(ep, pk, 0, victim.st.th)
            if kind == "SIKRE-S":
                sig = blind_sign(blind, vk, msg, sha256(b"n", ik_sec), ik_sec)
            else:
                other = epoch_vk(clone.st.ik_pub_peer, blind)
                sk_self = nb.crypto_core_ed25519_scalar_add(blind, ik_sec)
                sig = ring_sign(msg, sk_self, (vk, other), 0, os.urandom(64))
            dh = x25519(sk, victim.st.dhs[1])
            th = sha256(victim.st.th, pk, ep.to_bytes(4, "big"),
                        (0).to_bytes(4, "big"))
            _, ck = kdf_rk(rk, dh, th)
            _, seed = kdf_ck(ck)
            mk, nonce = S._msg_key(seed, dh)
            hdr = skmod.HDR.pack(1 | skmod.F_SIG, ep, 0, 0, pk)
            wire = hdr + sig + aead_encrypt(mk, nonce, b"x", hdr)
        target.decrypt(wire)
        return True
    except Exception:
        return False


def read(kind, ck, wire):
    """Decrypt a later message using only the stale chain key."""
    try:
        _, seed = kdf_ck(ck)
        if kind == "DR":
            return aead_decrypt(seed, sha256(b"n", seed)[:12],
                                wire[drmod.HDR.size:],
                                wire[:drmod.HDR.size]) == PT
        off = skmod.HDR.size + (skmod.SIG_LEN if kind == "SIKRE-S"
                                else skmod.RING_LEN)
        mk, nonce = skmod.SIKRESession._msg_key(seed, b"\x00" * 32)
        return aead_decrypt(mk, nonce, wire[off:], wire[:skmod.HDR.size]) == PT
    except Exception:
        return False


def trial(kind, flags, lens, model, rng, horizon=12):
    a, b = make(kind)
    sends = [i for i, f in enumerate(flags[:24]) if f == 0 and i >= 4]
    if not sends:
        return None
    cut = rng.choice(sends)
    clone = stale_ck = None
    outcomes = []
    for i, f in enumerate(flags):
        snd, rcv = (a, b) if f == 0 else (b, a)
        wire = snd.encrypt(PT)
        rcv.decrypt(wire)

        if clone is not None and len(outcomes) < horizon:
            if model == "chain-key":
                if f == 0:                     # a later message from Alice
                    outcomes.append(read(kind, stale_ck, wire))
            else:
                outcomes.append(inject(kind, clone, b, model))

        if i == cut:                           # compromise Alice after a send
            clone = copy.deepcopy(a)
            stale_ck = a.st.cks
            if model != "session+identity" and kind != "DR":
                clone.st.ik_sec = sha256(b"unknown")
        elif clone is not None and f == 1:
            # The adversary watches the wire and keeps its clone in step.
            try:
                copy_in = copy.deepcopy(clone)
                clone.decrypt(wire)
            except Exception:
                clone = copy_in
    if not outcomes:
        return None
    last = max((j for j, v in enumerate(outcomes) if v), default=-1)
    return {"any": any(outcomes), "window": sum(outcomes),
            "heal": last + 1, "first": outcomes[0]}


def run(kind, convs, model, rng, n=80):
    rs = [t for t in (trial(kind, f, l, model, rng) for f, l in convs[:n]) if t]
    return {"n": len(rs),
            "success_at_compromise": round(sum(r["first"] for r in rs) / len(rs), 3),
            "ever_success": round(sum(r["any"] for r in rs) / len(rs), 3),
            "mean_attack_window": round(sum(r["window"] for r in rs) / len(rs), 2),
            "mean_heal_msgs": round(sum(r["heal"] for r in rs) / len(rs), 2)}


def synthetic(burst, msgs=40, count=40):
    return [([(i // burst) % 2 for i in range(msgs)], [64] * msgs)
            for _ in range(count)]


def main():
    os.makedirs(RESULTS, exist_ok=True)
    rng = random.Random(11)
    corpus = [c for c in load_traces(max_conv=400) if len(c[0]) >= 30]
    out = {"corpus": {}, "burst4": {}}
    for kind in ["DR", "SIKRE-S", "SIKRE-D"]:
        out["corpus"][kind] = {m: run(kind, corpus, m, rng) for m in MODELS}
        out["burst4"][kind] = {m: run(kind, synthetic(4), m, rng) for m in MODELS}
        for m in MODELS:
            print(kind, m, "corpus", out["corpus"][kind][m],
                  "burst4", out["burst4"][kind][m])
    with open(os.path.join(RESULTS, "heal.json"), "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
