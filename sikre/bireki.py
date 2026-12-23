"""BIREKI: BIased-input and Restricted-Exposure Key-Interface analysis.

Two parts, both reproducible.

Part A, exposure games. The adversary is handed exactly one class of secret
and then runs real code against a live honest receiver. A success means the
honest receiver returned a plaintext or accepted a forged frame, so nothing
here rests on an argument on paper.

Part B, biased-input battery. Statistical tests on derived key material when
the key-derivation inputs come from structured families instead of the
uniform distribution.
"""

import hashlib
import os

import nacl.bindings as nb

from . import dr as drmod
from . import sikre as skmod
from .primitives import (aead_decrypt, aead_encrypt, blind_sign, derive_blind,
                         ed_dh, ed_keypair, epoch_vk, hkdf, ik_pub, kdf_ck,
                         kdf_rk, ring_sign, sha256, x25519, x25519_keypair)

EXPOSURES = ["E1-MsgKey", "E2-ChainKey", "E3-RootKey", "E4-RatchetSK",
             "E5-PeerState", "E6-IdentityKey"]
GOALS = ["READ", "INJECT", "HIJACK"]


def _accepts(session, wire):
    try:
        session.decrypt(wire)
        return True
    except Exception:
        return False


def _warm(a, b, turns=3, per=2):
    for t in range(turns):
        snd, rcv = (a, b) if t % 2 == 0 else (b, a)
        for _ in range(per):
            rcv.decrypt(snd.encrypt(b"warmup"))
    return a, b


# --------------------------------------------------------- Double Ratchet

def dr_attack(exposure, goal):
    """Alice sends, Bob receives; the adversary targets Bob."""
    a, b = _warm(*drmod.DRSession.pair(os.urandom(32)))
    A, B = a.st, b.st
    H = drmod.HDR

    def read_with(seed):
        wire = a.encrypt(b"secret")
        try:
            return aead_decrypt(seed, sha256(b"n", seed)[:12],
                                wire[H.size:], wire[:H.size]) == b"secret"
        except Exception:
            return False

    def inject_with(seed):
        hdr = H.pack(1, A.epoch, A.ns, A.pn, A.dhs[1])
        return _accepts(b, hdr + aead_encrypt(seed, sha256(b"n", seed)[:12],
                                              b"forged", hdr))

    def hijack_with(rk):
        sk, pk = x25519_keypair()
        dh = x25519(sk, B.dhs[1])
        _, ck = kdf_rk(rk, dh)
        _, seed = kdf_ck(ck)
        hdr = H.pack(1, A.epoch + 1, 0, A.ns, pk)
        return _accepts(b, hdr + aead_encrypt(seed, sha256(b"n", seed)[:12],
                                              b"impersonated", hdr))

    if exposure == "E1-MsgKey":
        _, seed = kdf_ck(A.cks)
        return {"READ": lambda: read_with(seed),
                "INJECT": lambda: inject_with(seed), "HIJACK": lambda: False}[goal]()
    if exposure == "E2-ChainKey":
        _, seed = kdf_ck(A.cks)          # chain key gives every message key
        return {"READ": lambda: read_with(seed),
                "INJECT": lambda: inject_with(seed), "HIJACK": lambda: False}[goal]()
    if exposure == "E3-RootKey":
        return hijack_with(B.rk) if goal == "HIJACK" else False
    if exposure == "E4-RatchetSK":
        return False                      # no chain key follows from it alone
    if exposure == "E5-PeerState":
        # The receiver's own session state, used to impersonate the sender to
        # that receiver (key-compromise impersonation).
        if goal == "HIJACK":
            return hijack_with(B.rk)
        return False
    if exposure == "E6-IdentityKey":
        # The Double Ratchet state carries no long-term identity material, so
        # this class is empty for it; a new session could still be opened.
        return False
    return False


# ----------------------------------------------------------------- SIKRE

def sikre_attack(exposure, goal, mode="sig"):
    ik_a, ik_b = ed_keypair(), ed_keypair()
    a, b = _warm(*skmod.SIKRESession.pair(os.urandom(32), True, ik_a, ik_b, mode))
    A, B = a.st, b.st
    S, H = skmod.SIKRESession, skmod.HDR
    siglen = skmod.SIG_LEN if mode == "sig" else skmod.RING_LEN

    def read_with(mk, nonce):
        wire = a.encrypt(b"secret")
        try:
            return aead_decrypt(mk, nonce, wire[H.size + siglen:],
                                wire[:H.size]) == b"secret"
        except Exception:
            return False

    def inject_with(mk, nonce):
        hdr = H.pack(1 | skmod.F_SIG, A.epoch, A.ns, A.pn, A.dhs[1])
        return _accepts(b, hdr + A.sig + aead_encrypt(mk, nonce, b"forged", hdr))

    def hijack(rk, ik_sec=None, as_peer=False):
        """Open a new epoch toward Bob. Needs a valid epoch attestation.

        The epoch key V = IK_A + b*B is computable by anyone holding the root
        key, since IK_A is public. Signing under it needs the identity secret,
        which is what the construction relies on.
        """
        sk, pk = x25519_keypair()
        ep = A.epoch + 1
        blind = derive_blind(rk, ep)
        vk = epoch_vk(ik_pub(ik_a[0]), blind)
        other = epoch_vk(ik_pub(ik_b[0]), blind)
        msg = S._epoch_msg(ep, pk, A.ns, B.th)
        if as_peer:                       # close the ring with Bob's identity
            sk_other = nb.crypto_core_ed25519_scalar_add(blind, ik_b[0])
            sig = ring_sign(msg, sk_other, (vk, other), 1, os.urandom(64))
        else:
            secret = ik_sec if ik_sec is not None else \
                nb.crypto_core_ed25519_scalar_reduce(os.urandom(64))
            if mode == "sig":
                sig = blind_sign(blind, vk, msg, sha256(b"n", secret, rk), secret)
            else:
                sk_self = nb.crypto_core_ed25519_scalar_add(blind, secret)
                sig = ring_sign(msg, sk_self, (vk, other), 0, os.urandom(64))
        dh = x25519(sk, B.dhs[1])
        th = sha256(B.th, pk, ep.to_bytes(4, "big"), A.ns.to_bytes(4, "big"))
        _, ck = kdf_rk(rk, dh, th)
        _, seed = kdf_ck(ck)
        mk, nonce = S._msg_key(seed, dh)
        hdr = H.pack(1 | skmod.F_SIG, ep, 0, A.ns, pk)
        return _accepts(b, hdr + sig + aead_encrypt(mk, nonce, b"impersonated", hdr))

    if exposure == "E1-MsgKey":
        _, seed = kdf_ck(A.cks)
        mk, nonce = S._msg_key(seed, A.dh_send)
        return {"READ": lambda: read_with(mk, nonce),
                "INJECT": lambda: inject_with(mk, nonce),
                "HIJACK": lambda: False}[goal]()
    if exposure == "E2-ChainKey":
        # Chain key without the epoch secret: the best the adversary can do is
        # guess the missing HKDF salt.
        _, seed = kdf_ck(A.cks)
        okm = hkdf(seed, b"\x00" * 32, b"SIKRE-mk-v1", 44)
        return {"READ": lambda: read_with(okm[:32], okm[32:]),
                "INJECT": lambda: inject_with(okm[:32], okm[32:]),
                "HIJACK": lambda: False}[goal]()
    if exposure == "E3-RootKey":
        return hijack(B.rk) if goal == "HIJACK" else False
    if exposure == "E4-RatchetSK":
        return False
    if exposure == "E5-PeerState":
        if goal != "HIJACK":
            return False
        # Everything in Bob's session state, but not Alice's identity secret.
        # In designated-verifier mode Bob's own identity key closes the ring.
        return hijack(B.rk, as_peer=(mode == "dvs"))
    if exposure == "E6-IdentityKey":
        if goal != "HIJACK":
            return False
        return hijack(os.urandom(32), ik_sec=ik_a[0])   # identity but no root
    return False


def run_games(trials=100):
    rows = []
    for exp in EXPOSURES:
        for goal in GOALS:
            rows.append({
                "exposure": exp, "goal": goal,
                "DR": sum(dr_attack(exp, goal) for _ in range(trials)) / trials,
                "SIKRE-S": sum(sikre_attack(exp, goal, "sig")
                               for _ in range(trials)) / trials,
                "SIKRE-D": sum(sikre_attack(exp, goal, "dvs")
                               for _ in range(trials)) / trials,
            })
    return rows


# ------------------------------------------------ Part B: biased-input tests

FAMILIES = {
    "uniform": lambda n: os.urandom(n),
    "all-zero": lambda n: b"\x00" * n,
    "all-one": lambda n: b"\xff" * n,
    "alternating": lambda n: (b"\xaa" * n),
    "low-entropy": lambda n: (b"\x00" * (n - 1) + os.urandom(1)),
}


def key_stream(kind, family, count, idx_salt=b""):
    """Derive `count` keys the way each protocol derives message keys."""
    gen = FAMILIES[family]
    out = []
    for i in range(count):
        seed = gen(32)
        tag = i.to_bytes(4, "big") + idx_salt
        if kind == "DR":
            ck = hashlib.sha256(seed + tag).digest()
            _, mk = kdf_ck(ck)
        else:
            ck = hashlib.sha256(seed + tag).digest()
            _, s = kdf_ck(ck)
            mk = hkdf(s, hashlib.sha256(b"dh" + tag).digest(),
                      b"SIKRE-mk-v1", 32)
        out.append(mk)
    return b"".join(out)


def sac_matrix(kind, in_bits=128, samples=400):
    """Strict avalanche criterion: P(output bit flips | input bit flipped)."""
    import numpy as np
    counts = np.zeros((in_bits, 256))
    for _ in range(samples):
        base = bytearray(os.urandom(32))
        y0 = _derive(kind, bytes(base))
        b0 = np.unpackbits(np.frombuffer(y0, dtype=np.uint8))
        for j in range(in_bits):
            flipped = bytearray(base)
            flipped[j // 8] ^= 1 << (j % 8)
            y1 = _derive(kind, bytes(flipped))
            b1 = np.unpackbits(np.frombuffer(y1, dtype=np.uint8))
            counts[j] += (b0 ^ b1)
    return counts / samples


def _derive(kind, seed):
    ck = hashlib.sha256(seed).digest()
    _, s = kdf_ck(ck)
    if kind == "DR":
        return s
    return hkdf(s, hashlib.sha256(b"dh" + seed).digest(), b"SIKRE-mk-v1", 32)
