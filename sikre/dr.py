"""Baseline Double Ratchet, following the Signal specification.

Used as the reference point for every experiment. Message authenticity rests
entirely on the AEAD tag, which is keyed by material derived from the chain
key. That is the property SIKRE changes.
"""

import struct

from .primitives import (aead_decrypt, aead_encrypt, kdf_ck, kdf_rk, sha256,
                         x25519, x25519_keypair)

MAX_SKIP = 256
HDR = struct.Struct(">BIII32s")  # version, epoch, N, PN, ratchet public key


class DRState:
    def __init__(self):
        self.dhs = None       # our ratchet key pair
        self.dhr = None       # their ratchet public key
        self.rk = None
        self.cks = None
        self.ckr = None
        self.ns = 0
        self.nr = 0
        self.pn = 0
        self.epoch = 0
        self.rk_after_recv = None
        self.skipped = {}


class DRSession:
    """One side of a Double Ratchet session."""

    name = "DR"
    hdr_len = HDR.size
    tag_len = 16

    def __init__(self, state):
        self.st = state

    # -------------------------------------------------------------- setup
    @classmethod
    def pair(cls, shared_secret: bytes):
        """Create two sessions that share an initial root key (post-X3DH)."""
        bob_sk, bob_pk = x25519_keypair()
        a, b = DRState(), DRState()
        a.rk, b.rk = shared_secret, shared_secret
        b.dhs = (bob_sk, bob_pk)
        a.dhs = x25519_keypair()
        a.dhr = bob_pk
        a.rk, a.cks = kdf_rk(shared_secret, x25519(a.dhs[0], a.dhr))
        return cls(a), cls(b)

    # ----------------------------------------------------------- sending
    def encrypt(self, pt: bytes, ad: bytes = b"") -> bytes:
        st = self.st
        st.cks, seed = kdf_ck(st.cks)
        mk, nonce = seed, sha256(b"n", seed)[:12]
        hdr = HDR.pack(1, st.epoch, st.ns, st.pn, st.dhs[1])
        st.ns += 1
        return hdr + aead_encrypt(mk, nonce, pt, ad + hdr)

    # --------------------------------------------------------- receiving
    def decrypt(self, wire: bytes, ad: bytes = b"") -> bytes:
        st = self.st
        hdr, body = wire[:HDR.size], wire[HDR.size:]
        _v, epoch, n, pn, dhr = HDR.unpack(hdr)

        key = (dhr, n)
        if key in st.skipped:
            mk = st.skipped.pop(key)
            return aead_decrypt(mk, sha256(b"n", mk)[:12], body, ad + hdr)

        if dhr != st.dhr:
            self._skip(pn)
            self._dh_ratchet(dhr, epoch)
        self._skip(n)

        st.ckr, seed = kdf_ck(st.ckr)
        st.nr += 1
        mk = seed
        return aead_decrypt(mk, sha256(b"n", mk)[:12], body, ad + hdr)

    # ------------------------------------------------------------ ratchet
    def _skip(self, upto: int):
        st = self.st
        if st.ckr is None:
            return
        if upto - st.nr > MAX_SKIP:
            raise ValueError("too many skipped messages")
        while st.nr < upto:
            st.ckr, seed = kdf_ck(st.ckr)
            st.skipped[(st.dhr, st.nr)] = seed
            st.nr += 1

    def _dh_ratchet(self, dhr: bytes, epoch: int):
        st = self.st
        st.pn, st.ns, st.nr = st.ns, 0, 0
        st.dhr = dhr
        st.epoch = epoch
        st.rk, st.ckr = kdf_rk(st.rk, x25519(st.dhs[0], st.dhr))
        st.rk_after_recv = st.rk     # instrumentation: root a clone retains
        st.dhs = x25519_keypair()
        st.epoch = epoch + 1
        st.rk, st.cks = kdf_rk(st.rk, x25519(st.dhs[0], st.dhr))
