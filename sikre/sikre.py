"""SIKRE: Signed Identity-Keyed Ratchet Epochs.

Three changes to the Double Ratchet, all of them local to the key schedule:

M1  Blinded epoch attestation. The sender signs the epoch header with the
    scalar s_t = ik + b_t mod L, where ik is its long-term identity secret and
    b_t is a blinding scalar derived from the shared root key. The receiver
    rebuilds the verification key as V_t = IK + b_t*B from the identity key it
    already holds, so no key material is transmitted. Forgery needs both the
    identity secret and the root state, which is what gives
    key-compromise-impersonation resistance. A third party, who holds neither,
    cannot even build V_t, so the attestation says nothing to an outsider.
    The ratchet share A_t is authenticated by sitting inside the signed header
    rather than by entering the key; see epoch_vk() for why. Because the
    ratchet key never signs, it stays an ordinary X25519 key, exactly as in
    the Double Ratchet.

M2  Epoch-secret binding. Message keys come from the chain key *and* the
    epoch Diffie-Hellman output, so an exposed chain key on its own opens no
    message and forges no message.

M3  Transcript-chained root. The root update absorbs a hash chain over the
    epoch headers, tying the key schedule to the header history both sides
    observed.
"""

import struct

from .primitives import (aead_decrypt, aead_encrypt, blind_sign,
                         blind_verify, derive_blind, ed_keypair, epoch_vk,
                         hkdf, ik_pub, kdf_ck, kdf_rk, ring_sign, ring_verify,
                         sha256, x25519, x25519_keypair)

MAX_SKIP = 256
HDR = struct.Struct(">BIII32s")   # flags, epoch, N, PN, ratchet public key
SIG_LEN = 64
RING_LEN = 128
F_SIG = 0x02
ZERO = b"\x00" * 32


class Deferred(Exception):
    """Raised when a message must wait for its epoch attestation."""


class SIKREState:
    def __init__(self):
        self.dhs = None
        self.dhr = None
        self.rk = None
        self.cks = self.ckr = None
        self.ns = self.nr = self.pn = 0
        self.epoch = 0
        self.th = ZERO            # transcript chain over epoch headers
        self.th_prev = ZERO       # transcript state covered by our attestation
        self.dh_send = None       # epoch secret of our sending chain
        self.dh_recv = None       # epoch secret of our receiving chain
        self.sig = None           # our attestation for the current epoch
        self.recv_sig = None      # peer attestation accepted for this epoch
        self.nonce_key = None
        self.ik_sec = None        # our long-term identity secret scalar
        self.ik_pub_peer = None   # peer long-term identity public key
        self.mode = "sig"         # "sig" | "dvs" (designated verifier)
        self.skipped = {}
        self.sent_in_epoch = 0
        self.rk_after_recv = None
        self.pending = []         # messages held until their epoch is attested
        self.max_pending = 0


class SIKRESession:
    """One side of a SIKRE session."""

    name = "SIKRE"
    hdr_len = HDR.size

    def __init__(self, state, attest_every=True):
        self.st = state
        # True: every message carries the 64-byte epoch attestation, so the
        # loss of the first message of an epoch is survivable.
        # False: only the first message of an epoch carries it.
        self.attest_every = attest_every

    # -------------------------------------------------------------- setup
    @classmethod
    def pair(cls, shared_secret: bytes, attest_every=True, ik_a=None, ik_b=None,
             mode="sig"):
        ik_a = ik_a or ed_keypair()
        ik_b = ik_b or ed_keypair()
        bob_sk, bob_pk = x25519_keypair()
        a, b = SIKREState(), SIKREState()
        a.ik_sec, a.ik_pub_peer = ik_a[0], ik_b[1]
        b.ik_sec, b.ik_pub_peer = ik_b[0], ik_a[1]
        a.mode = b.mode = mode
        a.rk = b.rk = shared_secret
        b.dhs = (bob_sk, bob_pk)
        a.dhs = x25519_keypair()
        a.dhr = bob_pk
        a.epoch = 1
        a.th_prev = ZERO
        a.th = sha256(ZERO, a.dhs[1], (1).to_bytes(4, "big"), (0).to_bytes(4, "big"))
        a.dh_send = x25519(a.dhs[0], a.dhr)
        a.sig, a.nonce_key = cls._attest(a, shared_secret)
        a.rk, a.cks = kdf_rk(shared_secret, a.dh_send, a.th)
        return cls(a, attest_every), cls(b, attest_every)

    # ------------------------------------------------- M1: epoch attestation
    @staticmethod
    def _epoch_msg(epoch, pk, pn, th_prev):
        return (b"SIKRE-epoch-v1" + epoch.to_bytes(4, "big") + pk
                + pn.to_bytes(4, "big") + th_prev)

    @staticmethod
    def _attest(st, rk_before):
        import nacl.bindings as nb
        blind = derive_blind(rk_before, st.epoch)
        vk = epoch_vk(ik_pub(st.ik_sec), blind)
        nonce_key = sha256(b"SIKRE-nonce-v1", st.ik_sec, rk_before)
        msg = SIKRESession._epoch_msg(st.epoch, st.dhs[1], st.pn, st.th_prev)
        if st.mode == "sig":
            return blind_sign(blind, vk, msg, nonce_key, st.ik_sec), nonce_key
        # Designated-verifier mode: a ring over the sender epoch key and the
        # blinded peer identity key, so the peer could have produced it too.
        other = epoch_vk(st.ik_pub_peer, blind)
        sk_self = nb.crypto_core_ed25519_scalar_add(blind, st.ik_sec)
        return ring_sign(msg, sk_self, (vk, other), 0,
                         nonce_key + msg[:32]), nonce_key

    @staticmethod
    def _check_attest(rk_before, epoch, pk, pn, th_prev, sig, ik_peer,
                      mode="sig", ik_self_pub=None):
        blind = derive_blind(rk_before, epoch)
        vk = epoch_vk(ik_peer, blind)
        msg = SIKRESession._epoch_msg(epoch, pk, pn, th_prev)
        if mode == "sig":
            return len(sig) == SIG_LEN and blind_verify(vk, msg, sig)
        other = epoch_vk(ik_self_pub, blind)
        return ring_verify(msg, sig, vk, other)

    # ------------------------------------------- M2: epoch-secret binding
    @staticmethod
    def _msg_key(seed, dh_epoch):
        okm = hkdf(seed, dh_epoch, b"SIKRE-mk-v1", 44)
        return okm[:32], okm[32:]

    # ----------------------------------------------------------- sending
    def encrypt(self, pt: bytes, ad: bytes = b"") -> bytes:
        st = self.st
        st.cks, seed = kdf_ck(st.cks)
        mk, nonce = self._msg_key(seed, st.dh_send)
        carry = self.attest_every or st.sent_in_epoch == 0
        flags = 1 | (F_SIG if carry else 0)
        hdr = HDR.pack(flags, st.epoch, st.ns, st.pn, st.dhs[1])
        st.ns += 1
        st.sent_in_epoch += 1
        wire = hdr + (st.sig if carry else b"")
        return wire + aead_encrypt(mk, nonce, pt, ad + hdr)

    # --------------------------------------------------------- receiving
    def decrypt(self, wire: bytes, ad: bytes = b"") -> bytes:
        st = self.st
        hdr = wire[:HDR.size]
        flags, epoch, n, pn, dhr = HDR.unpack(hdr)
        siglen = SIG_LEN if st.mode == "sig" else RING_LEN
        off = HDR.size + (siglen if flags & F_SIG else 0)
        sig, body = wire[HDR.size:off], wire[off:]

        key = (dhr, n)
        if key in st.skipped:
            mk, nonce = st.skipped.pop(key)
            return aead_decrypt(mk, nonce, body, ad + hdr)

        if dhr != st.dhr:
            if not flags & F_SIG:
                # Mode E: the attested header for this epoch has not arrived
                # yet, so hold the message instead of dropping it.
                st.pending.append((wire, ad))
                st.max_pending = max(st.max_pending, len(st.pending))
                raise Deferred("epoch not yet attested")
            if not self._check_attest(st.rk, epoch, dhr, pn, st.th, sig,
                                      st.ik_pub_peer, st.mode,
                                      ik_pub(st.ik_sec)):
                raise ValueError("epoch attestation failed")
            self._skip(pn)
            self._dh_ratchet(dhr, epoch, pn, sig)
        elif flags & F_SIG and sig != st.recv_sig:
            raise ValueError("epoch attestation changed inside an epoch")

        self._skip(n)
        st.ckr, seed = kdf_ck(st.ckr)
        st.nr += 1
        mk, nonce = self._msg_key(seed, st.dh_recv)
        return aead_decrypt(mk, nonce, body, ad + hdr)

    def drain(self):
        """Decrypt messages that were waiting for an epoch attestation."""
        st, out = self.st, []
        queue, st.pending = st.pending, []
        for wire, ad in queue:
            try:
                out.append(self.decrypt(wire, ad))
            except Deferred:
                pass          # decrypt put it back on the pending list
            except Exception:
                pass
        return out

    # ------------------------------------------------------------ ratchet
    def _skip(self, upto: int):
        st = self.st
        if st.ckr is None:
            return
        if upto - st.nr > MAX_SKIP:
            raise ValueError("too many skipped messages")
        while st.nr < upto:
            st.ckr, seed = kdf_ck(st.ckr)
            st.skipped[(st.dhr, st.nr)] = self._msg_key(seed, st.dh_recv)
            st.nr += 1

    def _dh_ratchet(self, dhr: bytes, epoch: int, pn: int, sig: bytes):
        st = self.st
        st.pn, st.ns, st.nr = st.ns, 0, 0
        st.dhr = dhr
        st.recv_sig = sig
        # M3: absorb the peer epoch header, then our own
        st.th = sha256(st.th, dhr, epoch.to_bytes(4, "big"), pn.to_bytes(4, "big"))
        st.dh_recv = x25519(st.dhs[0], st.dhr)
        st.rk, st.ckr = kdf_rk(st.rk, st.dh_recv, st.th)

        rk_before = st.rk
        st.rk_after_recv = st.rk     # instrumentation: root a clone retains
        st.dhs = x25519_keypair()
        st.epoch = epoch + 1
        st.th_prev = st.th
        st.th = sha256(st.th, st.dhs[1], st.epoch.to_bytes(4, "big"),
                       st.pn.to_bytes(4, "big"))
        st.dh_send = x25519(st.dhs[0], st.dhr)
        st.sig, st.nonce_key = self._attest(st, rk_before)
        st.rk, st.cks = kdf_rk(st.rk, st.dh_send, st.th)
        st.sent_in_epoch = 0
