"""Cryptographic primitives shared by the Double Ratchet baseline and SIKRE.

All primitives come from libsodium (via PyNaCl) and the `cryptography` package.
Nothing here is home-grown except the Ed25519 key-blinding layer, which follows
the standard blinded-signature construction (sk' = sk + b mod L, vk' = vk + b*B).
"""

import hashlib
import hmac as _hmac

import nacl.bindings as nb
from nacl.signing import VerifyKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

L_ORDER = 2 ** 252 + 27742317777372353535851937790883648493

# ---------------------------------------------------------------- hashing/KDF


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 64) -> bytes:
    """HKDF-SHA256 (RFC 5869)."""
    prk = _hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, counter = b"", b"", 1
    while len(out) < length:
        t = _hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


def kdf_rk(rk: bytes, dh_out: bytes, extra: bytes = b"") -> tuple:
    """Root-key KDF: returns (new root key, chain key)."""
    okm = hkdf(dh_out + extra, rk, b"SIKRE-root-v1", 64)
    return okm[:32], okm[32:]


def kdf_ck(ck: bytes) -> tuple:
    """Chain-key KDF: returns (next chain key, message-key seed)."""
    nxt = _hmac.new(ck, b"\x02", hashlib.sha256).digest()
    seed = _hmac.new(ck, b"\x01", hashlib.sha256).digest()
    return nxt, seed


# ------------------------------------------------------------------ AEAD


def aead_encrypt(key: bytes, nonce: bytes, pt: bytes, ad: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, pt, ad)


def aead_decrypt(key: bytes, nonce: bytes, ct: bytes, ad: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ct, ad)


# ------------------------------------------------- X25519 (baseline ratchet)


def x25519_keypair() -> tuple:
    sk = nb.randombytes(32)
    sk = clamp(sk)
    return sk, nb.crypto_scalarmult_base(sk)


def x25519(sk: bytes, pk: bytes) -> bytes:
    return nb.crypto_scalarmult(sk, pk)


def clamp(sk: bytes) -> bytes:
    b = bytearray(sk)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return bytes(b)


# ------------------------------------- Ed25519 ratchet keys with DH + blinding


def ed_keypair() -> tuple:
    """Ratchet key pair on the Edwards curve.

    The same clamped scalar serves two purposes: Montgomery scalar
    multiplication for the Diffie-Hellman step, and Edwards scalar
    multiplication for the blinded epoch signature.
    """
    sk = clamp(nb.randombytes(32))
    return sk, nb.crypto_scalarmult_ed25519_base_noclamp(sk)


def ed_dh(sk: bytes, ed_pk: bytes) -> bytes:
    """Diffie-Hellman on an Edwards public key, via the birational map."""
    u = nb.crypto_sign_ed25519_pk_to_curve25519(ed_pk)
    return nb.crypto_scalarmult(sk, u)


def scalar_reduce64(h: bytes) -> bytes:
    return nb.crypto_core_ed25519_scalar_reduce(h)


def derive_blind(root_key: bytes, epoch: int, ctx: bytes = b"SIKRE-blind-v1") -> bytes:
    """Blinding scalar b_t, derived from the shared root state."""
    h = hashlib.sha512(ctx + root_key + epoch.to_bytes(8, "big")).digest()
    return scalar_reduce64(h)


def epoch_vk(ik_pub_bytes: bytes, blind: bytes) -> bytes:
    """Epoch verification key V_t = IK + b_t * B.

    The ratchet share A_t is deliberately NOT part of this key. A_t reaches
    the receiver as a group element that the sender chooses, so folding it in
    would let an adversary publish A_t = z*B - IK - b_t*B and obtain an epoch
    key whose discrete log it knows, with no need for the identity secret.
    A_t is authenticated instead by sitting inside the signed epoch header.
    """
    return nb.crypto_core_ed25519_add(
        ik_pub_bytes, nb.crypto_scalarmult_ed25519_base_noclamp(blind))


def blind_public(ed_pk: bytes, blind: bytes, ik_pub_bytes: bytes = None) -> bytes:
    """Superseded by epoch_vk; retained so tests/test_keybinding.py can
    demonstrate the attack that motivated the change."""
    v = nb.crypto_core_ed25519_add(
        ed_pk, nb.crypto_scalarmult_ed25519_base_noclamp(blind))
    if ik_pub_bytes is not None:
        v = nb.crypto_core_ed25519_add(v, ik_pub_bytes)
    return v


def blind_sign(blind: bytes, vk: bytes, msg: bytes, nonce_key: bytes,
               ik_sec: bytes) -> bytes:
    """Schnorr signature under the epoch scalar s_t = ik + b_t mod L.

    `nonce_key` is a per-epoch secret prefix derived from both secrets, so the
    deterministic nonce is unpredictable to anyone holding only one of them.
    """
    s = nb.crypto_core_ed25519_scalar_add(ik_sec, blind)
    r = scalar_reduce64(hashlib.sha512(nonce_key + msg).digest())
    R = nb.crypto_scalarmult_ed25519_base_noclamp(r)
    k = scalar_reduce64(hashlib.sha512(R + vk + msg).digest())
    S = nb.crypto_core_ed25519_scalar_add(r, nb.crypto_core_ed25519_scalar_mul(k, s))
    return R + S


def legacy_blind_sign(sk, blind, vk, msg, nonce_key, ik_sec=None):
    """The superseded signing path, for the attack demonstration only."""
    s = nb.crypto_core_ed25519_scalar_add(sk, blind)
    if ik_sec is not None:
        s = nb.crypto_core_ed25519_scalar_add(s, ik_sec)
    r = scalar_reduce64(hashlib.sha512(nonce_key + msg).digest())
    R = nb.crypto_scalarmult_ed25519_base_noclamp(r)
    k = scalar_reduce64(hashlib.sha512(R + vk + msg).digest())
    S = nb.crypto_core_ed25519_scalar_add(r, nb.crypto_core_ed25519_scalar_mul(k, s))
    return R + S


def blind_verify(vk: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        VerifyKey(vk).verify(msg, sig)
        return True
    except Exception:
        return False


def ik_pub(ik_sec: bytes) -> bytes:
    """Public identity key IK = ik * B for a long-term identity scalar."""
    return nb.crypto_scalarmult_ed25519_base_noclamp(ik_sec)


# --------------------------------------- designated-verifier (2-ring) variant

def ring_sign(msg: bytes, sk: bytes, members: tuple, idx: int = 0,
              rand: bytes = None) -> bytes:
    """Schnorr OR-proof over an ordered pair of public keys.

    The signer knows the secret for members[idx]. Either member can produce a
    valid proof, so the receiver can forge an equally valid attestation and
    cannot use it as transferable evidence against the sender.
    """
    rand = rand or nb.randombytes(64)
    other = members[1 - idx]
    k = scalar_reduce64(hashlib.sha512(b"k" + rand + msg).digest())
    c_o = scalar_reduce64(hashlib.sha512(b"c" + rand).digest())
    s_o = scalar_reduce64(hashlib.sha512(b"s" + rand).digest())
    R_s = nb.crypto_scalarmult_ed25519_base_noclamp(k)
    R_o = nb.crypto_core_ed25519_sub(
        nb.crypto_scalarmult_ed25519_base_noclamp(s_o),
        nb.crypto_scalarmult_ed25519_noclamp(c_o, other))
    R0, R1 = (R_s, R_o) if idx == 0 else (R_o, R_s)
    c = scalar_reduce64(hashlib.sha512(
        msg + R0 + R1 + members[0] + members[1]).digest())
    c_s = nb.crypto_core_ed25519_scalar_sub(c, c_o)
    s_s = nb.crypto_core_ed25519_scalar_add(
        k, nb.crypto_core_ed25519_scalar_mul(c_s, sk))
    if idx == 0:
        return c_s + s_s + c_o + s_o
    return c_o + s_o + c_s + s_s


def ring_verify(msg: bytes, sig: bytes, pk_a: bytes, pk_b: bytes) -> bool:
    if len(sig) != 128:
        return False
    c1, s1, c2, s2 = sig[:32], sig[32:64], sig[64:96], sig[96:]
    try:
        R1 = nb.crypto_core_ed25519_sub(
            nb.crypto_scalarmult_ed25519_base_noclamp(s1),
            nb.crypto_scalarmult_ed25519_noclamp(c1, pk_a))
        R2 = nb.crypto_core_ed25519_sub(
            nb.crypto_scalarmult_ed25519_base_noclamp(s2),
            nb.crypto_scalarmult_ed25519_noclamp(c2, pk_b))
    except Exception:
        return False
    c = scalar_reduce64(hashlib.sha512(msg + R1 + R2 + pk_a + pk_b).digest())
    return c == nb.crypto_core_ed25519_scalar_add(c1, c2)
