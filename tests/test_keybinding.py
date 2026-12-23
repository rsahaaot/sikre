"""Regression test for the epoch verification key.

An earlier draft of SIKRE used V_t = IK + A_t + b_t*B. That is unsound as an
authentication key: the sender chooses A_t and publishes it as a group
element, so an adversary holding only the root key can publish
A_t = z*B - IK - b_t*B and obtain V_t = z*B, whose discrete log it knows. It
can then sign the epoch header without the identity secret.

The shipped construction uses V_t = IK + b_t*B. A_t is authenticated by being
inside the signed header instead. This test pins both facts.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import nacl.bindings as nb

from sikre.primitives import (blind_public, blind_sign, blind_verify,
                              derive_blind, ed_keypair, epoch_vk, ik_pub,
                              legacy_blind_sign, scalar_reduce64)

HDR = b"epoch-header"


def superseded_design_is_forgeable():
    """The old key folds in an adversary-chosen point, so it is forgeable."""
    ik, IK = ed_keypair()                       # identity secret unknown to A
    rk = os.urandom(32)                         # A holds the root key (E3/E5)
    b = derive_blind(rk, 7)
    z = scalar_reduce64(os.urandom(64))         # A picks any scalar
    A_star = nb.crypto_core_ed25519_sub(
        nb.crypto_core_ed25519_sub(
            nb.crypto_scalarmult_ed25519_base_noclamp(z), IK),
        nb.crypto_scalarmult_ed25519_base_noclamp(b))
    V = blind_public(A_star, b, IK)             # = z*B
    sig = legacy_blind_sign(b"\x00" * 32, z, V, HDR, os.urandom(32))
    return blind_verify(V, HDR, sig)            # True: the old design breaks


def shipped_design_resists():
    """The shipped key has no adversary-chosen term, so the same move fails."""
    ik, IK = ed_keypair()
    rk = os.urandom(32)
    b = derive_blind(rk, 7)
    V = epoch_vk(IK, b)                         # A can build this; IK is public
    guess = scalar_reduce64(os.urandom(64))     # but it has no ik
    sig = blind_sign(b, V, HDR, os.urandom(32), guess)
    forged = blind_verify(V, HDR, sig)
    honest = blind_verify(V, HDR, blind_sign(b, V, HDR, os.urandom(32), ik))
    return (not forged) and honest


if __name__ == "__main__":
    a = superseded_design_is_forgeable()
    c = shipped_design_resists()
    print(f"superseded design forgeable without ik : {a}")
    print(f"shipped design resists, honest path ok : {c}")
    print("PASS" if (a and c) else "FAIL")
    sys.exit(0 if (a and c) else 1)
