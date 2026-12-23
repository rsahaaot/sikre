"""Correctness tests for both protocols: ordering, loss, reordering, rejection."""

import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sikre.dr import DRSession
from sikre.sikre import SIKRESession

SS = b"\x42" * 32


def ping_pong(mk, rounds=20, per_turn=3):
    a, b = mk()
    for r in range(rounds):
        snd, rcv = (a, b) if r % 2 == 0 else (b, a)
        for i in range(per_turn):
            pt = f"r{r}-m{i}".encode()
            assert rcv.decrypt(snd.encrypt(pt)) == pt
    return True


def out_of_order(mk, n=12):
    a, b = mk()
    wires = [(f"m{i}".encode(), a.encrypt(f"m{i}".encode())) for i in range(n)]
    random.Random(7).shuffle(wires)
    got, deferred = set(), 0
    for pt, w in wires:
        try:
            got.add(b.decrypt(w))
        except Exception as e:
            if type(e).__name__ != "Deferred":
                raise
            deferred += 1
    if deferred:
        got.update(b.drain())
    assert got == {pt for pt, _ in wires}, f"missing {len(wires) - len(got)}"
    return True


def message_loss(mk):
    a, b = mk()
    first = a.encrypt(b"lost-1")      # the attested header of epoch 1
    a.encrypt(b"lost-2")
    try:
        assert b.decrypt(a.encrypt(b"kept")) == b"kept"
    except Exception as e:
        if type(e).__name__ != "Deferred":
            raise
        b.decrypt(first)              # retransmission opens the epoch
        assert b"kept" in b.drain()
    assert a.decrypt(b.encrypt(b"reply")) == b"reply"
    return True


def tamper_rejected(mk):
    a, b = mk()
    w = bytearray(a.encrypt(b"hello"))
    w[-1] ^= 1
    try:
        b.decrypt(bytes(w))
        return False
    except Exception:
        return True


def long_run(mk, n=200):
    a, b = mk()
    for i in range(n):
        snd, rcv = (a, b) if (i // 5) % 2 == 0 else (b, a)
        pt = os.urandom(24)
        assert rcv.decrypt(snd.encrypt(pt)) == pt
    return True


def main():
    makers = {
        "DR": lambda: DRSession.pair(SS),
        "SIKRE": lambda: SIKRESession.pair(SS, attest_every=True),
        "SIKRE-E": lambda: SIKRESession.pair(SS, attest_every=False),
    }
    checks = [ping_pong, out_of_order, message_loss, tamper_rejected, long_run]
    ok = True
    for name, mk in makers.items():
        for c in checks:
            try:
                r = c(mk)
            except Exception as e:
                r = f"EXC {e}"
            ok &= r is True
            print(f"{name:8s} {c.__name__:16s} {r}")
    print("ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
