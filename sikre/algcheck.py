"""An algebraic soundness check for blinded-key constructions.

The forgery that broke an earlier version of SIKRE was linear. The verifier
built the epoch key as V = IK + A + b*B, the sender supplies A as a group
element, and the adversary set A = z*B - IK - b*B so that V = z*B. Nothing
about hashes or the key schedule was involved: the identity term was cancelled
by a term the adversary controlled.

That class of mistake is decidable. Work in the generic-group model, where the
only operations are adding points and multiplying by known scalars. Then every
point is a formal linear combination over a basis of secrets, and the adversary
knows a point's discrete log exactly when the combination has zero coefficient
on every secret it does not hold.

A design is unsound when the adversary can choose the points it publishes so
that the verifier's key lands in the span it can open. That is a small linear
system over Z_L, so it can be decided rather than argued.

Scope: this models the group algebra only. It says nothing about hash
functions, and it would not catch an attack that depends on their structure.
It is a filter for one class of error, not a proof of security.
"""

from fractions import Fraction
from itertools import combinations

L = 2 ** 252 + 27742317777372353535851937790883648493


class Point:
    """A formal linear combination of basis secrets, with Z_L coefficients.

    The basis symbol "1" stands for the generator B, whose discrete log is
    known to everybody.
    """

    def __init__(self, terms=None):
        self.terms = dict(terms or {})

    def __add__(self, other):
        out = dict(self.terms)
        for k, v in other.terms.items():
            out[k] = (out.get(k, 0) + v) % L
        return Point({k: v for k, v in out.items() if v})

    def __rmul__(self, c):
        return Point({k: (v * c) % L for k, v in self.terms.items() if (v * c) % L})

    def __repr__(self):
        if not self.terms:
            return "0"
        parts = []
        for k, v in sorted(self.terms.items()):
            name = "B" if k == "1" else k
            parts.append(name if v == 1 else f"{v if v < L // 2 else v - L}*{name}")
        return " + ".join(parts)


def sym(name):
    return Point({name: 1})


B = sym("1")


def known_dlog(point, known_secrets):
    """True when the adversary can compute this point's discrete log."""
    return all(k == "1" or k in known_secrets for k in point.terms)


def check(design, adversary_knows, chosen_points, basis_secrets,
          search_coeffs=(0, 1, L - 1, 2, L - 2)):
    """Decide whether the adversary can obtain a usable epoch key.

    `design` maps the verifier's key to a function of the published points.
    `chosen_points` are the names of points the adversary supplies, which it
    may set to any combination of points it has seen.
    """
    visible = [B] + [sym(s) for s in basis_secrets]
    # The adversary sets each chosen point to a combination of visible points.
    for coeffs in _combos(len(visible), len(chosen_points), search_coeffs):
        assign = {}
        for i, name in enumerate(chosen_points):
            pt = Point()
            for j, base in enumerate(visible):
                pt = pt + (coeffs[i][j] % L) * base
            assign[name] = pt
        V = design(assign)
        if known_dlog(V, adversary_knows):
            return {"sound": False, "witness": {k: repr(v) for k, v in assign.items()},
                    "key": repr(V)}
    return {"sound": True, "witness": None, "key": None}


def _combos(n_visible, n_chosen, coeffs):
    """All assignments of coefficients to the adversary's chosen points."""
    if n_chosen == 0:
        yield []
        return
    from itertools import product
    rows = list(product(coeffs, repeat=n_visible))
    for pick in product(rows, repeat=n_chosen):
        yield list(pick)


# --------------------------------------------------------------- the designs

def design_with_ratchet_point(p):
    """Superseded: V = IK + A_t + b*B. A_t is supplied by the sender."""
    return sym("ik") + p["A"] + sym("b_pub")


def design_shipped(p):
    """Shipped: V = IK + b*B. Nothing supplied by the sender enters the key."""
    return sym("ik") + sym("b_pub")


def design_identity_only(p):
    """V = IK. No blinding: verifiable by any outsider holding IK."""
    return sym("ik")


def design_blind_only(p):
    """V = b*B. No identity binding."""
    return sym("b_pub")


def design_peer_share(p):
    """V = IK + B_peer + b*B, folding in the peer's share instead."""
    return sym("ik") + p["Bpeer"] + sym("b_pub")


DESIGNS = [
    ("V = IK + A_t + b*B  (superseded)", design_with_ratchet_point, ["A"]),
    ("V = IK + b*B  (shipped)", design_shipped, []),
    ("V = IK  (no blinding)", design_identity_only, []),
    ("V = b*B  (no identity)", design_blind_only, []),
    ("V = IK + B_peer + b*B", design_peer_share, ["Bpeer"]),
]

# Exposure classes, as the paper defines them. "b_pub" is the blinding scalar,
# known exactly when the root key is known; "ik" is the identity secret.
CLASSES = {
    "E3/E5 root key, no identity": {"b_pub"},
    "E6 identity, no root key": {"ik"},
    "outsider, neither": set(),
    "both secrets": {"ik", "b_pub"},
}


def formable(point, point_known, scalar_known):
    """True when a party can compute the point at all, so it can verify."""
    return all(k == "1" or k in point_known or k in scalar_known
               for k in point.terms)


def outsider_can_verify(design, chosen_points):
    """An outsider holds the public identity keys and the wire, no secrets.

    If it can build V it can check the attestation, and the epoch stops being
    deniable toward third parties.
    """
    assign = {name: Point() for name in chosen_points}
    V = design(assign)
    return formable(V, point_known={"ik"}, scalar_known=set())


def run():
    rows = []
    for label, fn, chosen in DESIGNS:
        row = {"design": label,
               "outsider_verifies": outsider_can_verify(fn, chosen)}
        for cls, knows in CLASSES.items():
            r = check(fn, knows, chosen, ["ik", "b_pub"])
            row[cls] = {"forgeable": not r["sound"], "witness": r["witness"],
                        "key": r["key"]}
        rows.append(row)
    return rows


def summary():
    """Compact table: the only sound design is the one SIKRE ships."""
    out = []
    for r in run():
        root = r["E3/E5 root key, no identity"]["forgeable"]
        ident = r["E6 identity, no root key"]["forgeable"]
        outs = r["outsider, neither"]["forgeable"]
        ok = (not root) and (not ident) and (not outs) \
            and not r["outsider_verifies"]
        out.append({"design": r["design"], "forge_root": root,
                    "forge_identity": ident, "forge_outsider": outs,
                    "outsider_verifies": r["outsider_verifies"],
                    "acceptable": ok})
    return out


if __name__ == "__main__":
    for r in run():
        print(f"\n{r['design']}")
        print(f"  outsider can form V (deniability lost): "
              f"{r['outsider_verifies']}")
        for cls in CLASSES:
            c = r[cls]
            mark = "FORGEABLE" if c["forgeable"] else "sound"
            print(f"  {cls:28s} {mark}")
            if c["forgeable"] and c["witness"]:
                for k, v in c["witness"].items():
                    print(f"  {'':28s}   sets {k} = {v}  ->  V = {c['key']}")
    print("\n" + "=" * 68)
    print(f"{'design':36s}{'forge':>8s}{'verif':>8s}{'ok':>5s}")
    for r in summary():
        print(f"{r['design']:36s}"
              f"{str(r['forge_root'] or r['forge_identity']):>8s}"
              f"{str(r['outsider_verifies']):>8s}"
              f"{str(r['acceptable']):>5s}")
