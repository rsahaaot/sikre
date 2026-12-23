# SIKRE: Signed Identity-Keyed Ratchet Epochs

Reference implementation, adversaries, and experiment scripts for the paper
*SIKRE: Signed Identity-Keyed Ratchet Epochs for Secure Messaging
Applications*.

SIKRE is a Double Ratchet variant that authenticates each epoch with a blinded
signature. The signing scalar is `s_t = ik + b_t mod L`, where `ik` is the
sender's long-term identity secret and `b_t` a blinding scalar derived from the
shared root key. The receiver rebuilds the verification key as
`V_t = IK + b_t*B` from material it already holds, so no key bytes go on the
wire, and an outsider, holding neither secret, cannot form `V_t` at all.

The ratchet share `A_t` is authenticated by sitting inside the signed epoch
header. It is deliberately **not** folded into `V_t`: the sender supplies it as
a group element, so an adversary holding only the root key could publish
`A_t = z*B - IK - b_t*B` and get `V_t = z*B`, cancelling the identity key out
of its own verification key. `tests/test_keybinding.py` carries that forgery as
a regression test.

Three mechanisms:

| | Change | Effect |
|---|---|---|
| M1 | blinded epoch attestation | forging an epoch needs the identity secret *and* the root key |
| M2 | message keys bound to the epoch DH secret | a leaked chain key opens and forges nothing |
| M3 | root update chained to epoch headers | a disputed epoch history fails within one epoch |

## Results

Adversary success rate over 200 trials per cell, measured by running the
attacks against a live honest receiver:

| Exposure | Goal | DR | SIKRE-S | SIKRE-D |
|---|---|---|---|---|
| E1 message key | READ / INJECT | 1.00 | 1.00 | 1.00 |
| E2 chain key | READ / INJECT | 1.00 | **0.00** | **0.00** |
| E3 root key | HIJACK | 1.00 | **0.00** | **0.00** |
| E4 ratchet secret | any | 0.00 | 0.00 | 0.00 |
| E5 peer state (KCI) | HIJACK | 1.00 | **0.00** | 1.00 |
| E6 identity key only | HIJACK | 0.00 | 0.00 | 0.00 |

Cost: one signature and one verification per epoch. Median of six runs on a
shared cloud VM: 358 microseconds per epoch, a factor of 3.0 over the
baseline. Three variants: SIKRE-S carries the 64-byte attestation on every
message; SIKRE-E carries it once per epoch, so an in-epoch message is the same
125 bytes as the Double Ratchet; SIKRE-D swaps the signature for a 128-byte
ring attestation, which restores receiver-side deniability and gives up
impersonation resistance. Ratchet keys stay ordinary X25519 pairs, and the
message flow and out-of-order handling are unchanged.

## Layout

```
sikre/          protocol code
  primitives.py   HKDF, AEAD, Ed25519 key blinding, 2-ring OR-proof
  dr.py           Double Ratchet baseline (Signal specification)
  sikre.py        SIKRE, modes "sig" and "dvs"
  bireki.py       exposure games and biased-input key streams
  algcheck.py     generic-group decision procedure for the epoch key shape
experiments/    measurement drivers, one file per table or figure
tests/          correctness suite
paper/          LaTeX source, figures, bibliography
results/        JSON output of every experiment
figures/        generated PDFs
```

## Reproducing

```bash
pip install -r requirements.txt
python tests/test_protocol.py          # correctness: ordering, loss, tamper
python tests/test_keybinding.py        # the epoch-key forgery and the fix
python sikre/algcheck.py               # generic-group check over key shapes
python data/fetch_data.py              # open corpus, ~15 MB
python experiments/run_bench.py        # Table V
python experiments/run_trace.py        # Fig. 4, corpus statistics
python experiments/run_heal.py         # Table IV, Fig. 3
python experiments/run_stats.py        # Fig. 6
python -c "import json,sys; sys.path.insert(0,'.'); from sikre.bireki import run_games; json.dump(run_games(200), open('results/games.json','w'), indent=1)"
python experiments/make_figures.py     # all figures
```

`run_bench.py` takes a few minutes; the rest run in under two minutes each on
two cores. Every number in the paper comes from `results/*.json`.

## Data

The trace experiments use the Cornell Movie-Dialogs Corpus, an open corpus with
speaker labels. `data/fetch_data.py` downloads it. Burstiness is swept
separately as a declared parameter, because scripted dialogue alternates
speakers almost every line and is the worst case for a per-epoch cost.

## Status

This is research code. It implements the protocol faithfully and is useful for
measurement and review. It has not been audited, it is not constant-time at the
Python layer, and it should not be deployed.

## License

MIT for the code. The corpus keeps its own terms.
