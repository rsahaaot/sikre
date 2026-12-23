"""Two-party conversation traces from the Cornell Movie-Dialogs Corpus.

The corpus is open and carries speaker labels, so runs of consecutive
utterances by one speaker are available. Those runs are what decides how often
a ratchet epoch turns over, which is the quantity our overhead depends on.
"""

import os

import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT = os.path.join(HERE, "..", "data", "movie_lines.parquet")


def load_traces(path=DEFAULT, max_conv=400, min_len=12, seed=0):
    """Return [(speaker_flags, payload_lengths)] for two-party conversations."""
    df = pd.read_parquet(path)
    df["ln"] = df["lineID"].str[1:].astype(int)
    df = df.sort_values(["movieID", "ln"])
    out = []
    for _, g in df.groupby("movieID", sort=False):
        speakers, cur = [], []
        for cid, utt in zip(g["characterID"], g["utterance"]):
            cur.append((cid, utt))
        # split a movie into two-party stretches
        run = []
        for cid, utt in cur:
            ids = {c for c, _ in run} | {cid}
            if len(ids) > 2:
                if len(run) >= min_len:
                    out.append(run)
                run = [(cid, utt)]
            else:
                run.append((cid, utt))
        if len(run) >= min_len:
            out.append(run)
    convs = []
    for run in out:
        ids = sorted({c for c, _ in run})
        if len(ids) != 2:
            continue
        flags = [0 if c == ids[0] else 1 for c, _ in run]
        if flags[0] != 0:
            flags = [1 - f for f in flags]
        lens = [max(1, len(str(u).encode("utf-8"))) for _, u in run]
        convs.append((flags, lens))
    convs.sort(key=lambda c: -len(c[0]))
    rng = __import__("random").Random(seed)
    rng.shuffle(convs)
    return convs[:max_conv]


def epoch_count(flags):
    """Number of ratchet epochs: one per change of speaker."""
    return 1 + sum(1 for i in range(1, len(flags)) if flags[i] != flags[i - 1])


if __name__ == "__main__":
    convs = load_traces()
    n = sum(len(f) for f, _ in convs)
    e = sum(epoch_count(f) for f, _ in convs)
    print(f"conversations={len(convs)} messages={n} epochs={e} "
          f"msgs/epoch={n / e:.2f} "
          f"mean_payload={sum(sum(l) for _, l in convs) / n:.1f}B")
