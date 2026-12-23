"""Figures for the paper: black and white line art, with light blue or light
green fill marking the components and results that are new in SIKRE."""

import json
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, "..", "results")
FIG = os.path.join(HERE, "..", "figures")

BLUE = "#BBD7EE"      # new mechanism
GREEN = "#C6E0B4"     # new result
GREY = "#FFFFFF"
EDGE = "black"

plt.rcParams.update({
    "font.family": "serif", "font.size": 8, "axes.linewidth": 0.8,
    "figure.dpi": 300, "savefig.bbox": "tight", "savefig.pad_inches": 0.02,
    "hatch.linewidth": 0.6,
})


def load(name):
    with open(os.path.join(RES, name)) as f:
        return json.load(f)


def box(ax, xy, w, h, text, fill=GREY, fs=7, lw=0.9, ls="-"):
    ax.add_patch(mpatches.FancyBboxPatch(
        xy, w, h, boxstyle="round,pad=0.012,rounding_size=0.02",
        linewidth=lw, edgecolor=EDGE, facecolor=fill, linestyle=ls))
    ax.text(xy[0] + w / 2, xy[1] + h / 2, text, ha="center", va="center",
            fontsize=fs, zorder=5)


def arrow(ax, p, q, style="-|>", ls="-", lw=0.9):
    ax.annotate("", xy=q, xytext=p,
                arrowprops=dict(arrowstyle=style, linestyle=ls, linewidth=lw,
                                color=EDGE, shrinkA=1.5, shrinkB=1.5))


# ------------------------------------------------------- Fig 1: construction
def _route(ax, pts, ls="-", lw=0.9, head=True):
    """Orthogonal polyline with an arrow head on the final segment."""
    xs, ys = zip(*pts)
    ax.plot(xs, ys, linestyle=ls, linewidth=lw, color=EDGE,
            solid_joinstyle="miter", zorder=2)
    if head:
        arrow(ax, pts[-2], pts[-1], ls=ls, lw=lw)


def fig_construction():
    fig, ax = plt.subplots(figsize=(7.1, 3.3))
    ax.set_xlim(0, 10.6)
    ax.set_ylim(0, 5.0)
    ax.axis("off")

    # ---- legend band, in reserved space at the top
    ax.add_patch(mpatches.Rectangle((0.05, 4.46), 0.42, 0.34, facecolor=BLUE,
                                    edgecolor=EDGE, linewidth=0.9))
    ax.text(0.60, 4.63, "new in SIKRE", fontsize=7.2, va="center")
    ax.add_patch(mpatches.Rectangle((2.65, 4.46), 0.42, 0.34, facecolor=GREY,
                                    edgecolor=EDGE, linewidth=0.9))
    ax.text(3.20, 4.63, "unchanged Double Ratchet element", fontsize=7.2,
            va="center")

    # ---- inputs
    box(ax, (0.05, 3.30), 1.45, 0.50, "$RK_{t-1}$")
    box(ax, (0.05, 2.14), 1.45, 0.56, "$a_t,\\,A_t$\nratchet pair")
    box(ax, (0.05, 0.42), 1.45, 0.56, "$ik,\\,IK$\nidentity")

    # ---- mechanisms
    box(ax, (3.55, 3.20), 2.10, 0.70, "M3  transcript\n$TH_t=H(TH_{t-1}\\|h_t)$",
        fill=BLUE, fs=6.8)
    box(ax, (2.55, 2.16), 0.95, 0.52, "DH")
    box(ax, (3.55, 1.12), 3.10, 0.92,
        "M1  epoch attestation\n$b_t=H(RK_{t-1},t)$,  $s_t=ik+b_t$\n"
        "$V_t=IK+b_t B$", fill=BLUE, fs=6.6)
    box(ax, (6.45, 2.12), 1.05, 1.78, "root\nKDF")
    box(ax, (7.75, 0.42), 2.45, 0.70,
        "M2  bind\n$MK_i=\\mathrm{HKDF}(ck_i;\\,dh_t)$", fill=BLUE, fs=6.8)

    # ---- outputs
    box(ax, (8.75, 3.30), 1.45, 0.50, "$RK_t$")
    box(ax, (8.75, 2.16), 1.45, 0.50, "$CK_{t,0}$")

    # ---- routes
    arrow(ax, (1.50, 3.55), (3.55, 3.55))                       # RK -> M3
    _route(ax, [(5.65, 3.55), (6.05, 3.55), (6.05, 3.45), (6.45, 3.45)])
    arrow(ax, (1.50, 2.42), (2.55, 2.42))                       # ratchet -> DH
    ax.text(2.08, 2.60, "$B_{t-1}$", fontsize=6.3, ha="center")
    arrow(ax, (3.50, 2.42), (6.45, 2.42))                       # DH -> KDF
    ax.text(5.00, 2.56, "$dh_t$", fontsize=6.5, ha="center")
    arrow(ax, (7.50, 3.55), (8.75, 3.55))                       # KDF -> RK_t
    arrow(ax, (7.50, 2.42), (8.75, 2.42))                       # KDF -> CK
    arrow(ax, (9.48, 2.16), (9.48, 1.12))                       # CK -> M2

    # root key is read by the attestation, not consumed: dotted
    _route(ax, [(0.78, 3.30), (0.78, 1.82), (3.55, 1.82)], ls=":")
    # identity key feeds the attestation
    _route(ax, [(0.78, 0.42), (0.78, 0.18), (2.20, 0.18), (2.20, 1.38),
                (3.55, 1.38)])
    # epoch secret also keys the message-key binding: dotted
    _route(ax, [(3.02, 2.16), (3.02, 0.77), (7.75, 0.77)], ls=":")
    ax.text(5.40, 0.89, "$dh_t$", fontsize=6.5, ha="center")
    # the attestation goes out with the header
    arrow(ax, (6.65, 1.58), (7.95, 1.58))
    ax.text(7.30, 1.72, "$\\sigma_t$", fontsize=7, ha="center")
    ax.text(8.05, 1.58, "sent in $h_t$", fontsize=6.5, va="center")

    fig.savefig(os.path.join(FIG, "fig_construction.pdf"))
    plt.close(fig)


# ------------------------------------------------------ Fig 2: exposure grid
def fig_exposure():
    g = load("games.json")
    exps = sorted({r["exposure"] for r in g})
    goals = ["READ", "INJECT", "HIJACK"]
    prot = ["DR", "SIKRE-S", "SIKRE-D"]
    fig, axes = plt.subplots(1, 3, figsize=(7.1, 2.25), sharey=True)
    for ax, p in zip(axes, prot):
        m = np.zeros((len(exps), len(goals)))
        base = np.zeros((len(exps), len(goals)))
        for r in g:
            m[exps.index(r["exposure"]), goals.index(r["goal"])] = r[p]
            base[exps.index(r["exposure"]), goals.index(r["goal"])] = r["DR"]
        for i in range(len(exps)):
            for j in range(len(goals)):
                v = m[i, j]
                # green marks a cell the Double Ratchet loses and SIKRE holds
                face = GREEN if (v <= 0.5 and base[i, j] > 0.5) else GREY
                hatch = "////" if v > 0.5 else ""
                ax.add_patch(mpatches.Rectangle(
                    (j, len(exps) - 1 - i), 1, 1, facecolor=face,
                    edgecolor=EDGE, linewidth=0.7, hatch=hatch))
                ax.text(j + 0.5, len(exps) - 1 - i + 0.5, f"{v:.2f}",
                        ha="center", va="center", fontsize=6.5)
        ax.set_xlim(0, len(goals))
        ax.set_ylim(0, len(exps))
        ax.set_xticks(np.arange(len(goals)) + 0.5)
        ax.set_xticklabels(goals, fontsize=7)
        ax.set_yticks(np.arange(len(exps)) + 0.5)
        ax.set_yticklabels([e for e in reversed(exps)], fontsize=6.5)
        ax.set_title(p, fontsize=8)
        for s in ax.spines.values():
            s.set_visible(False)
        ax.tick_params(length=0)
    h = [mpatches.Patch(facecolor=GREY, edgecolor=EDGE, hatch="////",
                        label="adversary succeeds"),
         mpatches.Patch(facecolor=GREY, edgecolor=EDGE,
                        label="adversary fails"),
         mpatches.Patch(facecolor=GREEN, edgecolor=EDGE,
                        label="fails here, succeeds against DR")]
    fig.legend(handles=h, loc="lower center", ncol=3, frameon=False,
               fontsize=7, bbox_to_anchor=(0.5, -0.09))
    fig.savefig(os.path.join(FIG, "fig_exposure.pdf"))
    plt.close(fig)


# -------------------------------------------------------- Fig 3: overhead
def fig_overhead():
    t = load("trace.json")
    sweep = t["sweep"]
    bursts = sorted(int(b) for b in sweep)
    series = {k: [sweep[str(b)][k]["overhead_bytes_per_msg"] for b in bursts]
              for k in ["DR", "SIKRE-S", "SIKRE-E", "SIKRE-D"]}
    fig, ax = plt.subplots(figsize=(3.45, 2.35))
    ax.fill_between(bursts, series["DR"], series["SIKRE-E"], facecolor=GREEN,
                    alpha=0.85, linewidth=0, zorder=1)
    marks = {"DR": ("o", "-"), "SIKRE-S": ("s", "--"), "SIKRE-E": ("^", "-"),
             "SIKRE-D": ("D", ":")}
    for k, (m, ls) in marks.items():
        ax.plot(bursts, series[k], ls, marker=m, color="black", markersize=3.2,
                markerfacecolor="white", linewidth=0.9, label=k, zorder=3)
    ax.set_xlabel("messages per turn (burstiness)")
    ax.set_ylabel("protocol overhead (B/message)")
    ax.set_xticks(bursts)
    ax.grid(True, linewidth=0.3, color="0.8")
    ax.set_ylim(40, 205)
    ax.legend(fontsize=6.5, frameon=False, loc="upper center", ncol=2,
              bbox_to_anchor=(0.55, 1.0))
    ax.annotate("attestation amortised\nover the turn", xy=(8, 69),
                xytext=(9.0, 108), fontsize=6.5, ha="center",
                arrowprops=dict(arrowstyle="->", linewidth=0.7))
    fig.savefig(os.path.join(FIG, "fig_overhead.pdf"))
    plt.close(fig)


# ---------------------------------------------------------- Fig 4: healing
def fig_heal():
    h = load("heal.json")["burst4"]
    models = ["chain-key", "session-state", "session+identity"]
    prot = ["DR", "SIKRE-S", "SIKRE-D"]
    fig, axes = plt.subplots(2, 1, figsize=(3.45, 3.3), sharex=True)
    width = 0.26
    x = np.arange(len(models))
    hatches = ["////", "", "\\\\\\\\"]
    faces = [GREY, GREEN, GREEN]
    for ax, key, lab in zip(
            axes, ["ever_success", "mean_attack_window"],
            ["adversary succeeds at least once",
             "successful attempts (mean)"]):
        for i, p in enumerate(prot):
            vals = [h[p][m][key] for m in models]
            bars = ax.bar(x + (i - 1) * width, vals, width, facecolor=faces[i],
                          edgecolor=EDGE, linewidth=0.8, hatch=hatches[i],
                          label=p)
            for rect, v in zip(bars, vals):
                if v == 0:
                    ax.text(rect.get_x() + rect.get_width() / 2, 0.015, "0",
                            ha="center", fontsize=6)
        ax.set_xticks(x)
        ax.set_xticklabels(models, fontsize=6.5)
        ax.set_ylabel(lab, fontsize=6.3)
        ax.grid(True, axis="y", linewidth=0.3, color="0.85")
        ax.set_axisbelow(True)
    axes[0].legend(fontsize=6, frameon=False, loc="upper left", ncol=3)
    fig.subplots_adjust(hspace=0.12)
    fig.savefig(os.path.join(FIG, "fig_heal.pdf"))
    plt.close(fig)


# ------------------------------------------------------------ Fig 5: cost
def fig_cost():
    b = load("bench.json")
    prot = ["DR", "SIKRE-S", "SIKRE-D"]
    enc = [b["protocols"][p]["encrypt_us"][0] for p in prot]
    dec = [b["protocols"][p]["decrypt_us"][0] for p in prot]
    rat = [b["protocols"][p]["ratchet_us"][0] for p in prot]
    fig, axes = plt.subplots(1, 2, figsize=(7.1, 2.25))
    x = np.arange(len(prot))
    axes[0].bar(x - 0.18, enc, 0.34, facecolor=GREY, edgecolor=EDGE,
                linewidth=0.8, hatch="////", label="encrypt")
    axes[0].bar(x + 0.18, dec, 0.34, facecolor=GREEN, edgecolor=EDGE,
                linewidth=0.8, label="decrypt")
    axes[0].set_ylabel("per message ($\\mu$s)", fontsize=7)
    axes[0].legend(fontsize=6.5, frameon=False)
    axes[1].bar(x, rat, 0.45, facecolor=GREEN, edgecolor=EDGE, linewidth=0.8)
    axes[1].set_ylabel("per epoch turnover ($\\mu$s)", fontsize=7)
    for ax in axes:
        ax.set_xticks(x)
        ax.set_xticklabels(prot, fontsize=7)
        ax.grid(True, axis="y", linewidth=0.3, color="0.85")
        ax.set_axisbelow(True)
    for i, v in enumerate(rat):
        axes[1].text(i, v + 12, f"{v:.0f}", ha="center", fontsize=6.5)
    fig.savefig(os.path.join(FIG, "fig_cost.pdf"))
    plt.close(fig)


# ------------------------------------------------------------- Fig 6: SAC
def fig_stats():
    s = load("stats.json")
    fig, axes = plt.subplots(1, 2, figsize=(3.45, 1.95))
    ps = [r["p"] for r in s["holm"]]
    ax = axes[0]
    ax.hist(ps, bins=10, range=(0, 1), facecolor=GREEN, edgecolor=EDGE,
            linewidth=0.8)
    ax.axhline(len(ps) / 10, linestyle="--", linewidth=0.8, color="black")
    ax.set_xlabel("p-value", fontsize=6.5)
    ax.set_ylabel("tests", fontsize=6.5)
    ax.tick_params(labelsize=6)
    ax.text(0.03, len(ps) / 10 + 0.4, "uniform", fontsize=5.5)

    ax = axes[1]
    labels, means, devs = [], [], []
    for k, v in s["sac"].items():
        labels.append(k)
        means.append(v["mean"])
        devs.append(v["max_abs_dev"])
    x = np.arange(len(labels))
    ax.bar(x, means, 0.4, yerr=devs, capsize=3, facecolor=GREEN,
           edgecolor=EDGE, linewidth=0.8,
           error_kw=dict(linewidth=0.8, capthick=0.8))
    ax.axhline(0.5, linestyle="--", linewidth=0.8, color="black")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=6.5)
    ax.set_ylim(0.3, 0.7)
    ax.set_ylabel("SAC flip prob.", fontsize=6.5)
    ax.tick_params(labelsize=6)
    ax.text(len(labels) - 0.52, 0.513, "ideal 0.5", fontsize=5.5)
    for ax in axes:
        ax.grid(True, axis="y", linewidth=0.3, color="0.85")
        ax.set_axisbelow(True)
    fig.savefig(os.path.join(FIG, "fig_stats.pdf"))
    plt.close(fig)


if __name__ == "__main__":
    os.makedirs(FIG, exist_ok=True)
    which = sys.argv[1:] or ["construction", "exposure", "overhead", "heal",
                             "cost", "stats"]
    for w in which:
        globals()["fig_" + w]()
        print("wrote fig_" + w)
