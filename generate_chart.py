#!/usr/bin/env python3
"""Render assets/lattice_scaling.png from verified crypto_results.json."""

import json
import os
import math
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Polygon

os.makedirs("assets", exist_ok=True)

with open("crypto_results.json", "r", encoding="utf-8") as f:
    data = json.load(f)

kem = data["ml_kem_768"]
lll = data["lll_attack"]
dims = lll["dimensions"]
wall = lll["ml_kem_768_wall"]

# High-contrast modern dark-slate dashboard palette
BG = "#0f172a"
PANEL = "#1e293b"
BORDER = "#334155"
TEXT = "#f8fafc"
MUTED = "#94a3b8"
CYAN = "#38bdf8"
EMERALD = "#10b981"
AMBER = "#f59e0b"
ROSE = "#f43f5e"
VIOLET = "#a78bfa"

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "axes.edgecolor": BORDER,
    "axes.linewidth": 1.0,
})

fig, axes = plt.subplots(1, 3, figsize=(16.5, 5.4), dpi=180)
fig.patch.set_facecolor(BG)
plt.subplots_adjust(left=0.055, right=0.97, top=0.80, bottom=0.15, wspace=0.30)

fig.suptitle(
    "lattice-kyber-zero  |  NIST FIPS 203 ML-KEM-768 Benchmarks & LLL Kannan LWE Cryptanalysis",
    color=TEXT, fontsize=14.5, fontweight="bold", y=0.94
)
fig.text(
    0.5, 0.875,
    f"Zero-Dependency C++17  ·  FIPS 202 Vectors: {kem['fips202_vectors_passed']}/{kem['fips202_vectors_total']} PASS  ·  "
    f"NTT vs Schoolbook: {kem['ntt_discrepancies']} errors ({kem['ntt_trials']} trials)  ·  "
    f"ML-KEM-768 Roundtrips: {kem['roundtrips_passed']}/{kem['roundtrips_total']}  ·  "
    f"Tamper Implicit Reject: {kem['tamper_reject_passed']}/{kem['roundtrips_total']}",
    color=MUTED, fontsize=9.2, ha="center"
)

# ----------------------------------------------------------------------------
# Panel 1: ML-KEM-768 Throughput (ops/sec + ms/op)
# ----------------------------------------------------------------------------
ax1 = axes[0]
ax1.set_facecolor(PANEL)
ops_labels = ["KeyGen", "Encaps", "Decaps"]
ops_vals = [kem["keygen_ops_sec"], kem["encaps_ops_sec"], kem["decaps_ops_sec"]]
ms_vals = [kem["keygen_ms"], kem["encaps_ms"], kem["decaps_ms"]]
bar_colors = [CYAN, EMERALD, VIOLET]

bars = ax1.bar(ops_labels, ops_vals, color=bar_colors, width=0.52, edgecolor=TEXT, linewidth=0.6, zorder=3)
ax1.grid(axis="y", color=BORDER, linestyle="--", alpha=0.6, zorder=0)
ax1.set_ylabel("Throughput (ops / sec)", color=TEXT, fontsize=10, fontweight="bold")
ax1.set_title("ML-KEM-768 Throughput (Pure C++17)", color=TEXT, fontsize=11, fontweight="bold", pad=10)
ax1.tick_params(colors=TEXT, labelsize=9.5)
ax1.set_ylim(0, max(ops_vals) * 1.28)
ax1.spines["top"].set_visible(False)
ax1.spines["right"].set_visible(False)

for bar, ops, ms in zip(bars, ops_vals, ms_vals):
    ax1.text(
        bar.get_x() + bar.get_width() / 2.0,
        bar.get_height() + max(ops_vals) * 0.03,
        f"{ops:,.0f} /s\n({ms:.3f} ms)",
        ha="center", va="bottom", color=TEXT, fontsize=8.8, fontweight="bold"
    )

sizes = kem["sizes"]
ax1.text(
    0.5, 0.04,
    f"ek = {sizes['ek']} B  |  dk = {sizes['dk']} B  |  ct = {sizes['ct']} B  |  ss = {sizes['ss']} B",
    transform=ax1.transAxes, ha="center", va="bottom", color=MUTED, fontsize=8.2,
    bbox=dict(boxstyle="round,pad=0.35", facecolor=BG, edgecolor=BORDER, alpha=0.9)
)

# ----------------------------------------------------------------------------
# Panel 2: LLL Kannan LWE Attack — Runtime (log ms) & Recovery Rate (%)
# ----------------------------------------------------------------------------
ax2 = axes[1]
ax2.set_facecolor(PANEL)

ns = [row["n"] for row in dims]
ms_lll = [max(row["avg_ms"], 1e-3) for row in dims]
rec_cbd = [row["recovery_rate"] * 100.0 for row in dims]

cliff = lll.get("phase_transition_sigma7_5", [])
ns_cliff = [row["n"] for row in cliff]
rec_cliff = [row["recovery_rate"] * 100.0 for row in cliff]

l1 = ax2.plot(ns, ms_lll, marker="o", color=AMBER, linewidth=2.4, markersize=6.2, label="LLL Runtime (CBD₂, ms)", zorder=4)
ax2.set_yscale("log")
ax2.set_ylim(0.12, 3500)
ax2.grid(True, which="both", color=BORDER, linestyle="--", alpha=0.5, zorder=0)
ax2.set_xlabel("LWE Secret Dimension n  (embedding d = 2n+1, q = 3329)", color=TEXT, fontsize=9.2, fontweight="bold")
ax2.set_ylabel("Avg LLL Runtime (ms, log scale)", color=AMBER, fontsize=9.8, fontweight="bold")
ax2.set_title("LLL Kannan LWE Attack Scaling & Cliff", color=TEXT, fontsize=11, fontweight="bold", pad=10)
ax2.tick_params(axis="x", colors=TEXT, labelsize=8.8)
ax2.tick_params(axis="y", colors=AMBER, labelsize=9)
ax2.set_xticks(ns)
ax2.spines["top"].set_visible(False)

ax2b = ax2.twinx()
l2 = ax2b.plot(ns, rec_cbd, marker="s", linestyle="--", color=EMERALD, linewidth=2.0, markersize=5.5, label="Recovery % (CBD₂ σ=1)", zorder=5)
l3 = []
if cliff:
    l3 = ax2b.plot(ns_cliff, rec_cliff, marker="^", linestyle="-.", color=ROSE, linewidth=2.0, markersize=6.0, label="Recovery % (σ=7.5 cliff)", zorder=6)
ax2b.set_ylabel("Exact Secret Recovery (%)", color=EMERALD, fontsize=9.8, fontweight="bold")
ax2b.tick_params(axis="y", colors=EMERALD, labelsize=9)
ax2b.set_ylim(-15, 118)
ax2b.spines["top"].set_visible(False)
ax2b.spines["right"].set_color(EMERALD)

# Annotate ML-KEM-768 exponential wall in clean bottom-left region below n=8 point
ax2.text(
    0.03, 0.03,
    f"ML-KEM-768 (n·k = {wall['n_times_k']}, d = {wall['embedding_dim']}):\n"
    f"LLL δ₀^d ≈ 10^{wall['lll_log10_approx_factor']:.1f}  >>  uSVP gap {wall['usvp_gap']:.1f}×\n"
    f"BKZ-{wall['bkz_block_size_est']} ≈ 2^{wall['classical_core_svp_bits']} classical ops",
    transform=ax2.transAxes, ha="left", va="bottom", color=TEXT, fontsize=7.5,
    bbox=dict(boxstyle="round,pad=0.34", facecolor=BG, edgecolor=ROSE, linewidth=1.1, alpha=0.95)
)

lines = l1 + l2 + l3
labels = [l.get_label() for l in lines]
ax2.legend(lines, labels, loc="upper left", bbox_to_anchor=(0.02, 0.84), facecolor=BG, edgecolor=BORDER, labelcolor=TEXT, fontsize=7.5)

# ----------------------------------------------------------------------------
# Panel 3: 2D Skewed vs LLL-Reduced Lattice Basis Diagram
# ----------------------------------------------------------------------------
ax3 = axes[2]
ax3.set_facecolor(PANEL)

# Integer lattice Z^2 points in view
gx, gy = np.meshgrid(np.arange(-1, 10), np.arange(-1, 10))
ax3.scatter(gx.ravel(), gy.ravel(), color="#475569", s=16, zorder=1, label="Lattice Z²")

# Skewed unimodular basis: b1 = (3, 4), b2 = (5, 7) -> det = 3*7 - 4*5 = 1, angle = 1.33 deg
b1 = np.array([3.0, 4.0])
b2 = np.array([5.0, 7.0])
# LLL reduced basis: v1 = (1, 0), v2 = (0, 1)
v1 = np.array([1.0, 0.0])
v2 = np.array([0.0, 1.0])

# Fundamental parallelepipeds
skew_poly = Polygon([[0, 0], b1, b1 + b2, b2], closed=True, facecolor=ROSE, alpha=0.14, edgecolor=ROSE, linestyle=":", linewidth=1.0, zorder=2)
red_poly = Polygon([[0, 0], v1, v1 + v2, v2], closed=True, facecolor=EMERALD, alpha=0.28, edgecolor=EMERALD, linewidth=1.2, zorder=3)
ax3.add_patch(skew_poly)
ax3.add_patch(red_poly)

# Skewed vectors
ax3.annotate("", xy=b1, xytext=(0, 0), arrowprops=dict(arrowstyle="-|>", color=ROSE, lw=2.3, mutation_scale=13), zorder=4)
ax3.annotate("", xy=b2, xytext=(0, 0), arrowprops=dict(arrowstyle="-|>", color=AMBER, lw=2.3, mutation_scale=13), zorder=4)

# Reduced vectors (scaled slightly visually? No, keep true coordinates so geometry is 100% authentic!)
ax3.annotate("", xy=v1, xytext=(0, 0), arrowprops=dict(arrowstyle="-|>", color=EMERALD, lw=2.8, mutation_scale=14), zorder=5)
ax3.annotate("", xy=v2, xytext=(0, 0), arrowprops=dict(arrowstyle="-|>", color=CYAN, lw=2.8, mutation_scale=14), zorder=5)

ax3.text(b1[0] + 0.25, b1[1] - 0.35, "b₁=(3,4)", color=ROSE, fontsize=8.8, fontweight="bold")
ax3.text(b2[0] + 0.25, b2[1] - 0.15, "b₂=(5,7)", color=AMBER, fontsize=8.8, fontweight="bold")
ax3.text(1.15, -0.45, "v₁=(1,0)", color=EMERALD, fontsize=8.8, fontweight="bold")
ax3.text(-0.85, 1.18, "v₂=(0,1)", color=CYAN, fontsize=8.8, fontweight="bold")

cos_th = np.dot(b1, b2) / (np.linalg.norm(b1) * np.linalg.norm(b2))
ang_deg = math.degrees(math.acos(min(1.0, max(-1.0, cos_th))))
od_before = np.linalg.norm(b1) * np.linalg.norm(b2) / abs(b1[0]*b2[1] - b1[1]*b2[0])

ax3.text(
    0.04, 0.96,
    f"Skewed Basis (det = 1):\n"
    f"  θ = {ang_deg:.2f}°, defect = {od_before:.1f}×\n"
    f"After LLL (δ = 0.99):\n"
    f"  θ = 90.00°, defect = 1.0×",
    transform=ax3.transAxes, ha="left", va="top", color=TEXT, fontsize=8.1,
    bbox=dict(boxstyle="round,pad=0.38", facecolor=BG, edgecolor=BORDER, alpha=0.92)
)

ax3.set_xlim(-1.2, 8.8)
ax3.set_ylim(-1.2, 8.8)
ax3.set_aspect("equal", adjustable="box")
ax3.grid(True, color=BORDER, linestyle="--", alpha=0.35, zorder=0)
ax3.set_title("2D Skewed vs LLL-Reduced Basis", color=TEXT, fontsize=11, fontweight="bold", pad=10)
ax3.set_xlabel("x₁", color=TEXT, fontsize=9.5, fontweight="bold")
ax3.set_ylabel("x₂", color=TEXT, fontsize=9.5, fontweight="bold")
ax3.tick_params(colors=TEXT, labelsize=8.8)
ax3.spines["top"].set_visible(False)
ax3.spines["right"].set_visible(False)

out_path = "assets/lattice_scaling.png"
fig.savefig(out_path, dpi=180, facecolor=BG)
plt.close(fig)
print(f"Saved {out_path}")
