# lattice-kyber-zero

**Zero-dependency C++17 NIST FIPS 203 ML-KEM-768 (Kyber) post-quantum key encapsulation mechanism + from-scratch LLL lattice-reduction cryptanalysis engine.**

[**Launch Interactive Web Lab (GitHub Pages)**](https://psreek-ai.github.io/lattice-kyber-zero/) — drag 2D lattice bases and watch LLL snap them orthogonal step-by-step, crack live toy-LWE keys in your browser, step through $\mathbb{Z}_{3329}$ NTT butterflies, and flip bits in real ML-KEM-768 ciphertexts to trigger Fujisaki-Okamoto implicit rejection.

![ML-KEM-768 Benchmarks and LLL Kannan LWE Cryptanalysis](assets/lattice_scaling.png)

---

## What Is Inside

| File | Description |
| --- | --- |
| [`ml_kem_768.cpp`](ml_kem_768.cpp) | Standalone, zero-dependency C++17 implementation of **NIST FIPS 202** (`Keccak-f[1600]`, `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`) and **NIST FIPS 203 ML-KEM-768** (`n=256, k=3, q=3329, η₁=2, η₂=2, d_u=10, d_v=4`), complete with Cooley-Tukey/Gentleman-Sande `BitRev7` NTT, `K-PKE`, and full Fujisaki-Okamoto CCA2 implicit rejection + built-in cryptographic test & benchmark suite. |
| [`lll_attack.cpp`](lll_attack.cpp) | Standalone, zero-dependency C++17 **Lenstra-Lenstra-Lovász (LLL)** lattice basis reduction engine (`δ = 0.99`, exact `int64_t` integer basis + 80-bit `long double` Gram-Schmidt) and **Bai-Galbraith / Kannan primal embedding** LWE attack engine that recovers weak toy-LWE secret keys in milliseconds and empirically measures the exponential wall separating toy LWE from ML-KEM-768. |
| [`crypto_results.json`](crypto_results.json) | Exact machine-readable verification, throughput, and LLL scaling metrics emitted by `make verify`. |
| [`generate_chart.py`](generate_chart.py) | Renders `assets/lattice_scaling.png` directly from `crypto_results.json`. |
| [`index.html`](index.html) | Standalone GitHub Pages interactive lab featuring live 2D LLL reduction, a browser Toy-LWE cracker, an interactive $\mathbb{Z}_{3329}$ NTT butterfly SVG visualizer, and a real in-browser FIPS 203 ML-KEM-768 ciphertext bit-flipper. |

---

## Verified Cryptographic Test & Benchmark Results

Compiled with `g++ -O3 -std=c++17 -Wall -Wextra -Werror` (zero external libraries — no OpenSSL, no libsodium, no GMP/fplll):

### 1. NIST FIPS 202 & FIPS 203 ML-KEM-768 Verification (`./ml_kem_768`)

| Check | Result |
| --- | --- |
| Official NIST FIPS 202 vectors (`SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256` on `""` & `"abc"`) | **8 / 8 PASS** (bit-for-bit) |
| `NTT⁻¹(NTT(a) ∘ NTT(b))` vs $O(n^2)$ schoolbook negacyclic convolution mod $(X^{256}+1, 3329)$ | **0 discrepancies** across 100 random polynomial pairs |
| Exact FIPS 203 byte sizes | `ek = 1184 B`, `dk = 2400 B`, `ct = 1088 B`, `ss = 32 B` |
| Randomized `KeyGen → Encaps → Decaps` roundtrips | **100 / 100 PASS** |
| Single-bit ciphertext tamper Fujisaki-Okamoto implicit rejection | **100 / 100 distinct** & **100 / 100 deterministic** (`K̄ = SHAKE256(z ‖ c)`) |
| **ML-KEM.KeyGen** throughput (500 iters) | **6,613.8 ops/sec** (`0.151 ms/op`) |
| **ML-KEM.Encaps** throughput (500 iters) | **5,800.6 ops/sec** (`0.172 ms/op`) |
| **ML-KEM.Decaps** throughput (500 iters) | **5,114.5 ops/sec** (`0.196 ms/op`) |

Deterministic FIPS 203 sample (`d = 00..1f`, `z = 20..3f`, `m = 40..5f`) — cross-verified bit-for-bit between `ml_kem_768.cpp` and the browser JS engine in `index.html`:

```text
ek SHA3-256:    a24e16d8f8f9383a95b77050f4d9fd2f5733eec1d63ef3c23ebf9918173669a7
ct SHA3-256:    b4cfbd24cef67afd3764276c6980e0f88f8e9ca57f59b7f12fe1a9c1e72f4710
Valid SS:       9cddd089ffe70e3996e76f7c8d06746df34d07e8657bc0fcf2bb0e1c3084aea1
Bit-0 Flip SS:  dcfc80c6db46ff7028e3a4398651c063ae7a42c107a6dc8cb07141861698ab92 (implicit reject)
```

### 2. LLL Kannan Embedding LWE Attack & Exponential Wall (`./lll_attack`)

Given square LWE samples $\mathbf{b} = A\mathbf{s} + \mathbf{e} \pmod{3329}$ ($m = n$), the Bai-Galbraith / Kannan embedding lattice of dimension $d = 2n + 1$:

$$B = \begin{pmatrix} q I_m & 0 & 0 \\ -A^T & I_n & 0 \\ \mathbf{b}^T & 0 & M \end{pmatrix}$$

contains the short secret vector $\mathbf{v}^* = (\mathbf{e}^T, \mathbf{s}^T, M)$.

| $n$ | Embed $d$ | ML-KEM Noise ($\text{CBD}_2, \sigma=1$) Recovery | Avg LLL Time (ms) | Avg Swaps | $\|\mathbf{v}^*\|$ vs $\text{GH}$ | Empirical RHF $\delta_0$ | Wider-Noise ($\sigma=7.5$) Cliff Recovery |
| --: | --: | :---: | --: | --: | :---: | --: | :---: |
| 8 | 17 | **10/10 (100%)** | 1.31 | 1,003 | 3.82 / 45.35 | 1.0103 | 10/10 (100%) |
| 12 | 25 | **10/10 (100%)** | 8.26 | 2,981 | 5.05 / 59.35 | 1.0155 | 10/10 (100%) |
| 16 | 33 | **10/10 (100%)** | 31.51 | 6,114 | 5.45 / 70.93 | 1.0170 | 10/10 (100%) |
| 20 | 41 | **10/10 (100%)** | 79.77 | 10,095 | 6.10 / 80.98 | 1.0185 | 10/10 (100%) |
| 24 | 49 | **8/8 (100%)** | 147.35 | 15,062 | 6.79 / 89.97 | 1.0193 | 8/8 (100%) |
| 28 | 57 | **5/5 (100%)** | 323.38 | 20,681 | 7.76 / 98.17 | 1.0200 | **4/6 (67%)** |
| 32 | 65 | **4/4 (100%)** | 505.15 | 26,708 | 8.07 / 105.75 | 1.0186 | **3/5 (60%)** |
| 36 | 73 | **3/3 (100%)** | 870.52 | 33,442 | 8.50 / 112.84 | 1.0185 | **0/4 (0%)** |
| 40 | 81 | **3/3 (100%)** | 1,217.44 | 39,944 | 9.04 / 119.51 | 1.0184 | **0/4 (0%)** |

**Why ML-KEM-768 ($n \cdot k = 768, d = 1537$) is immune:**
- On random $q$-ary lattices, LLL's empirical root Hermite factor converges to $\delta_0 \approx 1.0219$ (Gama-Nguyen).
- At ML-KEM-768's embedding dimension $d = 1537$, LLL's approximation factor $\delta_0^{1537} \approx 2.89 \times 10^{14}$ exceeds ML-KEM-768's uSVP gap ($\text{GH} / \|\mathbf{v}^*\| \approx 545.9 / 39.2 \approx 13.9\times$) by **over 13 orders of magnitude**.
- Even with the best known BKZ primal uSVP lattice reduction, breaking ML-KEM-768 requires block size $\beta \approx 625$ ($\approx 2^{182}$ classical core-SVP operations — NIST Security Level 3).

---

## Quickstart

```bash
# Build and run the full FIPS 202 / FIPS 203 verification suite + LLL cryptanalysis sweep
make verify

# Also regenerate assets/lattice_scaling.png (requires Python 3 + matplotlib + numpy)
make chart

# Or compile either C++17 file directly with zero dependencies:
g++ -O3 -std=c++17 -Wall -Wextra -Werror ml_kem_768.cpp -o ml_kem_768 && ./ml_kem_768
g++ -O3 -std=c++17 -Wall -Wextra -Werror lll_attack.cpp -o lll_attack && ./lll_attack
```

---

## Security Disclaimer

> **Educational & Research Use Only — Not for Production Secrets**
>
> Although `ml_kem_768.cpp` faithfully implements the NIST FIPS 202 and FIPS 203 ML-KEM-768 specifications (including branchless implicit rejection selection), it is **not hardened against timing, cache, electromagnetic, or power side-channel attacks** (for example, modular division `% Q`, table indexing, and rejection loops are not constant-time across all microarchitectures). Do **not** use this code to protect production cryptographic keys or sensitive data; use an audited, constant-time production implementation such as OpenSSL 3.5+, BoringSSL, AWS-LC, or `liboqs`.

---

## License

MIT License — Copyright (c) 2026 `psreek-ai`. See [`LICENSE`](LICENSE).
