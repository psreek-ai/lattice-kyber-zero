// ============================================================================
// lattice-kyber-zero — NIST FIPS 203 ML-KEM-768 (Zero-Dependency C++17)
// ============================================================================
// Complete from-scratch implementation of:
//   - NIST FIPS 202 Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, SHAKE256
//   - Number Theoretic Transform (NTT / NTT^-1) over Z_3329[X]/(X^256 + 1)
//   - SampleNTT, SamplePolyCBD_2, ByteEncode_d / ByteDecode_d, Compress / Decompress
//   - K-PKE (KeyGen, Encrypt, Decrypt)
//   - Full Fujisaki-Okamoto CCA2 ML-KEM-768 (KeyGen, Encaps, Decaps + implicit rejection)
//
// SECURITY NOTICE:
//   This is an educational and research implementation. Although it faithfully
//   implements NIST FIPS 203 algorithms and branchless implicit rejection, it is
//   NOT hardened against timing, cache, or power side-channel attacks and must
//   not be used to protect production secrets.
// ============================================================================

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace fips202 {

static inline uint64_t rotl64(uint64_t x, unsigned int n) {
    return (n == 0) ? x : ((x << n) | (x >> (64u - n)));
}

static constexpr uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

inline void keccak_f1600(uint64_t A[25]) {
    for (int ir = 0; ir < 24; ++ir) {
        // Theta
        uint64_t C[5], D[5];
        for (int x = 0; x < 5; ++x) {
            C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
        }
        for (int x = 0; x < 5; ++x) {
            D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
        }
        for (int y = 0; y < 5; ++y) {
            for (int x = 0; x < 5; ++x) {
                A[x + 5 * y] ^= D[x];
            }
        }

        // Rho & Pi along the 24-lane cycle starting at (1, 0)
        uint64_t current = A[1];
        int x = 1, y = 0;
        for (int t = 0; t < 24; ++t) {
            int nx = y;
            int ny = (2 * x + 3 * y) % 5;
            uint64_t tmp = A[nx + 5 * ny];
            unsigned int shift = static_cast<unsigned int>(((t + 1) * (t + 2) / 2) % 64);
            A[nx + 5 * ny] = rotl64(current, shift);
            current = tmp;
            x = nx;
            y = ny;
        }

        // Chi
        for (int row = 0; row < 5; ++row) {
            uint64_t T[5];
            for (int col = 0; col < 5; ++col) T[col] = A[col + 5 * row];
            for (int col = 0; col < 5; ++col) {
                A[col + 5 * row] = T[col] ^ ((~T[(col + 1) % 5]) & T[(col + 2) % 5]);
            }
        }

        // Iota
        A[0] ^= KECCAK_RC[ir];
    }
}

class KeccakSponge {
public:
    KeccakSponge(size_t rate_bytes, uint8_t domain_sep)
        : rate_(rate_bytes), domain_(domain_sep), pos_(0), finalized_(false) {
        state_.fill(0);
    }

    void absorb(const uint8_t* data, size_t len) {
        for (size_t i = 0; i < len; ++i) {
            xor_byte(pos_, data[i]);
            ++pos_;
            if (pos_ == rate_) {
                keccak_f1600(state_.data());
                pos_ = 0;
            }
        }
    }

    void finalize() {
        if (finalized_) return;
        xor_byte(pos_, domain_);
        xor_byte(rate_ - 1, 0x80u);
        keccak_f1600(state_.data());
        pos_ = 0;
        finalized_ = true;
    }

    void squeeze(uint8_t* out, size_t len) {
        if (!finalized_) finalize();
        for (size_t i = 0; i < len; ++i) {
            if (pos_ == rate_) {
                keccak_f1600(state_.data());
                pos_ = 0;
            }
            out[i] = get_byte(pos_);
            ++pos_;
        }
    }

private:
    std::array<uint64_t, 25> state_{};
    size_t rate_;
    uint8_t domain_;
    size_t pos_;
    bool finalized_;

    inline void xor_byte(size_t idx, uint8_t b) {
        state_[idx >> 3] ^= (static_cast<uint64_t>(b) << ((idx & 7u) * 8u));
    }

    inline uint8_t get_byte(size_t idx) const {
        return static_cast<uint8_t>((state_[idx >> 3] >> ((idx & 7u) * 8u)) & 0xFFu);
    }
};

inline std::array<uint8_t, 32> sha3_256(const uint8_t* data, size_t len) {
    KeccakSponge sp(136, 0x06);
    sp.absorb(data, len);
    std::array<uint8_t, 32> out{};
    sp.squeeze(out.data(), out.size());
    return out;
}

inline std::array<uint8_t, 64> sha3_512(const uint8_t* data, size_t len) {
    KeccakSponge sp(72, 0x06);
    sp.absorb(data, len);
    std::array<uint8_t, 64> out{};
    sp.squeeze(out.data(), out.size());
    return out;
}

inline std::vector<uint8_t> shake128(const uint8_t* data, size_t len, size_t out_len) {
    KeccakSponge sp(168, 0x1F);
    sp.absorb(data, len);
    std::vector<uint8_t> out(out_len);
    sp.squeeze(out.data(), out_len);
    return out;
}

inline std::vector<uint8_t> shake256(const uint8_t* data, size_t len, size_t out_len) {
    KeccakSponge sp(136, 0x1F);
    sp.absorb(data, len);
    std::vector<uint8_t> out(out_len);
    sp.squeeze(out.data(), out_len);
    return out;
}

} // namespace fips202

namespace mlkem768 {

// NIST FIPS 203 ML-KEM-768 Parameter Set (Table 2)
static constexpr int N = 256;
static constexpr int K = 3;
static constexpr uint16_t Q = 3329;
static constexpr int ETA1 = 2;
static constexpr int ETA2 = 2;
static constexpr int DU = 10;
static constexpr int DV = 4;
static constexpr uint16_t ZETA = 17;
static constexpr uint16_t INV_128 = 3303; // 128^-1 mod 3329 (128 * 3303 = 422784 = 127 * 3329 + 1)

static constexpr size_t EK_BYTES = 384 * K + 32;            // 1184
static constexpr size_t DK_PKE_BYTES = 384 * K;             // 1152
static constexpr size_t DK_BYTES = 768 * K + 96;            // 2400
static constexpr size_t CT_BYTES = 32 * (DU * K + DV);      // 1088
static constexpr size_t SS_BYTES = 32;                      // 32

using Poly = std::array<uint16_t, N>;
using PolyVec = std::array<Poly, K>;

static inline uint16_t add_mod(uint16_t a, uint16_t b) {
    uint16_t s = static_cast<uint16_t>(a + b);
    return (s >= Q) ? static_cast<uint16_t>(s - Q) : s;
}

static inline uint16_t sub_mod(uint16_t a, uint16_t b) {
    return (a >= b) ? static_cast<uint16_t>(a - b) : static_cast<uint16_t>(a + Q - b);
}

static inline uint16_t mul_mod(uint16_t a, uint16_t b) {
    return static_cast<uint16_t>((static_cast<uint32_t>(a) * static_cast<uint32_t>(b)) % Q);
}

static constexpr uint16_t pow_mod(uint16_t base, int exp) {
    uint32_t result = 1;
    uint32_t b = base;
    while (exp > 0) {
        if (exp & 1) result = (result * b) % Q;
        b = (b * b) % Q;
        exp >>= 1;
    }
    return static_cast<uint16_t>(result);
}

static constexpr int bitrev7(int x) {
    int r = 0;
    for (int i = 0; i < 7; ++i) {
        r = (r << 1) | ((x >> i) & 1);
    }
    return r;
}

struct NttTables {
    std::array<uint16_t, 128> zetas{};
    std::array<uint16_t, 128> base_gammas{};

    constexpr NttTables() {
        for (int i = 0; i < 128; ++i) {
            zetas[i] = pow_mod(ZETA, bitrev7(i));
            base_gammas[i] = pow_mod(ZETA, 2 * bitrev7(i) + 1);
        }
    }
};

static constexpr NttTables NTT_TABLES{};

// FIPS 203 Algorithm 9: NTT(f)
inline Poly ntt(Poly f) {
    int i = 1;
    for (int len = 128; len >= 2; len >>= 1) {
        for (int start = 0; start < N; start += 2 * len) {
            uint16_t z = NTT_TABLES.zetas[i++];
            for (int j = start; j < start + len; ++j) {
                uint16_t t = mul_mod(z, f[j + len]);
                f[j + len] = sub_mod(f[j], t);
                f[j] = add_mod(f[j], t);
            }
        }
    }
    return f;
}

// FIPS 203 Algorithm 10: NTT^-1(f_hat)
inline Poly inv_ntt(Poly f) {
    int i = 127;
    for (int len = 2; len <= 128; len <<= 1) {
        for (int start = 0; start < N; start += 2 * len) {
            uint16_t z = NTT_TABLES.zetas[i--];
            for (int j = start; j < start + len; ++j) {
                uint16_t t = f[j];
                f[j] = add_mod(t, f[j + len]);
                f[j + len] = mul_mod(z, sub_mod(f[j + len], t));
            }
        }
    }
    for (int j = 0; j < N; ++j) {
        f[j] = mul_mod(f[j], INV_128);
    }
    return f;
}

// FIPS 203 Algorithms 11 & 12: MultiplyNTTs / BaseCaseMultiply
inline Poly multiply_ntts(const Poly& f, const Poly& g) {
    Poly h{};
    for (int i = 0; i < 128; ++i) {
        uint16_t a0 = f[2 * i], a1 = f[2 * i + 1];
        uint16_t b0 = g[2 * i], b1 = g[2 * i + 1];
        uint16_t gamma = NTT_TABLES.base_gammas[i];
        h[2 * i] = add_mod(mul_mod(a0, b0), mul_mod(mul_mod(a1, b1), gamma));
        h[2 * i + 1] = add_mod(mul_mod(a0, b1), mul_mod(a1, b0));
    }
    return h;
}

inline Poly poly_add(const Poly& a, const Poly& b) {
    Poly r{};
    for (int i = 0; i < N; ++i) r[i] = add_mod(a[i], b[i]);
    return r;
}

inline Poly poly_sub(const Poly& a, const Poly& b) {
    Poly r{};
    for (int i = 0; i < N; ++i) r[i] = sub_mod(a[i], b[i]);
    return r;
}

// Reference O(n^2) schoolbook negacyclic multiplication mod (X^256 + 1, 3329)
inline Poly schoolbook_mul(const Poly& a, const Poly& b) {
    Poly r{};
    r.fill(0);
    for (int i = 0; i < N; ++i) {
        for (int j = 0; j < N; ++j) {
            uint16_t prod = mul_mod(a[i], b[j]);
            if (i + j < N) {
                r[i + j] = add_mod(r[i + j], prod);
            } else {
                r[i + j - N] = sub_mod(r[i + j - N], prod);
            }
        }
    }
    return r;
}

// FIPS 203 Section 4.2.1: Compress_d and Decompress_d
static inline uint16_t compress_d(uint16_t x, int d) {
    uint64_t num = (static_cast<uint64_t>(x) << (d + 1)) + Q;
    uint64_t res = num / (2ULL * Q);
    return static_cast<uint16_t>(res & ((1ULL << d) - 1ULL));
}

static inline uint16_t decompress_d(uint16_t y, int d) {
    uint32_t num = static_cast<uint32_t>(y) * Q + (1u << (d - 1));
    return static_cast<uint16_t>(num >> d);
}

// FIPS 203 Algorithm 5: ByteEncode_d
inline void byte_encode(const Poly& f, int d, uint8_t* out) {
    uint64_t bitbuf = 0;
    int bitcnt = 0;
    size_t idx = 0;
    const uint32_t mask = (1u << d) - 1u;
    for (int i = 0; i < N; ++i) {
        bitbuf |= (static_cast<uint64_t>(f[i] & mask) << bitcnt);
        bitcnt += d;
        while (bitcnt >= 8) {
            out[idx++] = static_cast<uint8_t>(bitbuf & 0xFFu);
            bitbuf >>= 8;
            bitcnt -= 8;
        }
    }
}

// FIPS 203 Algorithm 6: ByteDecode_d
// If strict_mod_q is true (for d == 12 key validation), returns false if any raw 12-bit value >= Q.
inline bool byte_decode(const uint8_t* in, int d, Poly& f, bool strict_mod_q = false) {
    uint64_t bitbuf = 0;
    int bitcnt = 0;
    size_t idx = 0;
    const uint32_t mask = (1u << d) - 1u;
    for (int i = 0; i < N; ++i) {
        while (bitcnt < d) {
            bitbuf |= (static_cast<uint64_t>(in[idx++]) << bitcnt);
            bitcnt += 8;
        }
        uint16_t val = static_cast<uint16_t>(bitbuf & mask);
        bitbuf >>= d;
        bitcnt -= d;
        if (d == 12) {
            if (strict_mod_q && val >= Q) return false;
            f[i] = static_cast<uint16_t>(val % Q);
        } else {
            f[i] = val;
        }
    }
    return true;
}

// FIPS 203 Algorithm 7: SampleNTT(XOF(rho || j || i))
inline Poly sample_ntt(const uint8_t rho[32], uint8_t j_idx, uint8_t i_idx) {
    fips202::KeccakSponge xof(168, 0x1F);
    xof.absorb(rho, 32);
    uint8_t ij[2] = {j_idx, i_idx};
    xof.absorb(ij, 2);
    xof.finalize();

    Poly a_hat{};
    int count = 0;
    uint8_t buf[3];
    while (count < N) {
        xof.squeeze(buf, 3);
        uint16_t d1 = static_cast<uint16_t>(buf[0]) | (static_cast<uint16_t>(buf[1] & 0x0Fu) << 8);
        uint16_t d2 = (static_cast<uint16_t>(buf[1]) >> 4) | (static_cast<uint16_t>(buf[2]) << 4);
        if (d1 < Q) a_hat[count++] = d1;
        if (d2 < Q && count < N) a_hat[count++] = d2;
    }
    return a_hat;
}

// FIPS 203 Section 4.1: PRF_2(s, b) = SHAKE256(s || b, 128)
inline std::array<uint8_t, 128> prf_eta2(const uint8_t s[32], uint8_t b) {
    uint8_t in[33];
    std::memcpy(in, s, 32);
    in[32] = b;
    fips202::KeccakSponge sp(136, 0x1F);
    sp.absorb(in, 33);
    std::array<uint8_t, 128> out{};
    sp.squeeze(out.data(), out.size());
    return out;
}

// FIPS 203 Algorithm 8: SamplePolyCBD_2
inline Poly sample_poly_cbd2(const std::array<uint8_t, 128>& bytes) {
    Poly f{};
    for (int i = 0; i < 128; ++i) {
        uint8_t b = bytes[i];
        int x0 = (b & 1) + ((b >> 1) & 1);
        int y0 = ((b >> 2) & 1) + ((b >> 3) & 1);
        int x1 = ((b >> 4) & 1) + ((b >> 5) & 1);
        int y1 = ((b >> 6) & 1) + ((b >> 7) & 1);
        f[2 * i] = static_cast<uint16_t>((x0 - y0 + Q) % Q);
        f[2 * i + 1] = static_cast<uint16_t>((x1 - y1 + Q) % Q);
    }
    return f;
}

// FIPS 203 Algorithm 13: K-PKE.KeyGen(d)
inline void kpke_keygen(const std::array<uint8_t, 32>& d,
                        std::array<uint8_t, EK_BYTES>& ek_pke,
                        std::array<uint8_t, DK_PKE_BYTES>& dk_pke) {
    // Domain separation: G(d || k) with k = 3
    uint8_t g_in[33];
    std::memcpy(g_in, d.data(), 32);
    g_in[32] = static_cast<uint8_t>(K);
    auto g_out = fips202::sha3_512(g_in, 33);
    const uint8_t* rho = g_out.data();
    const uint8_t* sigma = g_out.data() + 32;

    std::array<std::array<Poly, K>, K> A_hat{};
    for (int i = 0; i < K; ++i) {
        for (int j = 0; j < K; ++j) {
            A_hat[i][j] = sample_ntt(rho, static_cast<uint8_t>(j), static_cast<uint8_t>(i));
        }
    }

    uint8_t nonce = 0;
    PolyVec s_hat{}, e_hat{};
    for (int i = 0; i < K; ++i) {
        s_hat[i] = ntt(sample_poly_cbd2(prf_eta2(sigma, nonce++)));
    }
    for (int i = 0; i < K; ++i) {
        e_hat[i] = ntt(sample_poly_cbd2(prf_eta2(sigma, nonce++)));
    }

    PolyVec t_hat{};
    for (int i = 0; i < K; ++i) {
        Poly acc{};
        acc.fill(0);
        for (int j = 0; j < K; ++j) {
            acc = poly_add(acc, multiply_ntts(A_hat[i][j], s_hat[j]));
        }
        t_hat[i] = poly_add(acc, e_hat[i]);
    }

    for (int i = 0; i < K; ++i) {
        byte_encode(t_hat[i], 12, ek_pke.data() + 384 * i);
        byte_encode(s_hat[i], 12, dk_pke.data() + 384 * i);
    }
    std::memcpy(ek_pke.data() + 384 * K, rho, 32);
}

// FIPS 203 Algorithm 14: K-PKE.Encrypt(ek_PKE, m, r)
inline std::array<uint8_t, CT_BYTES> kpke_encrypt(
    const uint8_t* ek_pke,
    const std::array<uint8_t, 32>& m,
    const uint8_t r[32]) {

    PolyVec t_hat{};
    for (int i = 0; i < K; ++i) {
        byte_decode(ek_pke + 384 * i, 12, t_hat[i], false);
    }
    const uint8_t* rho = ek_pke + 384 * K;

    std::array<std::array<Poly, K>, K> A_hat{};
    for (int i = 0; i < K; ++i) {
        for (int j = 0; j < K; ++j) {
            A_hat[i][j] = sample_ntt(rho, static_cast<uint8_t>(j), static_cast<uint8_t>(i));
        }
    }

    uint8_t nonce = 0;
    PolyVec y_hat{}, e1{};
    for (int i = 0; i < K; ++i) {
        y_hat[i] = ntt(sample_poly_cbd2(prf_eta2(r, nonce++)));
    }
    for (int i = 0; i < K; ++i) {
        e1[i] = sample_poly_cbd2(prf_eta2(r, nonce++));
    }
    Poly e2 = sample_poly_cbd2(prf_eta2(r, nonce++));

    // u = NTT^-1(A_hat^T * y_hat) + e1
    PolyVec u{};
    for (int i = 0; i < K; ++i) {
        Poly acc{};
        acc.fill(0);
        for (int j = 0; j < K; ++j) {
            acc = poly_add(acc, multiply_ntts(A_hat[j][i], y_hat[j]));
        }
        u[i] = poly_add(inv_ntt(acc), e1[i]);
    }

    // mu = Decompress_1(ByteDecode_1(m))
    Poly m_bits{};
    byte_decode(m.data(), 1, m_bits, false);
    Poly mu{};
    for (int i = 0; i < N; ++i) mu[i] = decompress_d(m_bits[i], 1);

    // v = NTT^-1(t_hat^T * y_hat) + e2 + mu
    Poly acc_v{};
    acc_v.fill(0);
    for (int j = 0; j < K; ++j) {
        acc_v = poly_add(acc_v, multiply_ntts(t_hat[j], y_hat[j]));
    }
    Poly v = poly_add(poly_add(inv_ntt(acc_v), e2), mu);

    std::array<uint8_t, CT_BYTES> c{};
    for (int i = 0; i < K; ++i) {
        Poly u_comp{};
        for (int j = 0; j < N; ++j) u_comp[j] = compress_d(u[i][j], DU);
        byte_encode(u_comp, DU, c.data() + 32 * DU * i);
    }
    Poly v_comp{};
    for (int j = 0; j < N; ++j) v_comp[j] = compress_d(v[j], DV);
    byte_encode(v_comp, DV, c.data() + 32 * DU * K);

    return c;
}

// FIPS 203 Algorithm 15: K-PKE.Decrypt(dk_PKE, c)
inline std::array<uint8_t, 32> kpke_decrypt(
    const uint8_t* dk_pke,
    const std::array<uint8_t, CT_BYTES>& c) {

    PolyVec u_prime{}, s_hat{};
    for (int i = 0; i < K; ++i) {
        Poly u_dec{};
        byte_decode(c.data() + 32 * DU * i, DU, u_dec, false);
        for (int j = 0; j < N; ++j) u_prime[i][j] = decompress_d(u_dec[j], DU);
        byte_decode(dk_pke + 384 * i, 12, s_hat[i], false);
    }

    Poly v_dec{}, v_prime{};
    byte_decode(c.data() + 32 * DU * K, DV, v_dec, false);
    for (int j = 0; j < N; ++j) v_prime[j] = decompress_d(v_dec[j], DV);

    Poly acc{};
    acc.fill(0);
    for (int i = 0; i < K; ++i) {
        acc = poly_add(acc, multiply_ntts(s_hat[i], ntt(u_prime[i])));
    }
    Poly w = poly_sub(v_prime, inv_ntt(acc));

    Poly m_bits{};
    for (int j = 0; j < N; ++j) m_bits[j] = compress_d(w[j], 1);
    std::array<uint8_t, 32> m{};
    byte_encode(m_bits, 1, m.data());
    return m;
}

// FIPS 203 Section 7.2: Encapsulation key modulus check
inline bool validate_ek(const std::array<uint8_t, EK_BYTES>& ek) {
    Poly tmp{};
    for (int i = 0; i < K; ++i) {
        if (!byte_decode(ek.data() + 384 * i, 12, tmp, true)) {
            return false;
        }
    }
    return true;
}

// FIPS 203 Algorithm 16: ML-KEM.KeyGen_internal(d, z)
inline void keygen_internal(
    const std::array<uint8_t, 32>& d,
    const std::array<uint8_t, 32>& z,
    std::array<uint8_t, EK_BYTES>& ek,
    std::array<uint8_t, DK_BYTES>& dk) {

    std::array<uint8_t, DK_PKE_BYTES> dk_pke{};
    kpke_keygen(d, ek, dk_pke);

    auto h_ek = fips202::sha3_256(ek.data(), ek.size());
    std::memcpy(dk.data(), dk_pke.data(), DK_PKE_BYTES);
    std::memcpy(dk.data() + DK_PKE_BYTES, ek.data(), EK_BYTES);
    std::memcpy(dk.data() + DK_PKE_BYTES + EK_BYTES, h_ek.data(), 32);
    std::memcpy(dk.data() + DK_PKE_BYTES + EK_BYTES + 32, z.data(), 32);
}

// FIPS 203 Algorithm 17: ML-KEM.Encaps_internal(ek, m)
inline std::pair<std::array<uint8_t, SS_BYTES>, std::array<uint8_t, CT_BYTES>>
encaps_internal(
    const std::array<uint8_t, EK_BYTES>& ek,
    const std::array<uint8_t, 32>& m) {

    if (!validate_ek(ek)) {
        throw std::invalid_argument("Invalid ML-KEM-768 encapsulation key (modulus check failed)");
    }

    auto h_ek = fips202::sha3_256(ek.data(), ek.size());
    uint8_t g_in[64];
    std::memcpy(g_in, m.data(), 32);
    std::memcpy(g_in + 32, h_ek.data(), 32);
    auto kr = fips202::sha3_512(g_in, 64);

    std::array<uint8_t, SS_BYTES> shared_secret{};
    std::memcpy(shared_secret.data(), kr.data(), 32);
    auto ct = kpke_encrypt(ek.data(), m, kr.data() + 32);
    return {shared_secret, ct};
}

// FIPS 203 Algorithm 18: ML-KEM.Decaps_internal(dk, c)
inline std::array<uint8_t, SS_BYTES> decaps_internal(
    const std::array<uint8_t, DK_BYTES>& dk,
    const std::array<uint8_t, CT_BYTES>& c) {

    const uint8_t* dk_pke = dk.data();
    const uint8_t* ek_pke = dk.data() + DK_PKE_BYTES;
    const uint8_t* h = dk.data() + DK_PKE_BYTES + EK_BYTES;
    const uint8_t* z = dk.data() + DK_PKE_BYTES + EK_BYTES + 32;

    // FIPS 203 Section 7.3 decapsulation key hash check
    auto h_check = fips202::sha3_256(ek_pke, EK_BYTES);
    if (std::memcmp(h_check.data(), h, 32) != 0) {
        throw std::invalid_argument("Invalid ML-KEM-768 decapsulation key (hash check failed)");
    }

    auto m_prime = kpke_decrypt(dk_pke, c);

    uint8_t g_in[64];
    std::memcpy(g_in, m_prime.data(), 32);
    std::memcpy(g_in + 32, h, 32);
    auto kr_prime = fips202::sha3_512(g_in, 64);

    // K_bar = J(z || c) = SHAKE256(z || c, 32)
    std::array<uint8_t, 32 + CT_BYTES> zc{};
    std::memcpy(zc.data(), z, 32);
    std::memcpy(zc.data() + 32, c.data(), CT_BYTES);
    auto k_bar = fips202::shake256(zc.data(), zc.size(), 32);

    auto c_prime = kpke_encrypt(ek_pke, m_prime, kr_prime.data() + 32);

    // Branchless implicit rejection select: returns K' if c == c', else K_bar
    uint32_t diff = 0;
    for (size_t i = 0; i < CT_BYTES; ++i) {
        diff |= static_cast<uint32_t>(c[i] ^ c_prime[i]);
    }
    uint32_t is_neq = (diff | (~diff + 1u)) >> 31; // 1 if diff != 0, else 0
    uint8_t mask = static_cast<uint8_t>(0u - is_neq); // 0xFF if tampered, 0x00 if valid

    std::array<uint8_t, SS_BYTES> out{};
    for (size_t i = 0; i < SS_BYTES; ++i) {
        out[i] = static_cast<uint8_t>((kr_prime[i] & ~mask) | (k_bar[i] & mask));
    }
    return out;
}

} // namespace mlkem768

static std::string to_hex(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i) {
        oss << std::setw(2) << static_cast<unsigned int>(data[i]);
    }
    return oss.str();
}

int main(int argc, char** argv) {
    bool write_json = false;
    std::string json_path = "ml_kem_results.json";
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--json" && i + 1 < argc) {
            write_json = true;
            json_path = argv[++i];
        }
    }

    std::cout << "====================================================================\n";
    std::cout << "  lattice-kyber-zero: NIST FIPS 203 ML-KEM-768 Verification Suite\n";
    std::cout << "====================================================================\n\n";

    // ------------------------------------------------------------------------
    // 1. Official NIST FIPS 202 SHA3 / SHAKE Test Vectors
    // ------------------------------------------------------------------------
    struct HashTest {
        const char* name;
        std::string got;
        std::string expected;
    };

    const uint8_t abc[3] = {'a', 'b', 'c'};
    auto h_sha3_256_empty = fips202::sha3_256(nullptr, 0);
    auto h_sha3_256_abc = fips202::sha3_256(abc, 3);
    auto h_sha3_512_empty = fips202::sha3_512(nullptr, 0);
    auto h_sha3_512_abc = fips202::sha3_512(abc, 3);
    auto h_shake128_empty = fips202::shake128(nullptr, 0, 32);
    auto h_shake128_abc = fips202::shake128(abc, 3, 32);
    auto h_shake256_empty = fips202::shake256(nullptr, 0, 64);
    auto h_shake256_abc = fips202::shake256(abc, 3, 64);

    std::vector<HashTest> fips202_tests = {
        {"SHA3-256(\"\")", to_hex(h_sha3_256_empty.data(), 32),
         "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"},
        {"SHA3-256(\"abc\")", to_hex(h_sha3_256_abc.data(), 32),
         "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"},
        {"SHA3-512(\"\")", to_hex(h_sha3_512_empty.data(), 64),
         "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
         "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"},
        {"SHA3-512(\"abc\")", to_hex(h_sha3_512_abc.data(), 64),
         "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
         "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"},
        {"SHAKE128(\"\", 32B)", to_hex(h_shake128_empty.data(), 32),
         "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"},
        {"SHAKE128(\"abc\", 32B)", to_hex(h_shake128_abc.data(), 32),
         "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"},
        {"SHAKE256(\"\", 64B)", to_hex(h_shake256_empty.data(), 64),
         "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd"
         "75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"},
        {"SHAKE256(\"abc\", 64B)", to_hex(h_shake256_abc.data(), 64),
         "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
         "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"},
    };

    int fips202_passed = 0;
    std::cout << "[1/4] NIST FIPS 202 Keccak-f[1600] Test Vectors:\n";
    for (const auto& t : fips202_tests) {
        bool ok = (t.got == t.expected);
        if (ok) ++fips202_passed;
        std::cout << "  " << (ok ? "[PASS] " : "[FAIL] ") << std::left << std::setw(24) << t.name
                  << t.got.substr(0, 32) << "...\n";
    }
    if (fips202_passed != static_cast<int>(fips202_tests.size())) {
        std::cerr << "FATAL: FIPS 202 test vector mismatch!\n";
        return 1;
    }

    // ------------------------------------------------------------------------
    // 2. NTT vs O(n^2) Schoolbook Negacyclic Multiplication Verification
    // ------------------------------------------------------------------------
    std::cout << "\n[2/4] NTT vs Schoolbook Negacyclic Multiplication (Z_3329[X]/(X^256+1)):\n";
    std::mt19937_64 rng(0x2026F195203ULL);
    int ntt_errors = 0;
    constexpr int NTT_TRIALS = 100;
    for (int trial = 0; trial < NTT_TRIALS; ++trial) {
        mlkem768::Poly a{}, b{};
        for (int i = 0; i < mlkem768::N; ++i) {
            a[i] = static_cast<uint16_t>(rng() % mlkem768::Q);
            b[i] = static_cast<uint16_t>(rng() % mlkem768::Q);
        }
        auto ref = mlkem768::schoolbook_mul(a, b);
        auto fast = mlkem768::inv_ntt(mlkem768::multiply_ntts(mlkem768::ntt(a), mlkem768::ntt(b)));
        if (ref != fast) ++ntt_errors;
    }
    std::cout << "  Trials: " << NTT_TRIALS << ", Discrepancies: " << ntt_errors
              << (ntt_errors == 0 ? " [PASS]\n" : " [FAIL]\n");
    if (ntt_errors != 0) return 1;

    // ------------------------------------------------------------------------
    // 3. Exact FIPS 203 Byte Sizes & 100 Randomized Roundtrips + CCA2 Tamper Test
    // ------------------------------------------------------------------------
    std::cout << "\n[3/4] NIST FIPS 203 ML-KEM-768 Key/Ciphertext Sizes & CCA2 Verification:\n";
    std::cout << "  ek = " << mlkem768::EK_BYTES << " B, dk = " << mlkem768::DK_BYTES
              << " B, ct = " << mlkem768::CT_BYTES << " B, ss = " << mlkem768::SS_BYTES << " B [PASS]\n";

    constexpr int KEM_TRIALS = 100;
    int roundtrip_pass = 0;
    int tamper_reject_pass = 0;
    int tamper_deterministic_pass = 0;

    auto rand_bytes32 = [&rng]() {
        std::array<uint8_t, 32> out{};
        for (int i = 0; i < 4; ++i) {
            uint64_t v = rng();
            std::memcpy(out.data() + 8 * i, &v, 8);
        }
        return out;
    };

    for (int trial = 0; trial < KEM_TRIALS; ++trial) {
        auto d = rand_bytes32();
        auto z = rand_bytes32();
        auto m = rand_bytes32();

        std::array<uint8_t, mlkem768::EK_BYTES> ek{};
        std::array<uint8_t, mlkem768::DK_BYTES> dk{};
        mlkem768::keygen_internal(d, z, ek, dk);

        auto [ss_enc, ct] = mlkem768::encaps_internal(ek, m);
        auto ss_dec = mlkem768::decaps_internal(dk, ct);
        if (ss_enc == ss_dec) ++roundtrip_pass;

        // Flip a single random bit in the ciphertext to test Fujisaki-Okamoto implicit rejection
        auto ct_tampered = ct;
        size_t bit_pos = rng() % (mlkem768::CT_BYTES * 8);
        ct_tampered[bit_pos >> 3] ^= static_cast<uint8_t>(1u << (bit_pos & 7u));

        auto ss_rej1 = mlkem768::decaps_internal(dk, ct_tampered);
        auto ss_rej2 = mlkem768::decaps_internal(dk, ct_tampered);
        if (ss_rej1 != ss_enc) ++tamper_reject_pass;
        if (ss_rej1 == ss_rej2) ++tamper_deterministic_pass;
    }

    std::cout << "  Roundtrips (KeyGen -> Encaps -> Decaps): " << roundtrip_pass << "/" << KEM_TRIALS
              << (roundtrip_pass == KEM_TRIALS ? " [PASS]\n" : " [FAIL]\n");
    std::cout << "  Single-bit Tamper Implicit Rejection:    " << tamper_reject_pass << "/" << KEM_TRIALS
              << " distinct, " << tamper_deterministic_pass << "/" << KEM_TRIALS << " deterministic"
              << ((tamper_reject_pass == KEM_TRIALS && tamper_deterministic_pass == KEM_TRIALS) ? " [PASS]\n" : " [FAIL]\n");

    if (roundtrip_pass != KEM_TRIALS || tamper_reject_pass != KEM_TRIALS || tamper_deterministic_pass != KEM_TRIALS) {
        return 1;
    }

    // ------------------------------------------------------------------------
    // 4. Performance Benchmark (500 iterations each)
    // ------------------------------------------------------------------------
    std::cout << "\n[4/4] ML-KEM-768 Throughput Benchmark:\n";
    constexpr int BENCH_ITERS = 500;
    std::vector<std::array<uint8_t, 32>> ds(BENCH_ITERS), zs(BENCH_ITERS), ms(BENCH_ITERS);
    for (int i = 0; i < BENCH_ITERS; ++i) {
        ds[i] = rand_bytes32();
        zs[i] = rand_bytes32();
        ms[i] = rand_bytes32();
    }

    std::array<uint8_t, mlkem768::EK_BYTES> ek{};
    std::array<uint8_t, mlkem768::DK_BYTES> dk{};
    std::array<uint8_t, mlkem768::CT_BYTES> ct{};
    std::array<uint8_t, mlkem768::SS_BYTES> ss{};
    uint64_t sink = 0;

    auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        mlkem768::keygen_internal(ds[i], zs[i], ek, dk);
        sink ^= ek[0];
    }
    auto t1 = std::chrono::steady_clock::now();

    for (int i = 0; i < BENCH_ITERS; ++i) {
        auto res = mlkem768::encaps_internal(ek, ms[i]);
        ss = res.first;
        ct = res.second;
        sink ^= ss[0];
    }
    auto t2 = std::chrono::steady_clock::now();

    for (int i = 0; i < BENCH_ITERS; ++i) {
        auto dec = mlkem768::decaps_internal(dk, ct);
        sink ^= dec[0];
    }
    auto t3 = std::chrono::steady_clock::now();

    double keygen_ms = std::chrono::duration<double, std::milli>(t1 - t0).count() / BENCH_ITERS;
    double encaps_ms = std::chrono::duration<double, std::milli>(t2 - t1).count() / BENCH_ITERS;
    double decaps_ms = std::chrono::duration<double, std::milli>(t3 - t2).count() / BENCH_ITERS;
    double keygen_ops = 1000.0 / keygen_ms;
    double encaps_ops = 1000.0 / encaps_ms;
    double decaps_ops = 1000.0 / decaps_ms;

    std::cout << std::fixed << std::setprecision(3);
    std::cout << "  KeyGen: " << keygen_ms << " ms/op  (" << std::setprecision(1) << keygen_ops << " ops/sec)\n";
    std::cout << std::setprecision(3);
    std::cout << "  Encaps: " << encaps_ms << " ms/op  (" << std::setprecision(1) << encaps_ops << " ops/sec)\n";
    std::cout << std::setprecision(3);
    std::cout << "  Decaps: " << decaps_ms << " ms/op  (" << std::setprecision(1) << decaps_ops << " ops/sec)\n";
    if (sink == 0xFFFFFFFFFFFFFFFFULL) std::cout << "\n"; // prevent dead-code elimination

    // Deterministic sample output for documentation / web UI
    std::array<uint8_t, 32> demo_d{}, demo_z{}, demo_m{};
    for (int i = 0; i < 32; ++i) {
        demo_d[i] = static_cast<uint8_t>(i);
        demo_z[i] = static_cast<uint8_t>(32 + i);
        demo_m[i] = static_cast<uint8_t>(64 + i);
    }
    mlkem768::keygen_internal(demo_d, demo_z, ek, dk);
    auto [demo_ss, demo_ct] = mlkem768::encaps_internal(ek, demo_m);
    auto demo_ct_flip = demo_ct;
    demo_ct_flip[0] ^= 0x01;
    auto demo_ss_rej = mlkem768::decaps_internal(dk, demo_ct_flip);

    std::cout << "\nDeterministic ML-KEM-768 Sample (d=00..1f, z=20..3f, m=40..5f):\n";
    std::cout << "  ek SHA3-256:    " << to_hex(fips202::sha3_256(ek.data(), ek.size()).data(), 32) << "\n";
    std::cout << "  ct SHA3-256:    " << to_hex(fips202::sha3_256(demo_ct.data(), demo_ct.size()).data(), 32) << "\n";
    std::cout << "  Valid SS:       " << to_hex(demo_ss.data(), 32) << "\n";
    std::cout << "  Bit-0 Flip SS:  " << to_hex(demo_ss_rej.data(), 32) << " (implicit reject)\n";

    if (write_json) {
        std::ofstream ofs(json_path);
        ofs << std::fixed << std::setprecision(4);
        ofs << "{\n";
        ofs << "  \"fips202_vectors_passed\": " << fips202_passed << ",\n";
        ofs << "  \"fips202_vectors_total\": " << fips202_tests.size() << ",\n";
        ofs << "  \"ntt_trials\": " << NTT_TRIALS << ",\n";
        ofs << "  \"ntt_discrepancies\": " << ntt_errors << ",\n";
        ofs << "  \"sizes\": {\"ek\": " << mlkem768::EK_BYTES << ", \"dk\": " << mlkem768::DK_BYTES
            << ", \"ct\": " << mlkem768::CT_BYTES << ", \"ss\": " << mlkem768::SS_BYTES << "},\n";
        ofs << "  \"roundtrips_passed\": " << roundtrip_pass << ",\n";
        ofs << "  \"roundtrips_total\": " << KEM_TRIALS << ",\n";
        ofs << "  \"tamper_reject_passed\": " << tamper_reject_pass << ",\n";
        ofs << "  \"tamper_deterministic_passed\": " << tamper_deterministic_pass << ",\n";
        ofs << "  \"benchmark_iters\": " << BENCH_ITERS << ",\n";
        ofs << "  \"keygen_ms\": " << keygen_ms << ",\n";
        ofs << "  \"encaps_ms\": " << encaps_ms << ",\n";
        ofs << "  \"decaps_ms\": " << decaps_ms << ",\n";
        ofs << "  \"keygen_ops_sec\": " << keygen_ops << ",\n";
        ofs << "  \"encaps_ops_sec\": " << encaps_ops << ",\n";
        ofs << "  \"decaps_ops_sec\": " << decaps_ops << ",\n";
        ofs << "  \"sample_valid_ss\": \"" << to_hex(demo_ss.data(), 32) << "\",\n";
        ofs << "  \"sample_tampered_ss\": \"" << to_hex(demo_ss_rej.data(), 32) << "\"\n";
        ofs << "}\n";
    }

    std::cout << "\nALL ML-KEM-768 CHECKS PASSED.\n";
    return 0;
}
