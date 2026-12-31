// CTimingSafe/include/crypto_hw.h
// Pure ARM64 ISA (<arm_neon.h>) hardware-accelerated constant-time cryptographic kernels
// exposed via __sized_by / __noescape safe-interop wrappers for Embedded Swift (zero Apple frameworks).
//
// Provides:
//   - ARMv8 SHA-256 multi-block compression (SHA256H / SHA256H2 / SHA256SU0 / SHA256SU1)
//   - ARMv8.2 SHA-384 / SHA-512 multi-block compression (SHA512H / SHA512H2 / SHA512SU0 / SHA512SU1)
//   - ARMv8 4-way interleaved AES-128/256-GCM + 4-way Karatsuba PMULL GHASH (AESE / AESMC / PMULL)
//   - 4-block interleaved NEON ChaCha20 (hardware vtrn/vzip transpose + single-cycle rotl16/8)
//   - Constant-time 64-bit radix-2^44 Poly1305 (2-block precomputed r, r^2)

#pragma once

#include <lifetimebound.h>
#include <ptrcheck.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <timingsafe.h>

#if defined(__aarch64__)
#include <arm_neon.h>

// ============================================================================
// 1. ARMv8 Hardware SHA-256 Multi-Block Compression
// ============================================================================

__attribute__((target("sha2")))
static inline void ct_sha256_compress_blocks(
    void *__sized_by(state_bytes) state_buf __noescape, long state_bytes,
    const void *__sized_by(data_bytes) data_buf __noescape, long data_bytes
) {
    if (state_bytes < 32 || data_bytes < 64) return;
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };

    uint32_t *st = (uint32_t *)state_buf;
    const uint8_t *src = (const uint8_t *)data_buf;
    uint32x4_t state0 = vld1q_u32(st);
    uint32x4_t state1 = vld1q_u32(st + 4);

    long blocks = data_bytes / 64;
    if (blocks <= 0) return;

    // In-place sha256h on abcd keeps mov.16b off the critical abcd dependency chain on Apple Silicon,
    // paired with staggered sha256su0/sha256su1 message schedule updates (zero stack spills).
    #define CT_SHA256_H_PAIR(ABCD, EFGH, WK) do { \
        uint32x4_t _t; \
        __asm__( \
            "mov.16b %[t], %[a]\n\t" \
            "sha256h %q[a], %q[e], %[w].4s\n\t" \
            "sha256h2 %q[e], %q[t], %[w].4s\n\t" \
            : [a] "+w"(ABCD), [e] "+w"(EFGH), [t] "=&w"(_t) \
            : [w] "w"(WK) \
        ); \
    } while (0)

    #define CT_SHA256_STEP(WK_C, M_SU1, M_SU0, M_SU0_N, M_A, M_B, IDX_N) do { \
        CT_SHA256_H_PAIR(abcd, efgh, WK_C); \
        (M_SU1) = vsha256su1q_u32((M_SU1), (M_A), (M_B)); \
        (WK_C)  = vaddq_u32((M_A), vld1q_u32(kp + (IDX_N))); \
        (M_SU0) = vsha256su0q_u32((M_SU0), (M_SU0_N)); \
    } while (0)

    const uint32_t *kp = k;
    for (long blk = 0; blk < blocks; blk++) {
        uint32x4_t abcd = state0;
        uint32x4_t efgh = state1;

        uint32x4_t m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(src +  0)));
        uint32x4_t m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(src + 16)));
        uint32x4_t m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(src + 32)));
        uint32x4_t m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(src + 48)));
        src += 64;

        uint32x4_t wk0 = vaddq_u32(m0, vld1q_u32(kp + 0));
        uint32x4_t wk1 = vaddq_u32(m1, vld1q_u32(kp + 4));
        m0 = vsha256su0q_u32(m0, m1);

        CT_SHA256_STEP(wk0, m0, m1, m2, m2, m3,  8);
        CT_SHA256_STEP(wk1, m1, m2, m3, m3, m0, 12);
        CT_SHA256_STEP(wk0, m2, m3, m0, m0, m1, 16);
        CT_SHA256_STEP(wk1, m3, m0, m1, m1, m2, 20);
        CT_SHA256_STEP(wk0, m0, m1, m2, m2, m3, 24);
        CT_SHA256_STEP(wk1, m1, m2, m3, m3, m0, 28);
        CT_SHA256_STEP(wk0, m2, m3, m0, m0, m1, 32);
        CT_SHA256_STEP(wk1, m3, m0, m1, m1, m2, 36);
        CT_SHA256_STEP(wk0, m0, m1, m2, m2, m3, 40);
        CT_SHA256_STEP(wk1, m1, m2, m3, m3, m0, 44);
        CT_SHA256_STEP(wk0, m2, m3, m0, m0, m1, 48);

        CT_SHA256_H_PAIR(abcd, efgh, wk1);
        m3 = vsha256su1q_u32(m3, m1, m2);
        wk1 = vaddq_u32(m1, vld1q_u32(kp + 52));
        uint32x4_t wk2 = vaddq_u32(m2, vld1q_u32(kp + 56));
        uint32x4_t wk3 = vaddq_u32(m3, vld1q_u32(kp + 60));

        CT_SHA256_H_PAIR(abcd, efgh, wk0);
        CT_SHA256_H_PAIR(abcd, efgh, wk1);
        CT_SHA256_H_PAIR(abcd, efgh, wk2);
        CT_SHA256_H_PAIR(abcd, efgh, wk3);

        state0 = vaddq_u32(state0, abcd);
        state1 = vaddq_u32(state1, efgh);
    }

    #undef CT_SHA256_STEP
    #undef CT_SHA256_H_PAIR

    vst1q_u32(st, state0);
    vst1q_u32(st + 4, state1);
}

// ============================================================================
// 2. ARMv8.2 Hardware SHA-384 / SHA-512 Multi-Block Compression
// ============================================================================

__attribute__((target("sha3")))
static inline void ct_sha512_compress_blocks(
    void *__sized_by(state_bytes) state_buf __noescape, long state_bytes,
    const void *__sized_by(data_bytes) data_buf __noescape, long data_bytes
) {
    if (state_bytes < 64 || data_bytes < 128) return;
    static const uint64_t k[80] = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
        0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
    };

    uint64_t *st = (uint64_t *)state_buf;
    const uint8_t *src = (const uint8_t *)data_buf;
    // Register layout matches ARMv8.2 SHA-512 conventions: ab={a,b}, cd={c,d}, ef={e,f}, gh={g,h}
    uint64x2_t st_ab = vld1q_u64(st + 0);
    uint64x2_t st_cd = vld1q_u64(st + 2);
    uint64x2_t st_ef = vld1q_u64(st + 4);
    uint64x2_t st_gh = vld1q_u64(st + 6);

    long blocks = data_bytes / 128;
    for (long blk = 0; blk < blocks; blk++) {
        uint64x2_t w0 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(src +   0)));
        uint64x2_t w1 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(src +  16)));
        uint64x2_t w2 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(src +  32)));
        uint64x2_t w3 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(src +  48)));
        uint64x2_t w4 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(src +  64)));
        uint64x2_t w5 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(src +  80)));
        uint64x2_t w6 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(src +  96)));
        uint64x2_t w7 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(src + 112)));
        src += 128;

        // Natural state order: ab={a,b}, cd={c,d}, ef={e,f}, gh={g,h}
        uint64x2_t ab = st_ab, cd = st_cd, ef = st_ef, gh = st_gh;

        // Two-round step per ARMv8.2 SHA512H / SHA512H2 lane semantics
        #define SHA512_2R(W_PAIR, IDX) do { \
            uint64x2_t wk = vaddq_u64((W_PAIR), vld1q_u64(&k[(IDX)])); \
            uint64x2_t t0 = vaddq_u64(gh, vextq_u64(wk, wk, 1)); \
            uint64x2_t s1 = vsha512hq_u64(t0, vextq_u64(ef, gh, 1), vextq_u64(cd, ef, 1)); \
            uint64x2_t next_ef = vaddq_u64(cd, s1); \
            uint64x2_t next_ab = vsha512h2q_u64(s1, cd, ab); \
            gh = ef; ef = next_ef; cd = ab; ab = next_ab; \
        } while (0)

        #define SHA512_MSG(W0, W1, W4, W5, W7) \
            (W0) = vsha512su1q_u64(vsha512su0q_u64((W0), (W1)), (W7), vextq_u64((W4), (W5), 1))

        #define SHA512_16R_MSG(BASE) do { \
            SHA512_2R(w0, (BASE) +  0); SHA512_MSG(w0, w1, w4, w5, w7); \
            SHA512_2R(w1, (BASE) +  2); SHA512_MSG(w1, w2, w5, w6, w0); \
            SHA512_2R(w2, (BASE) +  4); SHA512_MSG(w2, w3, w6, w7, w1); \
            SHA512_2R(w3, (BASE) +  6); SHA512_MSG(w3, w4, w7, w0, w2); \
            SHA512_2R(w4, (BASE) +  8); SHA512_MSG(w4, w5, w0, w1, w3); \
            SHA512_2R(w5, (BASE) + 10); SHA512_MSG(w5, w6, w1, w2, w4); \
            SHA512_2R(w6, (BASE) + 12); SHA512_MSG(w6, w7, w2, w3, w5); \
            SHA512_2R(w7, (BASE) + 14); SHA512_MSG(w7, w0, w3, w4, w6); \
        } while (0)

        SHA512_16R_MSG(0);
        SHA512_16R_MSG(16);
        SHA512_16R_MSG(32);
        SHA512_16R_MSG(48);

        SHA512_2R(w0, 64);
        SHA512_2R(w1, 66);
        SHA512_2R(w2, 68);
        SHA512_2R(w3, 70);
        SHA512_2R(w4, 72);
        SHA512_2R(w5, 74);
        SHA512_2R(w6, 76);
        SHA512_2R(w7, 78);

        #undef SHA512_16R_MSG
        #undef SHA512_MSG
        #undef SHA512_2R

        st_ab = vaddq_u64(st_ab, ab);
        st_cd = vaddq_u64(st_cd, cd);
        st_ef = vaddq_u64(st_ef, ef);
        st_gh = vaddq_u64(st_gh, gh);
    }

    vst1q_u64(st + 0, st_ab);
    vst1q_u64(st + 2, st_cd);
    vst1q_u64(st + 4, st_ef);
    vst1q_u64(st + 6, st_gh);
}

// ============================================================================
// 3. ARMv8 Hardware AES-128 / AES-256 + 4-Way Karatsuba PMULL GHASH (AES-GCM)
// ============================================================================

__attribute__((target("aes")))
static inline uint32_t ct_aes_subword_hw(uint32_t w) {
    // Place w in all 4 columns so ShiftRows is identity; vaeseq_u8(_, 0) computes pure SubBytes.
    uint32x4_t v = vdupq_n_u32(w);
    uint8x16_t s = vaeseq_u8(vreinterpretq_u8_u32(v), vdupq_n_u8(0));
    return vgetq_lane_u32(vreinterpretq_u32_u8(s), 0);
}

__attribute__((target("aes")))
static inline int ct_aes_expand_key_hw(const uint8_t *__counted_by(key_len) key, int key_len, uint8x16_t rk[15]) {
    static const uint8_t rcon[10] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};
    uint32_t w[60];
    int nk = key_len / 4;
    int nr = nk + 6;
    memcpy(w, key, (size_t)key_len);
    for (int i = nk; i < 4 * (nr + 1); i++) {
        uint32_t t = w[i - 1];
        if (i % nk == 0) {
            // RotWord on little-endian loaded 4-byte word is right-rotate by 8 bits
            t = (t >> 8) | (t << 24);
            t = ct_aes_subword_hw(t) ^ (uint32_t)rcon[i / nk - 1];
        } else if (nk > 6 && (i % nk) == 4) {
            t = ct_aes_subword_hw(t);
        }
        w[i] = w[i - nk] ^ t;
    }
    for (int r = 0; r <= nr; r++) {
        rk[r] = vld1q_u8((const uint8_t *)(w + r * 4));
    }
    (void)memset_s(w, sizeof(w), 0, sizeof(w));
    return nr;
}

__attribute__((target("aes")))
static inline uint8x16_t ct_aes_encrypt_block_hw(uint8x16_t s, const uint8x16_t rk[15], int nr) {
    for (int r = 0; r < nr - 1; r++) {
        s = vaesmcq_u8(vaeseq_u8(s, rk[r]));
    }
    return veorq_u8(vaeseq_u8(s, rk[nr - 1]), rk[nr]);
}

// GHASH in bit-reversed (vrbitq_u8) polynomial domain modulo P(x) = x^128 + x^7 + x^2 + x + 1 (0x87)
// Pure SIMD vector-register Karatsuba PMULL/PMULL2 (zero GPR transfers, zero stack spills).
__attribute__((target("aes")))
static inline uint64x2_t ct_ghash_reduce_256(uint64x2_t lo, uint64x2_t hi) {
    // C = {lo[0], lo[1], hi[0], hi[1]} -> reduce hi[1]*x^192 + hi[0]*x^128 mod (x^128 + 0x87)
    const poly64x2_t poly = vreinterpretq_p64_u64(vdupq_n_u64(0x87ULL));
    const uint64x2_t zero = vdupq_n_u64(0);
    uint64x2_t t = vreinterpretq_u64_p128(vmull_high_p64(vreinterpretq_p64_u64(hi), poly));
    uint64x2_t lo1 = veorq_u64(lo, vextq_u64(zero, t, 1));
    uint64x2_t hi1 = veorq_u64(hi, vextq_u64(t, zero, 1));
    uint64x2_t u = vreinterpretq_u64_p128(vmull_p64(vget_lane_p64(vget_low_p64(vreinterpretq_p64_u64(hi1)), 0), (poly64_t)0x87ULL));
    return veorq_u64(lo1, u);
}

__attribute__((target("aes")))
static inline void ct_ghash_karatsuba_acc_pre(
    uint64x2_t a, uint64x2_t h, poly64_t h_xor,
    uint64x2_t *acc_lo, uint64x2_t *acc_mid, uint64x2_t *acc_hi
) {
    poly64x2_t ap = vreinterpretq_p64_u64(a);
    poly64x2_t hp = vreinterpretq_p64_u64(h);
    uint64x1_t ax = veor_u64(vget_low_u64(a), vget_high_u64(a));
    uint64x2_t lo  = vreinterpretq_u64_p128(vmull_p64(vget_lane_p64(vget_low_p64(ap), 0), vget_lane_p64(vget_low_p64(hp), 0)));
    uint64x2_t hi  = vreinterpretq_u64_p128(vmull_high_p64(ap, hp));
    uint64x2_t mid = vreinterpretq_u64_p128(vmull_p64(vget_lane_p64(vreinterpret_p64_u64(ax), 0), h_xor));
    *acc_lo  = veorq_u64(*acc_lo, lo);
    *acc_hi  = veorq_u64(*acc_hi, hi);
    *acc_mid = veorq_u64(*acc_mid, mid);
}

__attribute__((target("aes")))
static inline uint64x2_t ct_ghash_finish_acc(uint64x2_t acc_lo, uint64x2_t acc_mid, uint64x2_t acc_hi) {
    uint64x2_t mid = veorq_u64(veorq_u64(acc_mid, acc_lo), acc_hi);
    uint64x2_t zero = vdupq_n_u64(0);
    uint64x2_t lo = veorq_u64(acc_lo, vextq_u64(zero, mid, 1));
    uint64x2_t hi = veorq_u64(acc_hi, vextq_u64(mid, zero, 1));
    return ct_ghash_reduce_256(lo, hi);
}

__attribute__((target("aes")))
static inline uint64x2_t ct_ghash_mul1(uint64x2_t a, uint64x2_t b) {
    uint64x1_t bx = veor_u64(vget_low_u64(b), vget_high_u64(b));
    uint64x2_t lo = vdupq_n_u64(0), mid = vdupq_n_u64(0), hi = vdupq_n_u64(0);
    ct_ghash_karatsuba_acc_pre(a, b, vget_lane_p64(vreinterpret_p64_u64(bx), 0), &lo, &mid, &hi);
    return ct_ghash_finish_acc(lo, mid, hi);
}

__attribute__((target("aes")))
static inline void ct_ghash_precompute_h8(uint8x16_t h_enc, uint64x2_t h_pow[8], poly64_t h_xor[8]) {
    h_pow[0] = vreinterpretq_u64_u8(vrbitq_u8(h_enc));
    h_pow[1] = ct_ghash_mul1(h_pow[0], h_pow[0]);
    h_pow[2] = ct_ghash_mul1(h_pow[1], h_pow[0]);
    h_pow[3] = ct_ghash_mul1(h_pow[1], h_pow[1]);
    h_pow[4] = ct_ghash_mul1(h_pow[3], h_pow[0]);
    h_pow[5] = ct_ghash_mul1(h_pow[3], h_pow[1]);
    h_pow[6] = ct_ghash_mul1(h_pow[3], h_pow[2]);
    h_pow[7] = ct_ghash_mul1(h_pow[3], h_pow[3]);
    for (int i = 0; i < 8; i++) {
        uint64x1_t hx = veor_u64(vget_low_u64(h_pow[i]), vget_high_u64(h_pow[i]));
        h_xor[i] = vget_lane_p64(vreinterpret_p64_u64(hx), 0);
    }
}

__attribute__((target("aes")))
static inline uint64x2_t ct_ghash_update_blocks(
    uint64x2_t y,
    const uint64x2_t h_pow[8],
    const poly64_t h_xor[8],
    const uint8_t *__counted_by(len) data, long len
) {
    long pos = 0;
    while (pos + 128 <= len) {
        uint64x2_t b0 = veorq_u64(vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(data + pos +   0))), y);
        uint64x2_t b1 = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(data + pos +  16)));
        uint64x2_t b2 = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(data + pos +  32)));
        uint64x2_t b3 = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(data + pos +  48)));
        uint64x2_t b4 = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(data + pos +  64)));
        uint64x2_t b5 = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(data + pos +  80)));
        uint64x2_t b6 = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(data + pos +  96)));
        uint64x2_t b7 = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(data + pos + 112)));

        uint64x2_t lo = vdupq_n_u64(0), mid = vdupq_n_u64(0), hi = vdupq_n_u64(0);
        ct_ghash_karatsuba_acc_pre(b0, h_pow[7], h_xor[7], &lo, &mid, &hi);
        ct_ghash_karatsuba_acc_pre(b1, h_pow[6], h_xor[6], &lo, &mid, &hi);
        ct_ghash_karatsuba_acc_pre(b2, h_pow[5], h_xor[5], &lo, &mid, &hi);
        ct_ghash_karatsuba_acc_pre(b3, h_pow[4], h_xor[4], &lo, &mid, &hi);
        ct_ghash_karatsuba_acc_pre(b4, h_pow[3], h_xor[3], &lo, &mid, &hi);
        ct_ghash_karatsuba_acc_pre(b5, h_pow[2], h_xor[2], &lo, &mid, &hi);
        ct_ghash_karatsuba_acc_pre(b6, h_pow[1], h_xor[1], &lo, &mid, &hi);
        ct_ghash_karatsuba_acc_pre(b7, h_pow[0], h_xor[0], &lo, &mid, &hi);
        y = ct_ghash_finish_acc(lo, mid, hi);
        pos += 128;
    }
    while (pos + 64 <= len) {
        uint64x2_t b0 = veorq_u64(vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(data + pos +  0))), y);
        uint64x2_t b1 = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(data + pos + 16)));
        uint64x2_t b2 = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(data + pos + 32)));
        uint64x2_t b3 = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(data + pos + 48)));

        uint64x2_t lo = vdupq_n_u64(0), mid = vdupq_n_u64(0), hi = vdupq_n_u64(0);
        ct_ghash_karatsuba_acc_pre(b0, h_pow[3], h_xor[3], &lo, &mid, &hi);
        ct_ghash_karatsuba_acc_pre(b1, h_pow[2], h_xor[2], &lo, &mid, &hi);
        ct_ghash_karatsuba_acc_pre(b2, h_pow[1], h_xor[1], &lo, &mid, &hi);
        ct_ghash_karatsuba_acc_pre(b3, h_pow[0], h_xor[0], &lo, &mid, &hi);
        y = ct_ghash_finish_acc(lo, mid, hi);
        pos += 64;
    }
    while (pos + 16 <= len) {
        uint64x2_t b = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(data + pos)));
        y = ct_ghash_mul1(veorq_u64(y, b), h_pow[0]);
        pos += 16;
    }
    if (pos < len) {
        uint8_t pad[16] = {0};
        memcpy(pad, data + pos, (size_t)(len - pos));
        uint64x2_t b = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(pad)));
        y = ct_ghash_mul1(veorq_u64(y, b), h_pow[0]);
    }
    return y;
}

#define CT_AES4_ROUND(R) do { \
    uint8x16_t _k = rk[(R)]; \
    _s0 = vaesmcq_u8(vaeseq_u8(_s0, _k)); \
    _s1 = vaesmcq_u8(vaeseq_u8(_s1, _k)); \
    _s2 = vaesmcq_u8(vaeseq_u8(_s2, _k)); \
    _s3 = vaesmcq_u8(vaeseq_u8(_s3, _k)); \
} while (0)

#define CT_AES4_ENC_UNROLLED(NR, S0, S1, S2, S3) do { \
    uint8x16_t _s0 = (S0), _s1 = (S1), _s2 = (S2), _s3 = (S3); \
    CT_AES4_ROUND(0); CT_AES4_ROUND(1); CT_AES4_ROUND(2); CT_AES4_ROUND(3); \
    CT_AES4_ROUND(4); CT_AES4_ROUND(5); CT_AES4_ROUND(6); CT_AES4_ROUND(7); \
    CT_AES4_ROUND(8); \
    if ((NR) == 14) { \
        CT_AES4_ROUND(9); CT_AES4_ROUND(10); CT_AES4_ROUND(11); CT_AES4_ROUND(12); \
    } \
    uint8x16_t _kl1 = rk[(NR) - 1], _kl0 = rk[(NR)]; \
    (S0) = veorq_u8(vaeseq_u8(_s0, _kl1), _kl0); \
    (S1) = veorq_u8(vaeseq_u8(_s1, _kl1), _kl0); \
    (S2) = veorq_u8(vaeseq_u8(_s2, _kl1), _kl0); \
    (S3) = veorq_u8(vaeseq_u8(_s3, _kl1), _kl0); \
} while (0)

__attribute__((target("aes")))
static inline void ct_aes_ctr_xor_hw(
    const uint8x16_t rk[15], int nr,
    const uint8_t nonce[12],
    const uint8_t *__counted_by(len) src, uint8_t *__counted_by(len) dst, long len
) {
    uint8_t ctr_bytes[16];
    memcpy(ctr_bytes, nonce, 12);
    ctr_bytes[12] = 0; ctr_bytes[13] = 0; ctr_bytes[14] = 0; ctr_bytes[15] = 2;
    uint32_t ctr = 2;
    long pos = 0;
    const uint8x16_t base = vld1q_u8(ctr_bytes);

    while (pos + 64 <= len) {
        uint8x16_t s0 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 0), vreinterpretq_u32_u8(base), 3));
        uint8x16_t s1 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 1), vreinterpretq_u32_u8(base), 3));
        uint8x16_t s2 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 2), vreinterpretq_u32_u8(base), 3));
        uint8x16_t s3 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 3), vreinterpretq_u32_u8(base), 3));
        if (nr == 10) {
            CT_AES4_ENC_UNROLLED(10, s0, s1, s2, s3);
        } else {
            CT_AES4_ENC_UNROLLED(14, s0, s1, s2, s3);
        }
        vst1q_u8(dst + pos +  0, veorq_u8(vld1q_u8(src + pos +  0), s0));
        vst1q_u8(dst + pos + 16, veorq_u8(vld1q_u8(src + pos + 16), s1));
        vst1q_u8(dst + pos + 32, veorq_u8(vld1q_u8(src + pos + 32), s2));
        vst1q_u8(dst + pos + 48, veorq_u8(vld1q_u8(src + pos + 48), s3));
        ctr += 4;
        pos += 64;
    }

    while (pos < len) {
        uint8x16_t s = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr++), vreinterpretq_u32_u8(base), 3));
        s = ct_aes_encrypt_block_hw(s, rk, nr);
        long rem = len - pos;
        if (rem >= 16) {
            vst1q_u8(dst + pos, veorq_u8(vld1q_u8(src + pos), s));
            pos += 16;
        } else {
            uint8_t ks[16];
            vst1q_u8(ks, s);
            for (long i = 0; i < rem; i++) dst[pos + i] = src[pos + i] ^ ks[i];
            (void)memset_s(ks, sizeof(ks), 0, sizeof(ks));
            pos += rem;
        }
    }
}

// Stitched 4-block AES encryption interleaved with 4-block Karatsuba PMULL/PMULL2 GHASH of previous wave
#define CT_AES4_STITCH_WAVE(NR, S0, S1, S2, S3, G0, G1, G2, G3, H0, X0, H1, X1, H2, X2, H3, X3, LO, MID, HI) do { \
    uint8x16_t _s0 = (S0), _s1 = (S1), _s2 = (S2), _s3 = (S3); \
    CT_AES4_ROUND(0); \
    CT_AES4_ROUND(1); \
    ct_ghash_karatsuba_acc_pre((G0), (H0), (X0), &(LO), &(MID), &(HI)); \
    CT_AES4_ROUND(2); \
    CT_AES4_ROUND(3); \
    ct_ghash_karatsuba_acc_pre((G1), (H1), (X1), &(LO), &(MID), &(HI)); \
    CT_AES4_ROUND(4); \
    CT_AES4_ROUND(5); \
    ct_ghash_karatsuba_acc_pre((G2), (H2), (X2), &(LO), &(MID), &(HI)); \
    CT_AES4_ROUND(6); \
    CT_AES4_ROUND(7); \
    ct_ghash_karatsuba_acc_pre((G3), (H3), (X3), &(LO), &(MID), &(HI)); \
    CT_AES4_ROUND(8); \
    if ((NR) == 14) { \
        CT_AES4_ROUND(9); CT_AES4_ROUND(10); CT_AES4_ROUND(11); CT_AES4_ROUND(12); \
    } \
    uint8x16_t _kl1 = rk[(NR) - 1], _kl0 = rk[(NR)]; \
    (S0) = veorq_u8(vaeseq_u8(_s0, _kl1), _kl0); \
    (S1) = veorq_u8(vaeseq_u8(_s1, _kl1), _kl0); \
    (S2) = veorq_u8(vaeseq_u8(_s2, _kl1), _kl0); \
    (S3) = veorq_u8(vaeseq_u8(_s3, _kl1), _kl0); \
} while (0)

/// Hardware ARMv8 8-way stitched AES-128/256-GCM seal directly into caller-owned `ct_buf` and `tag_buf`.
__attribute__((target("aes")))
static inline bool ct_aes_gcm_seal_hw(
    const void *__sized_by(key_len) key_buf __noescape, long key_len,
    const void *__sized_by(nonce_len) nonce_buf __noescape, long nonce_len,
    const void *__sized_by(aad_len) aad_buf __noescape, long aad_len,
    const void *__sized_by(pt_len) pt_buf __noescape, long pt_len,
    void *__sized_by(ct_len) ct_buf __noescape, long ct_len,
    void *__sized_by(tag_len) tag_buf __noescape, long tag_len
) {
    if ((key_len != 16 && key_len != 32) || nonce_len != 12 || ct_len < pt_len || tag_len < 16) return false;
    timingsafe_token_t dit = timingsafe_enable_if_supported();

    uint8x16_t rk[15];
    int nr = ct_aes_expand_key_hw((const uint8_t *)key_buf, (int)key_len, rk);

    uint8x16_t h_enc = ct_aes_encrypt_block_hw(vdupq_n_u8(0), rk, nr);
    uint64x2_t h_pow[8];
    poly64_t h_xor[8];
    ct_ghash_precompute_h8(h_enc, h_pow, h_xor);

    const uint8_t *nonce = (const uint8_t *)nonce_buf;
    const uint8_t *pt = (const uint8_t *)pt_buf;
    uint8_t *ct = (uint8_t *)ct_buf;

    // 1. Absorb AAD
    uint64x2_t y = vdupq_n_u64(0);
    if (aad_len > 0) {
        y = ct_ghash_update_blocks(y, h_pow, h_xor, (const uint8_t *)aad_buf, aad_len);
    }

    // 2. 8-way (128-byte) stitched AES-CTR + Karatsuba PMULL/PMULL2 GHASH (1 reduction per 128 B!)
    uint8_t ctr_bytes[16];
    memcpy(ctr_bytes, nonce, 12);
    ctr_bytes[12] = 0; ctr_bytes[13] = 0; ctr_bytes[14] = 0; ctr_bytes[15] = 2;
    uint32_t ctr = 2;
    long pos = 0;
    const uint8x16_t base = vld1q_u8(ctr_bytes);

    if (pt_len >= 128) {
        // Prolog: encrypt first 4 blocks (p0..p3)
        uint8x16_t p0 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 0), vreinterpretq_u32_u8(base), 3));
        uint8x16_t p1 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 1), vreinterpretq_u32_u8(base), 3));
        uint8x16_t p2 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 2), vreinterpretq_u32_u8(base), 3));
        uint8x16_t p3 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 3), vreinterpretq_u32_u8(base), 3));
        if (nr == 10) { CT_AES4_ENC_UNROLLED(10, p0, p1, p2, p3); }
        else          { CT_AES4_ENC_UNROLLED(14, p0, p1, p2, p3); }
        p0 = veorq_u8(vld1q_u8(pt +  0), p0);
        p1 = veorq_u8(vld1q_u8(pt + 16), p1);
        p2 = veorq_u8(vld1q_u8(pt + 32), p2);
        p3 = veorq_u8(vld1q_u8(pt + 48), p3);
        vst1q_u8(ct +  0, p0); vst1q_u8(ct + 16, p1);
        vst1q_u8(ct + 32, p2); vst1q_u8(ct + 48, p3);
        ctr += 4;
        pos = 64;

        // Main 128-byte stitched loop: two 4-block waves sharing one 8-way GHASH reduction
        while (pos + 128 <= pt_len) {
            uint64x2_t g0 = veorq_u64(vreinterpretq_u64_u8(vrbitq_u8(p0)), y);
            uint64x2_t g1 = vreinterpretq_u64_u8(vrbitq_u8(p1));
            uint64x2_t g2 = vreinterpretq_u64_u8(vrbitq_u8(p2));
            uint64x2_t g3 = vreinterpretq_u64_u8(vrbitq_u8(p3));
            uint64x2_t lo = vdupq_n_u64(0), mid = vdupq_n_u64(0), hi = vdupq_n_u64(0);

            uint8x16_t c4 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 0), vreinterpretq_u32_u8(base), 3));
            uint8x16_t c5 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 1), vreinterpretq_u32_u8(base), 3));
            uint8x16_t c6 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 2), vreinterpretq_u32_u8(base), 3));
            uint8x16_t c7 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 3), vreinterpretq_u32_u8(base), 3));
            if (nr == 10) {
                CT_AES4_STITCH_WAVE(10, c4, c5, c6, c7, g0, g1, g2, g3, h_pow[7], h_xor[7], h_pow[6], h_xor[6], h_pow[5], h_xor[5], h_pow[4], h_xor[4], lo, mid, hi);
            } else {
                CT_AES4_STITCH_WAVE(14, c4, c5, c6, c7, g0, g1, g2, g3, h_pow[7], h_xor[7], h_pow[6], h_xor[6], h_pow[5], h_xor[5], h_pow[4], h_xor[4], lo, mid, hi);
            }
            c4 = veorq_u8(vld1q_u8(pt + pos +  0), c4);
            c5 = veorq_u8(vld1q_u8(pt + pos + 16), c5);
            c6 = veorq_u8(vld1q_u8(pt + pos + 32), c6);
            c7 = veorq_u8(vld1q_u8(pt + pos + 48), c7);
            vst1q_u8(ct + pos +  0, c4); vst1q_u8(ct + pos + 16, c5);
            vst1q_u8(ct + pos + 32, c6); vst1q_u8(ct + pos + 48, c7);

            uint64x2_t g4 = vreinterpretq_u64_u8(vrbitq_u8(c4));
            uint64x2_t g5 = vreinterpretq_u64_u8(vrbitq_u8(c5));
            uint64x2_t g6 = vreinterpretq_u64_u8(vrbitq_u8(c6));
            uint64x2_t g7 = vreinterpretq_u64_u8(vrbitq_u8(c7));

            p0 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 4), vreinterpretq_u32_u8(base), 3));
            p1 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 5), vreinterpretq_u32_u8(base), 3));
            p2 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 6), vreinterpretq_u32_u8(base), 3));
            p3 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 7), vreinterpretq_u32_u8(base), 3));
            if (nr == 10) {
                CT_AES4_STITCH_WAVE(10, p0, p1, p2, p3, g4, g5, g6, g7, h_pow[3], h_xor[3], h_pow[2], h_xor[2], h_pow[1], h_xor[1], h_pow[0], h_xor[0], lo, mid, hi);
            } else {
                CT_AES4_STITCH_WAVE(14, p0, p1, p2, p3, g4, g5, g6, g7, h_pow[3], h_xor[3], h_pow[2], h_xor[2], h_pow[1], h_xor[1], h_pow[0], h_xor[0], lo, mid, hi);
            }
            y = ct_ghash_finish_acc(lo, mid, hi);

            p0 = veorq_u8(vld1q_u8(pt + pos +  64), p0);
            p1 = veorq_u8(vld1q_u8(pt + pos +  80), p1);
            p2 = veorq_u8(vld1q_u8(pt + pos +  96), p2);
            p3 = veorq_u8(vld1q_u8(pt + pos + 112), p3);
            vst1q_u8(ct + pos +  64, p0); vst1q_u8(ct + pos +  80, p1);
            vst1q_u8(ct + pos +  96, p2); vst1q_u8(ct + pos + 112, p3);

            ctr += 8;
            pos += 128;
        }

        // Epilog: flush pending p0..p3 (and stitch final 64 B wave if available)
        if (pos + 64 <= pt_len) {
            uint64x2_t g0 = veorq_u64(vreinterpretq_u64_u8(vrbitq_u8(p0)), y);
            uint64x2_t g1 = vreinterpretq_u64_u8(vrbitq_u8(p1));
            uint64x2_t g2 = vreinterpretq_u64_u8(vrbitq_u8(p2));
            uint64x2_t g3 = vreinterpretq_u64_u8(vrbitq_u8(p3));
            uint64x2_t lo = vdupq_n_u64(0), mid = vdupq_n_u64(0), hi = vdupq_n_u64(0);

            uint8x16_t c4 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 0), vreinterpretq_u32_u8(base), 3));
            uint8x16_t c5 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 1), vreinterpretq_u32_u8(base), 3));
            uint8x16_t c6 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 2), vreinterpretq_u32_u8(base), 3));
            uint8x16_t c7 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 3), vreinterpretq_u32_u8(base), 3));
            if (nr == 10) {
                CT_AES4_STITCH_WAVE(10, c4, c5, c6, c7, g0, g1, g2, g3, h_pow[7], h_xor[7], h_pow[6], h_xor[6], h_pow[5], h_xor[5], h_pow[4], h_xor[4], lo, mid, hi);
            } else {
                CT_AES4_STITCH_WAVE(14, c4, c5, c6, c7, g0, g1, g2, g3, h_pow[7], h_xor[7], h_pow[6], h_xor[6], h_pow[5], h_xor[5], h_pow[4], h_xor[4], lo, mid, hi);
            }
            c4 = veorq_u8(vld1q_u8(pt + pos +  0), c4);
            c5 = veorq_u8(vld1q_u8(pt + pos + 16), c5);
            c6 = veorq_u8(vld1q_u8(pt + pos + 32), c6);
            c7 = veorq_u8(vld1q_u8(pt + pos + 48), c7);
            vst1q_u8(ct + pos +  0, c4); vst1q_u8(ct + pos + 16, c5);
            vst1q_u8(ct + pos + 32, c6); vst1q_u8(ct + pos + 48, c7);

            ct_ghash_karatsuba_acc_pre(vreinterpretq_u64_u8(vrbitq_u8(c4)), h_pow[3], h_xor[3], &lo, &mid, &hi);
            ct_ghash_karatsuba_acc_pre(vreinterpretq_u64_u8(vrbitq_u8(c5)), h_pow[2], h_xor[2], &lo, &mid, &hi);
            ct_ghash_karatsuba_acc_pre(vreinterpretq_u64_u8(vrbitq_u8(c6)), h_pow[1], h_xor[1], &lo, &mid, &hi);
            ct_ghash_karatsuba_acc_pre(vreinterpretq_u64_u8(vrbitq_u8(c7)), h_pow[0], h_xor[0], &lo, &mid, &hi);
            y = ct_ghash_finish_acc(lo, mid, hi);
            ctr += 4;
            pos += 64;
        } else {
            uint64x2_t lo = vdupq_n_u64(0), mid = vdupq_n_u64(0), hi = vdupq_n_u64(0);
            ct_ghash_karatsuba_acc_pre(veorq_u64(vreinterpretq_u64_u8(vrbitq_u8(p0)), y), h_pow[3], h_xor[3], &lo, &mid, &hi);
            ct_ghash_karatsuba_acc_pre(vreinterpretq_u64_u8(vrbitq_u8(p1)), h_pow[2], h_xor[2], &lo, &mid, &hi);
            ct_ghash_karatsuba_acc_pre(vreinterpretq_u64_u8(vrbitq_u8(p2)), h_pow[1], h_xor[1], &lo, &mid, &hi);
            ct_ghash_karatsuba_acc_pre(vreinterpretq_u64_u8(vrbitq_u8(p3)), h_pow[0], h_xor[0], &lo, &mid, &hi);
            y = ct_ghash_finish_acc(lo, mid, hi);
        }
    }

    // Tail blocks (< 128 bytes)
    if (pos < pt_len) {
        long tail_start = pos;
        while (pos < pt_len) {
            uint8x16_t s = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr++), vreinterpretq_u32_u8(base), 3));
            s = ct_aes_encrypt_block_hw(s, rk, nr);
            long rem = pt_len - pos;
            if (rem >= 16) {
                vst1q_u8(ct + pos, veorq_u8(vld1q_u8(pt + pos), s));
                pos += 16;
            } else {
                uint8_t ks[16];
                vst1q_u8(ks, s);
                for (long i = 0; i < rem; i++) ct[pos + i] = pt[pos + i] ^ ks[i];
                (void)memset_s(ks, sizeof(ks), 0, sizeof(ks));
                pos += rem;
            }
        }
        y = ct_ghash_update_blocks(y, h_pow, h_xor, ct + tail_start, pt_len - tail_start);
    }

    // 3. Final length block: (aad_bits || ct_bits) big-endian
    uint64_t len_be[2] = {__builtin_bswap64((uint64_t)aad_len * 8ULL), __builtin_bswap64((uint64_t)pt_len * 8ULL)};
    uint64x2_t len_blk = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8((const uint8_t *)len_be)));
    y = ct_ghash_mul1(veorq_u64(y, len_blk), h_pow[0]);
    uint8x16_t ghash_out = vrbitq_u8(vreinterpretq_u8_u64(y));

    uint8x16_t j0 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(1u), vreinterpretq_u32_u8(base), 3));
    uint8x16_t tag = veorq_u8(ct_aes_encrypt_block_hw(j0, rk, nr), ghash_out);
    vst1q_u8((uint8_t *)tag_buf, tag);

    (void)memset_s(rk, sizeof(rk), 0, sizeof(rk));
    (void)memset_s(h_pow, sizeof(h_pow), 0, sizeof(h_pow));
    (void)memset_s(h_xor, sizeof(h_xor), 0, sizeof(h_xor));
    timingsafe_restore_if_supported(dit);
    return true;
}

/// Hardware ARMv8 AES-128/256-GCM authenticate-then-decrypt directly into caller-owned `pt_buf`.
__attribute__((target("aes")))
static inline bool ct_aes_gcm_open_hw(
    const void *__sized_by(key_len) key_buf __noescape, long key_len,
    const void *__sized_by(nonce_len) nonce_buf __noescape, long nonce_len,
    const void *__sized_by(aad_len) aad_buf __noescape, long aad_len,
    const void *__sized_by(ct_len) ct_buf __noescape, long ct_len,
    const void *__sized_by(tag_len) tag_buf __noescape, long tag_len,
    void *__sized_by(pt_len) pt_buf __noescape, long pt_len
) {
    if ((key_len != 16 && key_len != 32) || nonce_len != 12 || tag_len != 16 || pt_len < ct_len) return false;
    timingsafe_token_t dit = timingsafe_enable_if_supported();

    uint8x16_t rk[15];
    int nr = ct_aes_expand_key_hw((const uint8_t *)key_buf, (int)key_len, rk);

    uint8x16_t h_enc = ct_aes_encrypt_block_hw(vdupq_n_u8(0), rk, nr);
    uint64x2_t h_pow[8];
    poly64_t h_xor[8];
    ct_ghash_precompute_h8(h_enc, h_pow, h_xor);

    // Authenticate BEFORE decrypting so tampered ciphertext never leaks unauthenticated plaintext
    uint64x2_t y = vdupq_n_u64(0);
    if (aad_len > 0) y = ct_ghash_update_blocks(y, h_pow, h_xor, (const uint8_t *)aad_buf, aad_len);
    if (ct_len > 0)  y = ct_ghash_update_blocks(y, h_pow, h_xor, (const uint8_t *)ct_buf, ct_len);

    uint64_t len_be[2] = {__builtin_bswap64((uint64_t)aad_len * 8ULL), __builtin_bswap64((uint64_t)ct_len * 8ULL)};
    uint64x2_t len_blk = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8((const uint8_t *)len_be)));
    y = ct_ghash_mul1(veorq_u64(y, len_blk), h_pow[0]);
    uint8x16_t ghash_out = vrbitq_u8(vreinterpretq_u8_u64(y));

    uint8_t j0_bytes[16];
    memcpy(j0_bytes, nonce_buf, 12);
    j0_bytes[12] = 0; j0_bytes[13] = 0; j0_bytes[14] = 0; j0_bytes[15] = 1;
    uint8x16_t expected_vec = veorq_u8(ct_aes_encrypt_block_hw(vld1q_u8(j0_bytes), rk, nr), ghash_out);
    uint8_t expected[16];
    vst1q_u8(expected, expected_vec);

    bool ok = (timingsafe_bcmp(expected, tag_buf, 16) == 0);
    if (ok && ct_len > 0) {
        ct_aes_ctr_xor_hw(rk, nr, (const uint8_t *)nonce_buf, (const uint8_t *)ct_buf, (uint8_t *)pt_buf, ct_len);
    }

    (void)memset_s(expected, sizeof(expected), 0, sizeof(expected));
    (void)memset_s(rk, sizeof(rk), 0, sizeof(rk));
    (void)memset_s(h_pow, sizeof(h_pow), 0, sizeof(h_pow));
    (void)memset_s(h_xor, sizeof(h_xor), 0, sizeof(h_xor));
    timingsafe_restore_if_supported(dit);
    return ok;
}

/// Pre-expanded AES-128/256-GCM key schedule + H^1..H^8 GHASH powers (448 bytes).
typedef struct {
    uint8x16_t rk[15];
    uint64x2_t h_pow[8];
    poly64_t   h_xor[8];
    int32_t    nr;
    int32_t    _pad[3];
} ct_aes_gcm_ctx_t;

__attribute__((target("aes")))
static inline bool ct_aes_gcm_prepare_key_hw(
    const void *__sized_by(key_len) key_buf __noescape, long key_len,
    void *__sized_by(ctx_len) ctx_buf __noescape, long ctx_len
) {
    if ((key_len != 16 && key_len != 32) || ctx_len < (long)sizeof(ct_aes_gcm_ctx_t)) return false;
    timingsafe_token_t dit = timingsafe_enable_if_supported();
    ct_aes_gcm_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.nr = ct_aes_expand_key_hw((const uint8_t *)key_buf, (int)key_len, ctx.rk);
    uint8x16_t h_enc = ct_aes_encrypt_block_hw(vdupq_n_u8(0), ctx.rk, ctx.nr);
    ct_ghash_precompute_h8(h_enc, ctx.h_pow, ctx.h_xor);
    memcpy(ctx_buf, &ctx, sizeof(ctx));
    (void)memset_s(&ctx, sizeof(ctx), 0, sizeof(ctx));
    timingsafe_restore_if_supported(dit);
    return true;
}

__attribute__((target("aes")))
static inline bool ct_aes_gcm_seal_prepared_hw(
    const void *__sized_by(ctx_len) ctx_buf __noescape, long ctx_len,
    const void *__sized_by(nonce_len) nonce_buf __noescape, long nonce_len,
    const void *__sized_by(aad_len) aad_buf __noescape, long aad_len,
    const void *__sized_by(pt_len) pt_buf __noescape, long pt_len,
    void *__sized_by(ct_len) ct_buf __noescape, long ct_len,
    void *__sized_by(tag_len) tag_buf __noescape, long tag_len
) {
    if (ctx_len < (long)sizeof(ct_aes_gcm_ctx_t) || nonce_len != 12 || ct_len < pt_len || tag_len < 16) return false;
    timingsafe_token_t dit = timingsafe_enable_if_supported();
    ct_aes_gcm_ctx_t ctx;
    memcpy(&ctx, ctx_buf, sizeof(ctx));
    const uint8x16_t *rk = ctx.rk;
    const uint64x2_t *h_pow = ctx.h_pow;
    const poly64_t *h_xor = ctx.h_xor;
    const int nr = ctx.nr;
    if (nr != 10 && nr != 14) {
        (void)memset_s(&ctx, sizeof(ctx), 0, sizeof(ctx));
        timingsafe_restore_if_supported(dit);
        return false;
    }

    const uint8_t *nonce = (const uint8_t *)nonce_buf;
    const uint8_t *pt = (const uint8_t *)pt_buf;
    uint8_t *ct = (uint8_t *)ct_buf;

    uint64x2_t y = vdupq_n_u64(0);
    if (aad_len > 0) y = ct_ghash_update_blocks(y, h_pow, h_xor, (const uint8_t *)aad_buf, aad_len);

    uint8_t ctr_bytes[16];
    memcpy(ctr_bytes, nonce, 12);
    ctr_bytes[12] = 0; ctr_bytes[13] = 0; ctr_bytes[14] = 0; ctr_bytes[15] = 2;
    uint32_t ctr = 2;
    long pos = 0;
    const uint8x16_t base = vld1q_u8(ctr_bytes);

    if (pt_len >= 128) {
        uint8x16_t p0 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 0), vreinterpretq_u32_u8(base), 3));
        uint8x16_t p1 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 1), vreinterpretq_u32_u8(base), 3));
        uint8x16_t p2 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 2), vreinterpretq_u32_u8(base), 3));
        uint8x16_t p3 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 3), vreinterpretq_u32_u8(base), 3));
        if (nr == 10) { CT_AES4_ENC_UNROLLED(10, p0, p1, p2, p3); }
        else          { CT_AES4_ENC_UNROLLED(14, p0, p1, p2, p3); }
        p0 = veorq_u8(vld1q_u8(pt +  0), p0); p1 = veorq_u8(vld1q_u8(pt + 16), p1);
        p2 = veorq_u8(vld1q_u8(pt + 32), p2); p3 = veorq_u8(vld1q_u8(pt + 48), p3);
        vst1q_u8(ct +  0, p0); vst1q_u8(ct + 16, p1); vst1q_u8(ct + 32, p2); vst1q_u8(ct + 48, p3);
        ctr += 4;
        pos = 64;

        while (pos + 128 <= pt_len) {
            uint64x2_t g0 = veorq_u64(vreinterpretq_u64_u8(vrbitq_u8(p0)), y);
            uint64x2_t g1 = vreinterpretq_u64_u8(vrbitq_u8(p1));
            uint64x2_t g2 = vreinterpretq_u64_u8(vrbitq_u8(p2));
            uint64x2_t g3 = vreinterpretq_u64_u8(vrbitq_u8(p3));
            uint64x2_t lo = vdupq_n_u64(0), mid = vdupq_n_u64(0), hi = vdupq_n_u64(0);

            uint8x16_t c4 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 0), vreinterpretq_u32_u8(base), 3));
            uint8x16_t c5 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 1), vreinterpretq_u32_u8(base), 3));
            uint8x16_t c6 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 2), vreinterpretq_u32_u8(base), 3));
            uint8x16_t c7 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 3), vreinterpretq_u32_u8(base), 3));
            if (nr == 10) {
                CT_AES4_STITCH_WAVE(10, c4, c5, c6, c7, g0, g1, g2, g3, h_pow[7], h_xor[7], h_pow[6], h_xor[6], h_pow[5], h_xor[5], h_pow[4], h_xor[4], lo, mid, hi);
            } else {
                CT_AES4_STITCH_WAVE(14, c4, c5, c6, c7, g0, g1, g2, g3, h_pow[7], h_xor[7], h_pow[6], h_xor[6], h_pow[5], h_xor[5], h_pow[4], h_xor[4], lo, mid, hi);
            }
            c4 = veorq_u8(vld1q_u8(pt + pos +  0), c4); c5 = veorq_u8(vld1q_u8(pt + pos + 16), c5);
            c6 = veorq_u8(vld1q_u8(pt + pos + 32), c6); c7 = veorq_u8(vld1q_u8(pt + pos + 48), c7);
            vst1q_u8(ct + pos +  0, c4); vst1q_u8(ct + pos + 16, c5); vst1q_u8(ct + pos + 32, c6); vst1q_u8(ct + pos + 48, c7);

            uint64x2_t g4 = vreinterpretq_u64_u8(vrbitq_u8(c4));
            uint64x2_t g5 = vreinterpretq_u64_u8(vrbitq_u8(c5));
            uint64x2_t g6 = vreinterpretq_u64_u8(vrbitq_u8(c6));
            uint64x2_t g7 = vreinterpretq_u64_u8(vrbitq_u8(c7));

            p0 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 4), vreinterpretq_u32_u8(base), 3));
            p1 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 5), vreinterpretq_u32_u8(base), 3));
            p2 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 6), vreinterpretq_u32_u8(base), 3));
            p3 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 7), vreinterpretq_u32_u8(base), 3));
            if (nr == 10) {
                CT_AES4_STITCH_WAVE(10, p0, p1, p2, p3, g4, g5, g6, g7, h_pow[3], h_xor[3], h_pow[2], h_xor[2], h_pow[1], h_xor[1], h_pow[0], h_xor[0], lo, mid, hi);
            } else {
                CT_AES4_STITCH_WAVE(14, p0, p1, p2, p3, g4, g5, g6, g7, h_pow[3], h_xor[3], h_pow[2], h_xor[2], h_pow[1], h_xor[1], h_pow[0], h_xor[0], lo, mid, hi);
            }
            y = ct_ghash_finish_acc(lo, mid, hi);

            p0 = veorq_u8(vld1q_u8(pt + pos +  64), p0); p1 = veorq_u8(vld1q_u8(pt + pos +  80), p1);
            p2 = veorq_u8(vld1q_u8(pt + pos +  96), p2); p3 = veorq_u8(vld1q_u8(pt + pos + 112), p3);
            vst1q_u8(ct + pos +  64, p0); vst1q_u8(ct + pos +  80, p1); vst1q_u8(ct + pos +  96, p2); vst1q_u8(ct + pos + 112, p3);

            ctr += 8;
            pos += 128;
        }

        if (pos + 64 <= pt_len) {
            uint64x2_t g0 = veorq_u64(vreinterpretq_u64_u8(vrbitq_u8(p0)), y);
            uint64x2_t g1 = vreinterpretq_u64_u8(vrbitq_u8(p1));
            uint64x2_t g2 = vreinterpretq_u64_u8(vrbitq_u8(p2));
            uint64x2_t g3 = vreinterpretq_u64_u8(vrbitq_u8(p3));
            uint64x2_t lo = vdupq_n_u64(0), mid = vdupq_n_u64(0), hi = vdupq_n_u64(0);

            uint8x16_t c4 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 0), vreinterpretq_u32_u8(base), 3));
            uint8x16_t c5 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 1), vreinterpretq_u32_u8(base), 3));
            uint8x16_t c6 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 2), vreinterpretq_u32_u8(base), 3));
            uint8x16_t c7 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 3), vreinterpretq_u32_u8(base), 3));
            if (nr == 10) {
                CT_AES4_STITCH_WAVE(10, c4, c5, c6, c7, g0, g1, g2, g3, h_pow[7], h_xor[7], h_pow[6], h_xor[6], h_pow[5], h_xor[5], h_pow[4], h_xor[4], lo, mid, hi);
            } else {
                CT_AES4_STITCH_WAVE(14, c4, c5, c6, c7, g0, g1, g2, g3, h_pow[7], h_xor[7], h_pow[6], h_xor[6], h_pow[5], h_xor[5], h_pow[4], h_xor[4], lo, mid, hi);
            }
            c4 = veorq_u8(vld1q_u8(pt + pos +  0), c4); c5 = veorq_u8(vld1q_u8(pt + pos + 16), c5);
            c6 = veorq_u8(vld1q_u8(pt + pos + 32), c6); c7 = veorq_u8(vld1q_u8(pt + pos + 48), c7);
            vst1q_u8(ct + pos +  0, c4); vst1q_u8(ct + pos + 16, c5); vst1q_u8(ct + pos + 32, c6); vst1q_u8(ct + pos + 48, c7);

            ct_ghash_karatsuba_acc_pre(vreinterpretq_u64_u8(vrbitq_u8(c4)), h_pow[3], h_xor[3], &lo, &mid, &hi);
            ct_ghash_karatsuba_acc_pre(vreinterpretq_u64_u8(vrbitq_u8(c5)), h_pow[2], h_xor[2], &lo, &mid, &hi);
            ct_ghash_karatsuba_acc_pre(vreinterpretq_u64_u8(vrbitq_u8(c6)), h_pow[1], h_xor[1], &lo, &mid, &hi);
            ct_ghash_karatsuba_acc_pre(vreinterpretq_u64_u8(vrbitq_u8(c7)), h_pow[0], h_xor[0], &lo, &mid, &hi);
            y = ct_ghash_finish_acc(lo, mid, hi);
            ctr += 4;
            pos += 64;
        } else {
            uint64x2_t lo = vdupq_n_u64(0), mid = vdupq_n_u64(0), hi = vdupq_n_u64(0);
            ct_ghash_karatsuba_acc_pre(veorq_u64(vreinterpretq_u64_u8(vrbitq_u8(p0)), y), h_pow[3], h_xor[3], &lo, &mid, &hi);
            ct_ghash_karatsuba_acc_pre(vreinterpretq_u64_u8(vrbitq_u8(p1)), h_pow[2], h_xor[2], &lo, &mid, &hi);
            ct_ghash_karatsuba_acc_pre(vreinterpretq_u64_u8(vrbitq_u8(p2)), h_pow[1], h_xor[1], &lo, &mid, &hi);
            ct_ghash_karatsuba_acc_pre(vreinterpretq_u64_u8(vrbitq_u8(p3)), h_pow[0], h_xor[0], &lo, &mid, &hi);
            y = ct_ghash_finish_acc(lo, mid, hi);
        }
    }

    if (pos < pt_len) {
        long tail_start = pos;
        while (pos < pt_len) {
            uint8x16_t s = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr++), vreinterpretq_u32_u8(base), 3));
            s = ct_aes_encrypt_block_hw(s, rk, nr);
            long rem = pt_len - pos;
            if (rem >= 16) {
                vst1q_u8(ct + pos, veorq_u8(vld1q_u8(pt + pos), s));
                pos += 16;
            } else {
                uint8_t ks[16];
                vst1q_u8(ks, s);
                for (long i = 0; i < rem; i++) ct[pos + i] = pt[pos + i] ^ ks[i];
                (void)memset_s(ks, sizeof(ks), 0, sizeof(ks));
                pos += rem;
            }
        }
        y = ct_ghash_update_blocks(y, h_pow, h_xor, ct + tail_start, pt_len - tail_start);
    }

    uint64_t len_be[2] = {__builtin_bswap64((uint64_t)aad_len * 8ULL), __builtin_bswap64((uint64_t)pt_len * 8ULL)};
    uint64x2_t len_blk = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8((const uint8_t *)len_be)));
    y = ct_ghash_mul1(veorq_u64(y, len_blk), h_pow[0]);
    uint8x16_t ghash_out = vrbitq_u8(vreinterpretq_u8_u64(y));

    uint8x16_t j0 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(1u), vreinterpretq_u32_u8(base), 3));
    uint8x16_t tag = veorq_u8(ct_aes_encrypt_block_hw(j0, rk, nr), ghash_out);
    vst1q_u8((uint8_t *)tag_buf, tag);

    (void)memset_s(&ctx, sizeof(ctx), 0, sizeof(ctx));
    timingsafe_restore_if_supported(dit);
    return true;
}

__attribute__((target("aes")))
static inline bool ct_aes_gcm_open_prepared_hw(
    const void *__sized_by(ctx_len) ctx_buf __noescape, long ctx_len,
    const void *__sized_by(nonce_len) nonce_buf __noescape, long nonce_len,
    const void *__sized_by(aad_len) aad_buf __noescape, long aad_len,
    const void *__sized_by(ct_len) ct_buf __noescape, long ct_len,
    const void *__sized_by(tag_len) tag_buf __noescape, long tag_len,
    void *__sized_by(pt_len) pt_buf __noescape, long pt_len
) {
    if (ctx_len < (long)sizeof(ct_aes_gcm_ctx_t) || nonce_len != 12 || tag_len != 16 || pt_len < ct_len) return false;
    timingsafe_token_t dit = timingsafe_enable_if_supported();
    ct_aes_gcm_ctx_t ctx;
    memcpy(&ctx, ctx_buf, sizeof(ctx));
    if (ctx.nr != 10 && ctx.nr != 14) {
        (void)memset_s(&ctx, sizeof(ctx), 0, sizeof(ctx));
        timingsafe_restore_if_supported(dit);
        return false;
    }

    uint64x2_t y = vdupq_n_u64(0);
    if (aad_len > 0) y = ct_ghash_update_blocks(y, ctx.h_pow, ctx.h_xor, (const uint8_t *)aad_buf, aad_len);
    if (ct_len > 0)  y = ct_ghash_update_blocks(y, ctx.h_pow, ctx.h_xor, (const uint8_t *)ct_buf, ct_len);

    uint64_t len_be[2] = {__builtin_bswap64((uint64_t)aad_len * 8ULL), __builtin_bswap64((uint64_t)ct_len * 8ULL)};
    uint64x2_t len_blk = vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8((const uint8_t *)len_be)));
    y = ct_ghash_mul1(veorq_u64(y, len_blk), ctx.h_pow[0]);
    uint8x16_t ghash_out = vrbitq_u8(vreinterpretq_u8_u64(y));

    uint8_t j0_bytes[16];
    memcpy(j0_bytes, nonce_buf, 12);
    j0_bytes[12] = 0; j0_bytes[13] = 0; j0_bytes[14] = 0; j0_bytes[15] = 1;
    uint8x16_t expected_vec = veorq_u8(ct_aes_encrypt_block_hw(vld1q_u8(j0_bytes), ctx.rk, ctx.nr), ghash_out);
    uint8_t expected[16];
    vst1q_u8(expected, expected_vec);

    bool ok = (timingsafe_bcmp(expected, tag_buf, 16) == 0);
    if (ok && ct_len > 0) {
        ct_aes_ctr_xor_hw(ctx.rk, ctx.nr, (const uint8_t *)nonce_buf, (const uint8_t *)ct_buf, (uint8_t *)pt_buf, ct_len);
    }

    (void)memset_s(expected, sizeof(expected), 0, sizeof(expected));
    (void)memset_s(&ctx, sizeof(ctx), 0, sizeof(ctx));
    timingsafe_restore_if_supported(dit);
    return ok;
}

#undef CT_AES4_STITCH_WAVE
#undef CT_AES4_ENC_UNROLLED
#undef CT_AES4_ROUND

// ============================================================================
// 4. 4-Block Interleaved NEON ChaCha20 + Radix-2^44 Poly1305 (RFC 8439)
// ============================================================================

static inline uint32x4_t ct_rotl16_u32(uint32x4_t v) {
    return vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(v)));
}

static inline uint32x4_t ct_rotl8_u32(uint32x4_t v) {
    static const uint8_t idx[16] = {3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14};
    return vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(v), vld1q_u8(idx)));
}

static inline uint32x4_t ct_rotl12_u32(uint32x4_t v) {
    return vsriq_n_u32(vshlq_n_u32(v, 12), v, 20);
}

static inline uint32x4_t ct_rotl7_u32(uint32x4_t v) {
    return vsriq_n_u32(vshlq_n_u32(v, 7), v, 25);
}

static inline void ct_chacha20_block_hw(const uint32_t key[8], const uint32_t nonce[3], uint32_t counter, uint8_t out[64]) {
    uint32x4_t r0i = {0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u};
    uint32x4_t r1i = vld1q_u32(key);
    uint32x4_t r2i = vld1q_u32(key + 4);
    uint32x4_t r3i = {counter, nonce[0], nonce[1], nonce[2]};
    uint32x4_t r0 = r0i, r1 = r1i, r2 = r2i, r3 = r3i;

    for (int i = 0; i < 10; i++) {
        r0 = vaddq_u32(r0, r1); r3 = ct_rotl16_u32(veorq_u32(r3, r0));
        r2 = vaddq_u32(r2, r3); r1 = ct_rotl12_u32(veorq_u32(r1, r2));
        r0 = vaddq_u32(r0, r1); r3 = ct_rotl8_u32(veorq_u32(r3, r0));
        r2 = vaddq_u32(r2, r3); r1 = ct_rotl7_u32(veorq_u32(r1, r2));
        r1 = vextq_u32(r1, r1, 1); r2 = vextq_u32(r2, r2, 2); r3 = vextq_u32(r3, r3, 3);
        r0 = vaddq_u32(r0, r1); r3 = ct_rotl16_u32(veorq_u32(r3, r0));
        r2 = vaddq_u32(r2, r3); r1 = ct_rotl12_u32(veorq_u32(r1, r2));
        r0 = vaddq_u32(r0, r1); r3 = ct_rotl8_u32(veorq_u32(r3, r0));
        r2 = vaddq_u32(r2, r3); r1 = ct_rotl7_u32(veorq_u32(r1, r2));
        r1 = vextq_u32(r1, r1, 3); r2 = vextq_u32(r2, r2, 2); r3 = vextq_u32(r3, r3, 1);
    }
    vst1q_u8(out +  0, vreinterpretq_u8_u32(vaddq_u32(r0, r0i)));
    vst1q_u8(out + 16, vreinterpretq_u8_u32(vaddq_u32(r1, r1i)));
    vst1q_u8(out + 32, vreinterpretq_u8_u32(vaddq_u32(r2, r2i)));
    vst1q_u8(out + 48, vreinterpretq_u8_u32(vaddq_u32(r3, r3i)));
}

static inline void ct_chacha20_xor_hw(
    const uint32_t key[8], const uint32_t nonce[3], uint32_t counter,
    const uint8_t *__counted_by(len) src, uint8_t *__counted_by(len) dst, long len
) {
    long pos = 0;
    if (len >= 256) {
        #define CC_QR(a, b, c, d) do { \
            (a) = vaddq_u32((a), (b)); (d) = ct_rotl16_u32(veorq_u32((d), (a))); \
            (c) = vaddq_u32((c), (d)); (b) = ct_rotl12_u32(veorq_u32((b), (c))); \
            (a) = vaddq_u32((a), (b)); (d) = ct_rotl8_u32(veorq_u32((d), (a))); \
            (c) = vaddq_u32((c), (d)); (b) = ct_rotl7_u32(veorq_u32((b), (c))); \
        } while (0)

        #define CC_TRANSPOSE_XOR(w0, w1, w2, w3, WBASE) do { \
            uint32x4_t t0 = vtrn1q_u32((w0), (w1)); \
            uint32x4_t t1 = vtrn2q_u32((w0), (w1)); \
            uint32x4_t t2 = vtrn1q_u32((w2), (w3)); \
            uint32x4_t t3 = vtrn2q_u32((w2), (w3)); \
            uint8x16_t b0 = vreinterpretq_u8_u64(vzip1q_u64(vreinterpretq_u64_u32(t0), vreinterpretq_u64_u32(t2))); \
            uint8x16_t b1 = vreinterpretq_u8_u64(vzip1q_u64(vreinterpretq_u64_u32(t1), vreinterpretq_u64_u32(t3))); \
            uint8x16_t b2 = vreinterpretq_u8_u64(vzip2q_u64(vreinterpretq_u64_u32(t0), vreinterpretq_u64_u32(t2))); \
            uint8x16_t b3 = vreinterpretq_u8_u64(vzip2q_u64(vreinterpretq_u64_u32(t1), vreinterpretq_u64_u32(t3))); \
            vst1q_u8(dst + pos +   0 + (WBASE), veorq_u8(vld1q_u8(src + pos +   0 + (WBASE)), b0)); \
            vst1q_u8(dst + pos +  64 + (WBASE), veorq_u8(vld1q_u8(src + pos +  64 + (WBASE)), b1)); \
            vst1q_u8(dst + pos + 128 + (WBASE), veorq_u8(vld1q_u8(src + pos + 128 + (WBASE)), b2)); \
            vst1q_u8(dst + pos + 192 + (WBASE), veorq_u8(vld1q_u8(src + pos + 192 + (WBASE)), b3)); \
        } while (0)

        while (pos + 256 <= len) {
            // Keep only x0..x15 live in v0..v15 across the 10 double-rounds (zero NEON register spills!)
            uint32x4_t x0 = vdupq_n_u32(0x61707865u), x1 = vdupq_n_u32(0x3320646eu);
            uint32x4_t x2 = vdupq_n_u32(0x79622d32u), x3 = vdupq_n_u32(0x6b206574u);
            uint32x4_t x4 = vdupq_n_u32(key[0]), x5 = vdupq_n_u32(key[1]);
            uint32x4_t x6 = vdupq_n_u32(key[2]), x7 = vdupq_n_u32(key[3]);
            uint32x4_t x8 = vdupq_n_u32(key[4]), x9 = vdupq_n_u32(key[5]);
            uint32x4_t x10 = vdupq_n_u32(key[6]), x11 = vdupq_n_u32(key[7]);
            uint32x4_t x12 = {counter, counter + 1, counter + 2, counter + 3};
            uint32x4_t x13 = vdupq_n_u32(nonce[0]), x14 = vdupq_n_u32(nonce[1]), x15 = vdupq_n_u32(nonce[2]);

            for (int r = 0; r < 10; r++) {
                CC_QR(x0, x4, x8, x12);  CC_QR(x1, x5, x9, x13);  CC_QR(x2, x6, x10, x14); CC_QR(x3, x7, x11, x15);
                CC_QR(x0, x5, x10, x15); CC_QR(x1, x6, x11, x12); CC_QR(x2, x7, x8, x13);  CC_QR(x3, x4, x9, x14);
            }
            x0 = vaddq_u32(x0, vdupq_n_u32(0x61707865u)); x1 = vaddq_u32(x1, vdupq_n_u32(0x3320646eu));
            x2 = vaddq_u32(x2, vdupq_n_u32(0x79622d32u)); x3 = vaddq_u32(x3, vdupq_n_u32(0x6b206574u));
            CC_TRANSPOSE_XOR(x0, x1, x2, x3, 0);

            x4 = vaddq_u32(x4, vdupq_n_u32(key[0])); x5 = vaddq_u32(x5, vdupq_n_u32(key[1]));
            x6 = vaddq_u32(x6, vdupq_n_u32(key[2])); x7 = vaddq_u32(x7, vdupq_n_u32(key[3]));
            CC_TRANSPOSE_XOR(x4, x5, x6, x7, 16);

            x8 = vaddq_u32(x8, vdupq_n_u32(key[4]));  x9 = vaddq_u32(x9, vdupq_n_u32(key[5]));
            x10 = vaddq_u32(x10, vdupq_n_u32(key[6])); x11 = vaddq_u32(x11, vdupq_n_u32(key[7]));
            CC_TRANSPOSE_XOR(x8, x9, x10, x11, 32);

            uint32x4_t cvec = {counter, counter + 1, counter + 2, counter + 3};
            x12 = vaddq_u32(x12, cvec);
            x13 = vaddq_u32(x13, vdupq_n_u32(nonce[0]));
            x14 = vaddq_u32(x14, vdupq_n_u32(nonce[1]));
            x15 = vaddq_u32(x15, vdupq_n_u32(nonce[2]));
            CC_TRANSPOSE_XOR(x12, x13, x14, x15, 48);

            counter += 4;
            pos += 256;
        }
        #undef CC_TRANSPOSE_XOR
        #undef CC_QR
    }

    uint8_t ks[64];
    while (pos < len) {
        ct_chacha20_block_hw(key, nonce, counter++, ks);
        long rem = len - pos;
        if (rem >= 64) {
            for (int k = 0; k < 64; k += 16) {
                vst1q_u8(dst + pos + k, veorq_u8(vld1q_u8(src + pos + k), vld1q_u8(ks + k)));
            }
            pos += 64;
        } else {
            for (long i = 0; i < rem; i++) dst[pos + i] = src[pos + i] ^ ks[i];
            pos += rem;
        }
    }
    (void)memset_s(ks, sizeof(ks), 0, sizeof(ks));
}

// Constant-time 4-way parallel 64-bit radix-2^44 Poly1305 (precomputes r, r^2, r^3, r^4 -> 64 bytes/reduction)
static inline void ct_poly1305_mul44(
    uint64_t a0, uint64_t a1, uint64_t a2,
    uint64_t b0, uint64_t b1, uint64_t b2,
    uint64_t *o0, uint64_t *o1, uint64_t *o2
) {
    const uint64_t mask44 = (1ULL << 44) - 1;
    const uint64_t mask42 = (1ULL << 42) - 1;
    uint64_t s1 = b1 * 20ULL, s2 = b2 * 20ULL;
    __uint128_t d0 = (__uint128_t)a0 * b0 + (__uint128_t)a1 * s2 + (__uint128_t)a2 * s1;
    __uint128_t d1 = (__uint128_t)a0 * b1 + (__uint128_t)a1 * b0 + (__uint128_t)a2 * s2;
    __uint128_t d2 = (__uint128_t)a0 * b2 + (__uint128_t)a1 * b1 + (__uint128_t)a2 * b0;
    uint64_t c = (uint64_t)(d0 >> 44); *o0 = (uint64_t)d0 & mask44;
    d1 += c; c = (uint64_t)(d1 >> 44); *o1 = (uint64_t)d1 & mask44;
    d2 += c; c = (uint64_t)(d2 >> 42); *o2 = (uint64_t)d2 & mask42;
    *o0 += c * 5ULL; c = *o0 >> 44; *o0 &= mask44;
    *o1 += c;
}

static inline void ct_poly1305_mac_hw(
    const uint8_t otk[32],
    const uint8_t *__counted_by(aad_len) aad, long aad_len,
    const uint8_t *__counted_by(ct_len) ct, long ct_len,
    uint8_t tag[16]
) {
    uint64_t t0, t1, s0, s1;
    memcpy(&t0, otk + 0, 8);
    memcpy(&t1, otk + 8, 8);
    memcpy(&s0, otk + 16, 8);
    memcpy(&s1, otk + 24, 8);

    // Clamp r per RFC 8439 §2.5
    t0 &= 0x0ffffffc0fffffffULL;
    t1 &= 0x0ffffffc0ffffffcULL;

    const uint64_t mask44 = (1ULL << 44) - 1;
    const uint64_t mask42 = (1ULL << 42) - 1;
    uint64_t r0 = t0 & mask44;
    uint64_t r1 = ((t0 >> 44) | (t1 << 20)) & mask44;
    uint64_t r2 = (t1 >> 24) & mask42;
    uint64_t k1 = r1 * 20ULL, k2 = r2 * 20ULL;

    // Precompute r^2, r^3, r^4 for 4-block (64B) parallel accumulation
    uint64_t r2_0, r2_1, r2_2, r3_0, r3_1, r3_2, r4_0, r4_1, r4_2;
    ct_poly1305_mul44(r0, r1, r2, r0, r1, r2, &r2_0, &r2_1, &r2_2);
    ct_poly1305_mul44(r2_0, r2_1, r2_2, r0, r1, r2, &r3_0, &r3_1, &r3_2);
    ct_poly1305_mul44(r2_0, r2_1, r2_2, r2_0, r2_1, r2_2, &r4_0, &r4_1, &r4_2);
    uint64_t k2_1 = r2_1 * 20ULL, k2_2 = r2_2 * 20ULL;
    uint64_t k3_1 = r3_1 * 20ULL, k3_2 = r3_2 * 20ULL;
    uint64_t k4_1 = r4_1 * 20ULL, k4_2 = r4_2 * 20ULL;

    uint64_t h0 = 0, h1 = 0, h2 = 0;

    #define POLY_BLOCK(B0, B1, HIBIT) do { \
        h0 += (B0) & mask44; \
        h1 += (((B0) >> 44) | ((B1) << 20)) & mask44; \
        h2 += ((B1) >> 24) | (HIBIT); \
        __uint128_t d0 = (__uint128_t)h0 * r0 + (__uint128_t)h1 * k2 + (__uint128_t)h2 * k1; \
        __uint128_t d1 = (__uint128_t)h0 * r1 + (__uint128_t)h1 * r0 + (__uint128_t)h2 * k2; \
        __uint128_t d2 = (__uint128_t)h0 * r2 + (__uint128_t)h1 * r1 + (__uint128_t)h2 * r0; \
        uint64_t c = (uint64_t)(d0 >> 44); h0 = (uint64_t)d0 & mask44; \
        d1 += c; c = (uint64_t)(d1 >> 44); h1 = (uint64_t)d1 & mask44; \
        d2 += c; c = (uint64_t)(d2 >> 42); h2 = (uint64_t)d2 & mask42; \
        h0 += c * 5ULL; c = h0 >> 44; h0 &= mask44; \
        h1 += c; \
    } while (0)

    #define POLY_ABSORB(PTR, LEN) do { \
        long p = 0; \
        while (p + 64 <= (LEN)) { \
            uint64_t a0, a1, b0, b1, c0, c1, e0, e1; \
            memcpy(&a0, (PTR) + p +  0, 8); memcpy(&a1, (PTR) + p +  8, 8); \
            memcpy(&b0, (PTR) + p + 16, 8); memcpy(&b1, (PTR) + p + 24, 8); \
            memcpy(&c0, (PTR) + p + 32, 8); memcpy(&c1, (PTR) + p + 40, 8); \
            memcpy(&e0, (PTR) + p + 48, 8); memcpy(&e1, (PTR) + p + 56, 8); \
            uint64_t m0_0 = h0 + (a0 & mask44); \
            uint64_t m0_1 = h1 + (((a0 >> 44) | (a1 << 20)) & mask44); \
            uint64_t m0_2 = h2 + ((a1 >> 24) | (1ULL << 40)); \
            uint64_t m1_0 = b0 & mask44, m1_1 = ((b0 >> 44) | (b1 << 20)) & mask44, m1_2 = (b1 >> 24) | (1ULL << 40); \
            uint64_t m2_0 = c0 & mask44, m2_1 = ((c0 >> 44) | (c1 << 20)) & mask44, m2_2 = (c1 >> 24) | (1ULL << 40); \
            uint64_t m3_0 = e0 & mask44, m3_1 = ((e0 >> 44) | (e1 << 20)) & mask44, m3_2 = (e1 >> 24) | (1ULL << 40); \
            __uint128_t d0 = (__uint128_t)m0_0 * r4_0 + (__uint128_t)m0_1 * k4_2 + (__uint128_t)m0_2 * k4_1 \
                           + (__uint128_t)m1_0 * r3_0 + (__uint128_t)m1_1 * k3_2 + (__uint128_t)m1_2 * k3_1 \
                           + (__uint128_t)m2_0 * r2_0 + (__uint128_t)m2_1 * k2_2 + (__uint128_t)m2_2 * k2_1 \
                           + (__uint128_t)m3_0 * r0   + (__uint128_t)m3_1 * k2   + (__uint128_t)m3_2 * k1; \
            __uint128_t d1 = (__uint128_t)m0_0 * r4_1 + (__uint128_t)m0_1 * r4_0 + (__uint128_t)m0_2 * k4_2 \
                           + (__uint128_t)m1_0 * r3_1 + (__uint128_t)m1_1 * r3_0 + (__uint128_t)m1_2 * k3_2 \
                           + (__uint128_t)m2_0 * r2_1 + (__uint128_t)m2_1 * r2_0 + (__uint128_t)m2_2 * k2_2 \
                           + (__uint128_t)m3_0 * r1   + (__uint128_t)m3_1 * r0   + (__uint128_t)m3_2 * k2; \
            __uint128_t d2 = (__uint128_t)m0_0 * r4_2 + (__uint128_t)m0_1 * r4_1 + (__uint128_t)m0_2 * r4_0 \
                           + (__uint128_t)m1_0 * r3_2 + (__uint128_t)m1_1 * r3_1 + (__uint128_t)m1_2 * r3_0 \
                           + (__uint128_t)m2_0 * r2_2 + (__uint128_t)m2_1 * r2_1 + (__uint128_t)m2_2 * r2_0 \
                           + (__uint128_t)m3_0 * r2   + (__uint128_t)m3_1 * r1   + (__uint128_t)m3_2 * r0; \
            uint64_t cc = (uint64_t)(d0 >> 44); h0 = (uint64_t)d0 & mask44; \
            d1 += cc; cc = (uint64_t)(d1 >> 44); h1 = (uint64_t)d1 & mask44; \
            d2 += cc; cc = (uint64_t)(d2 >> 42); h2 = (uint64_t)d2 & mask42; \
            h0 += cc * 5ULL; cc = h0 >> 44; h0 &= mask44; \
            h1 += cc; \
            p += 64; \
        } \
        while (p + 16 <= (LEN)) { \
            uint64_t b0, b1; \
            memcpy(&b0, (PTR) + p, 8); \
            memcpy(&b1, (PTR) + p + 8, 8); \
            POLY_BLOCK(b0, b1, 1ULL << 40); \
            p += 16; \
        } \
        if (p < (LEN)) { \
            uint8_t pad[16] = {0}; \
            memcpy(pad, (PTR) + p, (size_t)((LEN) - p)); \
            uint64_t b0, b1; \
            memcpy(&b0, pad, 8); \
            memcpy(&b1, pad + 8, 8); \
            POLY_BLOCK(b0, b1, 1ULL << 40); \
        } \
    } while (0)

    if (aad_len > 0) POLY_ABSORB(aad, aad_len);
    if (ct_len > 0)  POLY_ABSORB(ct, ct_len);
    POLY_BLOCK((uint64_t)aad_len, (uint64_t)ct_len, 1ULL << 40);

    #undef POLY_ABSORB
    #undef POLY_BLOCK

    // Final constant-time reduction mod 2^130 - 5
    uint64_t c = h1 >> 44; h1 &= mask44;
    h2 += c; c = h2 >> 42; h2 &= mask42;
    h0 += c * 5ULL; c = h0 >> 44; h0 &= mask44;
    h1 += c; c = h1 >> 44; h1 &= mask44;
    h2 += c;

    uint64_t g0 = h0 + 5ULL; c = g0 >> 44; g0 &= mask44;
    uint64_t g1 = h1 + c;    c = g1 >> 44; g1 &= mask44;
    uint64_t g2 = h2 + c - (1ULL << 42);

    uint64_t mask = (g2 >> 63) - 1ULL;
    h0 = (h0 & ~mask) | (g0 & mask);
    h1 = (h1 & ~mask) | (g1 & mask);
    h2 = (h2 & ~mask) | (g2 & mask);

    // Reassemble 128-bit h + s mod 2^128
    uint64_t lo = h0 | (h1 << 44);
    uint64_t hi = (h1 >> 20) | (h2 << 24);
    __uint128_t f0 = (__uint128_t)lo + s0;
    uint64_t out0 = (uint64_t)f0;
    uint64_t out1 = hi + s1 + (uint64_t)(f0 >> 64);
    memcpy(tag + 0, &out0, 8);
    memcpy(tag + 8, &out1, 8);
}

/// Hardware NEON ChaCha20-Poly1305 seal directly into caller-owned `ct_buf` and `tag_buf` (zero heap allocation).
static inline bool ct_chacha20_poly1305_seal_hw(
    const void *__sized_by(key_len) key_buf __noescape, long key_len,
    const void *__sized_by(nonce_len) nonce_buf __noescape, long nonce_len,
    const void *__sized_by(aad_len) aad_buf __noescape, long aad_len,
    const void *__sized_by(pt_len) pt_buf __noescape, long pt_len,
    void *__sized_by(ct_len) ct_buf __noescape, long ct_len,
    void *__sized_by(tag_len) tag_buf __noescape, long tag_len
) {
    if (key_len != 32 || nonce_len != 12 || ct_len < pt_len || tag_len < 16) return false;
    timingsafe_token_t dit = timingsafe_enable_if_supported();

    uint32_t key[8], nonce[3];
    memcpy(key, key_buf, 32);
    memcpy(nonce, nonce_buf, 12);

    uint8_t otk[64];
    ct_chacha20_block_hw(key, nonce, 0u, otk);
    if (pt_len > 0) {
        ct_chacha20_xor_hw(key, nonce, 1u, (const uint8_t *)pt_buf, (uint8_t *)ct_buf, pt_len);
    }
    ct_poly1305_mac_hw(otk, (const uint8_t *)aad_buf, aad_len, (const uint8_t *)ct_buf, pt_len, (uint8_t *)tag_buf);

    (void)memset_s(otk, sizeof(otk), 0, sizeof(otk));
    (void)memset_s(key, sizeof(key), 0, sizeof(key));
    timingsafe_restore_if_supported(dit);
    return true;
}

/// Hardware NEON ChaCha20-Poly1305 authenticate-then-decrypt directly into caller-owned `pt_buf` (zero heap allocation).
static inline bool ct_chacha20_poly1305_open_hw(
    const void *__sized_by(key_len) key_buf __noescape, long key_len,
    const void *__sized_by(nonce_len) nonce_buf __noescape, long nonce_len,
    const void *__sized_by(aad_len) aad_buf __noescape, long aad_len,
    const void *__sized_by(ct_len) ct_buf __noescape, long ct_len,
    const void *__sized_by(tag_len) tag_buf __noescape, long tag_len,
    void *__sized_by(pt_len) pt_buf __noescape, long pt_len
) {
    if (key_len != 32 || nonce_len != 12 || tag_len != 16 || pt_len < ct_len) return false;
    timingsafe_token_t dit = timingsafe_enable_if_supported();

    uint32_t key[8], nonce[3];
    memcpy(key, key_buf, 32);
    memcpy(nonce, nonce_buf, 12);

    uint8_t otk[64], expected[16];
    ct_chacha20_block_hw(key, nonce, 0u, otk);
    ct_poly1305_mac_hw(otk, (const uint8_t *)aad_buf, aad_len, (const uint8_t *)ct_buf, ct_len, expected);
    bool ok = (timingsafe_bcmp(expected, tag_buf, 16) == 0);
    if (ok && ct_len > 0) {
        ct_chacha20_xor_hw(key, nonce, 1u, (const uint8_t *)ct_buf, (uint8_t *)pt_buf, ct_len);
    }

    (void)memset_s(expected, sizeof(expected), 0, sizeof(expected));
    (void)memset_s(otk, sizeof(otk), 0, sizeof(otk));
    (void)memset_s(key, sizeof(key), 0, sizeof(key));
    timingsafe_restore_if_supported(dit);
    return ok;
}

#endif // defined(__aarch64__)
