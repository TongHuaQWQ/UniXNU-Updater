/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * ed25519_verify.c — Standalone RFC 8032 Ed25519 signature verifier.
 *
 * Uses GF(2^255 - 19) 16-limb arithmetic (after TweetNaCl, public domain)
 * paired with a compact self-contained FIPS 180-4 SHA-512 so it compiles
 * identically with zero external libraries on Linux and macOS.
 * Enforces canonical public-key y (< p), canonical R y (< p), and
 * canonical scalar S (< L) to prevent signature malleability.
 */
#include "ed25519_verify.h"

#include <string.h>

/* ---------------- Minimal FIPS 180-4 SHA-512 ---------------- */
static const uint64_t kSha512K[80] = {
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

static inline uint64_t ror64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64u - n));
}

static inline uint64_t load_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] <<  8) |  (uint64_t)p[7];
}

static inline void store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56); p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40); p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >>  8); p[7] = (uint8_t)(v);
}

typedef struct {
    uint64_t h[8];
    uint64_t lenHi;
    uint64_t lenLo;
    uint8_t  buf[128];
    size_t   bufLen;
} Sha512Ctx;

static void sha512_block(Sha512Ctx *ctx, const uint8_t blk[128]) {
    uint64_t w[80];
    for (int i = 0; i < 16; i++) w[i] = load_be64(blk + i * 8);
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = ror64(w[i - 15], 1) ^ ror64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = ror64(w[i - 2], 19) ^ ror64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
    uint64_t e = ctx->h[4], f = ctx->h[5], g = ctx->h[6], h = ctx->h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = ror64(e, 14) ^ ror64(e, 18) ^ ror64(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = h + S1 + ch + kSha512K[i] + w[i];
        uint64_t S0 = ror64(a, 28) ^ ror64(a, 34) ^ ror64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
}

static void sha512_init(Sha512Ctx *ctx) {
    ctx->h[0] = 0x6a09e667f3bcc908ULL; ctx->h[1] = 0xbb67ae8584caa73bULL;
    ctx->h[2] = 0x3c6ef372fe94f82bULL; ctx->h[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->h[4] = 0x510e527fade682d1ULL; ctx->h[5] = 0x9b05688c2b3e6c1fULL;
    ctx->h[6] = 0x1f83d9abfb41bd6bULL; ctx->h[7] = 0x5be0cd19137e2179ULL;
    ctx->lenHi = 0; ctx->lenLo = 0; ctx->bufLen = 0;
}

static void sha512_update(Sha512Ctx *ctx, const uint8_t *data, size_t len) {
    uint64_t bits = (uint64_t)len << 3;
    ctx->lenLo += bits;
    if (ctx->lenLo < bits) ctx->lenHi++;
    ctx->lenHi += (uint64_t)len >> 61;

    while (len > 0) {
        size_t take = 128u - ctx->bufLen;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->bufLen, data, take);
        ctx->bufLen += take;
        data += take;
        len -= take;
        if (ctx->bufLen == 128u) {
            sha512_block(ctx, ctx->buf);
            ctx->bufLen = 0u;
        }
    }
}

static void sha512_final(Sha512Ctx *ctx, uint8_t out[64]) {
    ctx->buf[ctx->bufLen++] = 0x80u;
    if (ctx->bufLen > 112u) {
        while (ctx->bufLen < 128u) ctx->buf[ctx->bufLen++] = 0u;
        sha512_block(ctx, ctx->buf);
        ctx->bufLen = 0u;
    }
    while (ctx->bufLen < 112u) ctx->buf[ctx->bufLen++] = 0u;
    store_be64(ctx->buf + 112, ctx->lenHi);
    store_be64(ctx->buf + 120, ctx->lenLo);
    sha512_block(ctx, ctx->buf);
    for (int i = 0; i < 8; i++) store_be64(out + i * 8, ctx->h[i]);
}

/* ---------------- GF(2^255 - 19) & Ed25519 ---------------- */
typedef int64_t gf[16];

static const gf kGf0 = {0};
static const gf kGf1 = {1};
static const gf kD2 = {
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};
static const gf kD = {
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};
static const gf kX = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
static const gf kY = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};
static const gf kI = {
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};

static const uint64_t kL[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static const uint8_t kP[32] = {
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
};

static int lt_le256(const uint8_t a[32], const uint8_t b[32]) {
    for (int i = 31; i >= 0; i--) {
        if (a[i] < b[i]) return 1;
        if (a[i] > b[i]) return 0;
    }
    return 0;
}

static int is_canonical_scalar(const uint8_t s[32]) {
    uint8_t lBytes[32];
    for (int i = 0; i < 32; i++) lBytes[i] = (uint8_t)kL[i];
    return lt_le256(s, lBytes);
}

static int is_canonical_y(const uint8_t enc[32]) {
    uint8_t y[32];
    memcpy(y, enc, 32);
    y[31] &= 0x7fu;
    return lt_le256(y, kP);
}

static void set25519(gf r, const gf a) {
    for (int i = 0; i < 16; i++) r[i] = a[i];
}

static void car25519(gf o) {
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

static void sel25519(gf p, gf q, int b) {
    int64_t c = ~(int64_t)(b - 1);
    for (int i = 0; i < 16; i++) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void pack25519(uint8_t o[32], const gf n) {
    gf t, m;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static int neq25519(const gf a, const gf b) {
    uint8_t c[32], d[32];
    pack25519(c, a);
    pack25519(d, b);
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(c[i] ^ d[i]);
    return diff != 0;
}

static uint8_t par25519(const gf a) {
    uint8_t d[32];
    pack25519(d, a);
    return (uint8_t)(d[0] & 1u);
}

static void unpack25519(gf o, const uint8_t n[32]) {
    for (int i = 0; i < 16; i++) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    }
    o[15] &= 0x7fff;
}

static void gf_add(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void gf_sub(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void gf_mul(gf o, const gf a, const gf b) {
    int64_t t[31];
    for (int i = 0; i < 31; i++) t[i] = 0;
    for (int i = 0; i < 16; i++) {
        for (int j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
    }
    for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    car25519(o);
    car25519(o);
}

static void gf_sqr(gf o, const gf a) {
    gf_mul(o, a, a);
}

static void inv25519(gf o, const gf i) {
    gf c;
    set25519(c, i);
    for (int a = 253; a >= 0; a--) {
        gf_sqr(c, c);
        if (a != 2 && a != 4) gf_mul(c, c, i);
    }
    set25519(o, c);
}

static void pow2523(gf o, const gf i) {
    gf c;
    set25519(c, i);
    for (int a = 250; a >= 0; a--) {
        gf_sqr(c, c);
        if (a != 1) gf_mul(c, c, i);
    }
    set25519(o, c);
}

static void pack_point(uint8_t r[32], gf p[4]) {
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    gf_mul(tx, p[0], zi);
    gf_mul(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= (uint8_t)(par25519(tx) << 7);
}

static int unpack_point(gf r[4], const uint8_t p[32], int negate) {
    if (!is_canonical_y(p)) return -1;
    gf t, chk, num, den, den2, den4, den6;
    set25519(r[2], kGf1);
    unpack25519(r[1], p);
    gf_sqr(num, r[1]);
    gf_mul(den, num, kD);
    gf_sub(num, num, r[2]);
    gf_add(den, r[2], den);

    gf_sqr(den2, den);
    gf_sqr(den4, den2);
    gf_mul(den6, den4, den2);
    gf_mul(t, den6, num);
    gf_mul(t, t, den);

    pow2523(t, t);
    gf_mul(t, t, num);
    gf_mul(t, t, den);
    gf_mul(t, t, den);
    gf_mul(r[0], t, den);

    gf_sqr(chk, r[0]);
    gf_mul(chk, chk, den);
    if (neq25519(chk, num)) gf_mul(r[0], r[0], kI);

    gf_sqr(chk, r[0]);
    gf_mul(chk, chk, den);
    if (neq25519(chk, num)) return -1;

    uint8_t wantSign = (uint8_t)(p[31] >> 7);
    if (par25519(r[0]) == wantSign && negate) {
        gf_sub(r[0], kGf0, r[0]);
    } else if (par25519(r[0]) != wantSign && !negate) {
        gf_sub(r[0], kGf0, r[0]);
    }
    /* Reject non-canonical negative zero encoding (x == 0 && sign == 1) */
    uint8_t zeroCheck[32];
    pack25519(zeroCheck, r[0]);
    uint8_t xNonZero = 0;
    for (int i = 0; i < 32; i++) xNonZero |= zeroCheck[i];
    if (!xNonZero && wantSign) return -1;

    gf_mul(r[3], r[0], r[1]);
    return 0;
}

static void pt_add(gf p[4], gf q[4]) {
    gf a, b, c, d, t, e, f, g, h;
    gf_sub(a, p[1], p[0]);
    gf_sub(t, q[1], q[0]);
    gf_mul(a, a, t);
    gf_add(b, p[0], p[1]);
    gf_add(t, q[0], q[1]);
    gf_mul(b, b, t);
    gf_mul(c, p[3], q[3]);
    gf_mul(c, c, kD2);
    gf_mul(d, p[2], q[2]);
    gf_add(d, d, d);
    gf_sub(e, b, a);
    gf_sub(f, d, c);
    gf_add(g, d, c);
    gf_add(h, b, a);
    gf_mul(p[0], e, f);
    gf_mul(p[1], h, g);
    gf_mul(p[2], g, f);
    gf_mul(p[3], e, h);
}

static void cswap_pt(gf p[4], gf q[4], uint8_t b) {
    for (int i = 0; i < 4; i++) sel25519(p[i], q[i], b);
}

static void scalarmult(gf p[4], gf q[4], const uint8_t s[32]) {
    set25519(p[0], kGf0);
    set25519(p[1], kGf1);
    set25519(p[2], kGf1);
    set25519(p[3], kGf0);
    for (int i = 255; i >= 0; i--) {
        uint8_t b = (uint8_t)((s[i / 8] >> (i & 7)) & 1u);
        cswap_pt(p, q, b);
        pt_add(q, p);
        pt_add(p, p);
        cswap_pt(p, q, b);
    }
}

static void scalarbase(gf p[4], const uint8_t s[32]) {
    gf q[4];
    set25519(q[0], kX);
    set25519(q[1], kY);
    set25519(q[2], kGf1);
    gf_mul(q[3], kX, kY);
    scalarmult(p, q, s);
}

static void modL(uint8_t r[32], int64_t x[64]) {
    for (int i = 63; i >= 32; i--) {
        int64_t carry = 0;
        for (int j = i - 32; j < i - 12; j++) {
            x[j] += carry - 16 * x[i] * (int64_t)kL[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (int j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * (int64_t)kL[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; j++) x[j] -= carry * (int64_t)kL[j];
    for (int i = 0; i < 32; i++) {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t)(x[i] & 255);
    }
}

static void reduce_scalar(uint8_t r[64]) {
    int64_t x[64];
    for (int i = 0; i < 64; i++) x[i] = (int64_t)r[i];
    for (int i = 0; i < 64; i++) r[i] = 0;
    modL(r, x);
}

int unixnu_ed25519_verify(const uint8_t sig[UNIXNU_ED25519_SIG_LEN],
                          const uint8_t *msg,
                          size_t msgLen,
                          const uint8_t pubKey[UNIXNU_ED25519_PUBKEY_LEN]) {
    if (!sig || !pubKey) return 0;
    if (msgLen > 0 && !msg) return 0;
    if (!is_canonical_scalar(sig + 32)) return 0;

    gf R_pt[4], A_pt[4], sB[4], hA[4];
    /* Decode R and A (check canonical y and on-curve) */
    if (unpack_point(R_pt, sig, 0) != 0) return 0;
    if (unpack_point(A_pt, pubKey, 0) != 0) return 0;

    /* h = SHA-512(R || A || msg) mod L */
    Sha512Ctx hctx;
    uint8_t h[64];
    sha512_init(&hctx);
    sha512_update(&hctx, sig, 32);
    sha512_update(&hctx, pubKey, 32);
    if (msgLen > 0) sha512_update(&hctx, msg, msgLen);
    sha512_final(&hctx, h);
    reduce_scalar(h);

    /* Strict cofactorless RFC 8032 equation: [S]B == R + [h]A */
    scalarbase(sB, sig + 32);
    scalarmult(hA, A_pt, h);
    pt_add(hA, R_pt);

    uint8_t lhs[32], rhs[32];
    pack_point(lhs, sB);
    pack_point(rhs, hA);

    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(lhs[i] ^ rhs[i]);
    return (diff == 0) ? 1 : 0;
}
