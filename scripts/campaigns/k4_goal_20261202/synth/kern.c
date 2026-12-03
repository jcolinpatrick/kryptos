/* kern.c - hot path of the K4 keystream synthesis search.
 *
 * For every candidate function f(0..96) (exact int64 values) this code
 *   1. hashes the full 97-vector (64-bit multilinear hash + fmix64) and inserts it in a shared
 *      lock-free fingerprint table (exact distinct count up to ~1 expected false merge per 1e9);
 *   2. reduces f mod 26 at the 24 crib positions and forms the 11 same-letter key differences;
 *   3. counts, for up to 256 "worlds" (real K4, planted controls, nulls) and both additive forms,
 *      how many of the 11 differences match (pfree.n_match semantics), keeps a per-world
 *      histogram of n_match >= 5 and records events above a per-world threshold;
 *   4. optionally writes the 24 residues (for the literal pfree.survivors call in Python),
 *      the hash and the int32 vector (pool building).
 * Semantics of the grammar are specified in grammar.py; synth.py --selftest compares the two.
 *
 * Build: gcc -O3 -march=native -funroll-loops -fPIC -shared -o kern.so kern.c
 */
#include <stdint.h>
#include <string.h>

#define N 97
#define NC 24
#define NP 11
#define MAXW 256
#define HIST_MIN 5
#define QN 64
#define EVQ 48

typedef struct {
    int32_t W, Wpad;
    int32_t pos[NC];
    int32_t pm[NP], pn[NP];
    uint8_t tpos[NP][MAXW];      /* target difference d for sign +1 (255 = unused world) */
    uint8_t tneg[NP][MAXW];      /* (26 - d) % 26, i.e. the target for sign -1 */
    uint8_t evthr[MAXW];         /* record an event when n_match >= evthr[w] (>= HIST_MIN) */
    uint8_t evall[MAXW];         /* 1: record every event of this world; 0: first EVQ per level per batch */
    uint64_t want[MAXW];         /* planted controls: hash of the planted vector (0 = none) */
    uint64_t wantneg[MAXW];      /* ... and of its negation */
    uint64_t hmul[N];
    uint64_t pow26[NP];
    uint32_t *tab; uint64_t tabmask;   /* fingerprint table: distinct 97-vectors */
    uint32_t *sig; uint64_t sigmask;   /* 1/16 hash slice: distinct sign-canonical difference signatures */
} Ctx;

typedef struct {
    uint64_t n_cand, n_skip, n_new, n_signew, n_big, n_ev, ev_over, err;
    uint64_t hist[MAXW][12];
    uint8_t found[MAXW];         /* bit0: want seen at 11/11, bit1: wantneg seen at 11/11 */
} Acc;

typedef struct {
    uint64_t *out_hash;          /* [ncand] or NULL */
    int32_t *out_vec;            /* [ncand][N] or NULL (written only when the vector fits int32) */
    uint8_t *out_ok;             /* [ncand] or NULL: 0 skipped (rule R2), 1 ok, 2 ok but exceeds int32 */
    uint8_t *out_k24;            /* column-major [NC][ncap] or NULL */
    int64_t ncap;
    uint64_t *ev_cand; uint16_t *ev_world; uint8_t *ev_nm; uint8_t *ev_sign; uint64_t *ev_hash;
    int64_t ev_cap;
    int32_t do_test, do_insert;
} Bufs;

typedef struct {
    const Ctx *c; Bufs *b; Acc *a;
    uint64_t qh[QN], qs[QN];
    int qn;
    int64_t cand;
} St;

static inline uint64_t fmix64(uint64_t h) {
    h ^= h >> 33; h *= 0xff51afd7ed558ccdULL; h ^= h >> 33; h *= 0xc4ceb9fe1a85ec53ULL; h ^= h >> 33;
    return h;
}

/* returns 1 if newly inserted, 0 if already present, -1 if the table is full */
static inline int fp_insert(uint32_t *tab, uint64_t mask, uint64_t h) {
    uint32_t fp = (uint32_t)h;
    if (!fp) fp = 1;
    uint64_t idx = (h >> 32) & mask;
    for (uint64_t probes = 0; probes <= mask; probes++) {
        uint32_t cur = __atomic_load_n(&tab[idx], __ATOMIC_RELAXED);
        if (cur == fp) return 0;
        if (cur == 0) {
            uint32_t exp = 0;
            if (__atomic_compare_exchange_n(&tab[idx], &exp, fp, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return 1;
            if (exp == fp) return 0;
        }
        idx = (idx + 1) & mask;
    }
    return -1;
}

static void flushq(St *s) {
    const Ctx *c = s->c;
    if (s->b->do_insert) {
        for (int i = 0; i < s->qn; i++) {
            __builtin_prefetch(&c->tab[(s->qh[i] >> 32) & c->tabmask], 1, 1);
            if (s->qs[i]) __builtin_prefetch(&c->sig[(s->qs[i] >> 32) & c->sigmask], 1, 1);
        }
        for (int i = 0; i < s->qn; i++) {
            int r = fp_insert(c->tab, c->tabmask, s->qh[i]);
            if (r < 0) s->a->err = 1; else s->a->n_new += (uint64_t)r;
            if (s->qs[i]) {
                r = fp_insert(c->sig, c->sigmask, s->qs[i]);
                if (r < 0) s->a->err = 1; else s->a->n_signew += (uint64_t)r;
            }
        }
    }
    s->qn = 0;
}

static inline void skip(St *s) {
    Bufs *b = s->b;
    int64_t cand = s->cand++;
    s->a->n_skip++;
    if (b->out_ok) b->out_ok[cand] = 0;
    if (b->out_hash) b->out_hash[cand] = 0;
    if (b->out_k24) for (int j = 0; j < NC; j++) b->out_k24[(int64_t)j * b->ncap + cand] = 0;
}

static inline void process(St *s, const int64_t *v) {
    const Ctx *c = s->c; Bufs *b = s->b; Acc *a = s->a;
    int64_t cand = s->cand++;
    a->n_cand++;

    uint64_t h = 0;
    for (int i = 0; i < N; i++) h += (uint64_t)v[i] * c->hmul[i];
    h = fmix64(h);
    if (b->out_hash) b->out_hash[cand] = h;

    uint8_t okv = 1;
    if (b->out_vec) {
        int64_t mx = 0;
        for (int i = 0; i < N; i++) { int64_t x = v[i] < 0 ? -v[i] : v[i]; mx = x > mx ? x : mx; }
        if (mx <= 2147483647LL) {
            int32_t *o = b->out_vec + cand * N;
            for (int i = 0; i < N; i++) o[i] = (int32_t)v[i];
        } else { okv = 2; a->n_big++; }
    }
    if (b->out_ok) b->out_ok[cand] = okv;

    uint8_t k[NC];
    for (int j = 0; j < NC; j++) { int64_t x = v[c->pos[j]] % 26; k[j] = (uint8_t)(x < 0 ? x + 26 : x); }
    if (b->out_k24) for (int j = 0; j < NC; j++) b->out_k24[(int64_t)j * b->ncap + cand] = k[j];

    uint8_t D[NP];
    uint64_t code = 0, ncode = 0;
    for (int j = 0; j < NP; j++) {
        int d = (int)k[c->pn[j]] - (int)k[c->pm[j]];
        if (d < 0) d += 26;
        D[j] = (uint8_t)d;
        code += (uint64_t)d * c->pow26[j];
        ncode += (uint64_t)(d ? 26 - d : 0) * c->pow26[j];
    }
    uint64_t canon = code < ncode ? code : ncode;
    uint64_t sh = fmix64(canon * 0x9E3779B97F4A7C15ULL + 0x632BE59BD9B4E019ULL);
    uint64_t q = 0;
    if ((sh >> 60) == 0) q = sh ? sh : 1;

    if (b->do_test) {
        uint8_t cp[MAXW] __attribute__((aligned(64)));
        uint8_t cn[MAXW] __attribute__((aligned(64)));
        const int W = c->Wpad;
        memset(cp, 0, (size_t)W); memset(cn, 0, (size_t)W);
        for (int j = 0; j < NP; j++) {
            const uint8_t dj = D[j];
            const uint8_t *tp = c->tpos[j], *tn = c->tneg[j];
            for (int w = 0; w < W; w++) { cp[w] += (tp[w] == dj); cn[w] += (tn[w] == dj); }
        }
        uint8_t any = 0;
        for (int w = 0; w < W; w++) { uint8_t m = cp[w] > cn[w] ? cp[w] : cn[w]; any |= (uint8_t)(m >= HIST_MIN); }
        if (any) {
            for (int w = 0; w < c->W; w++) {
                uint8_t m = cp[w] > cn[w] ? cp[w] : cn[w];
                if (m < HIST_MIN) continue;
                a->hist[w][m]++;
                if (m >= c->evthr[w]) {
                    if (m == NP) {
                        if (h == c->want[w]) a->found[w] |= 1;
                        if (h == c->wantneg[w]) a->found[w] |= 2;
                    }
                    if (!c->evall[w] && a->hist[w][m] > EVQ) { /* quota reached: counted in hist only */ }
                    else if ((int64_t)a->n_ev < b->ev_cap) {
                        uint64_t e = a->n_ev++;
                        b->ev_cand[e] = (uint64_t)cand; b->ev_world[e] = (uint16_t)w; b->ev_nm[e] = m;
                        b->ev_sign[e] = (uint8_t)((cp[w] == m) | ((cn[w] == m) << 1)); b->ev_hash[e] = h;
                    } else a->ev_over++;
                }
            }
        }
    }
    s->qh[s->qn] = h; s->qs[s->qn] = q;
    if (++s->qn == QN) flushq(s);
}

/* ------------------------------------------------------------------ unary ops (codes: grammar.py) */
#define FD(D) case 4 + (D) - 2: for (i = 0; i < N; i++) { int32_t a = x[i]; int32_t q = a / (D), r = a % (D); v[i] = q - (r < 0); } return 1;
#define MD(M) case 16 + (M) - 2: for (i = 0; i < N; i++) { int32_t r = x[i] % (M); v[i] = r + ((r < 0) ? (M) : 0); } return 1;
#define DS(B) case 55 + (B) - 2: for (i = 0; i < N; i++) { uint32_t y = (uint32_t)(x[i] < 0 ? -(int64_t)x[i] : (int64_t)x[i]); uint32_t sm = 0; while (y) { sm += y % (B); y /= (B); } v[i] = sm; } return 1;

static inline int eval_unary(int op, const int32_t *x, int64_t maxabs, int64_t *v) {
    int i;
    switch (op) {
    case 0: for (i = 0; i < N; i++) v[i] = -(int64_t)x[i]; return 1;
    case 1: for (i = 0; i < N; i++) v[i] = (int64_t)x[i] * x[i]; return 1;
    case 2: if (maxabs > (1 << 20)) return 0;
            for (i = 0; i < N; i++) { int64_t a = x[i]; v[i] = a * a * a; } return 1;
    case 3: for (i = 0; i < N; i++) { int64_t a = x[i]; v[i] = a * (a + 1) / 2; } return 1;
    FD(2) FD(3) FD(4) FD(5) FD(6) FD(7) FD(8) FD(9) FD(10) FD(11) FD(12) FD(13)
    MD(2) MD(3) MD(4) MD(5) MD(6) MD(7) MD(8) MD(9) MD(10) MD(11) MD(12) MD(13) MD(14) MD(15) MD(16)
    MD(17) MD(18) MD(19) MD(20) MD(21) MD(22) MD(23) MD(24) MD(25) MD(26) MD(27) MD(28) MD(29) MD(30)
    MD(31) MD(32) MD(33) MD(34) MD(35) MD(36) MD(37) MD(38) MD(39) MD(40)
    DS(2) DS(3) DS(4) DS(5) DS(6) DS(7) DS(8) DS(9) DS(10) DS(11) DS(12)
    default: break;
    }
    if (op >= 66 && op < 163) {
        const int64_t c = op - 66;
        for (i = 0; i < N; i++) { int64_t d = (int64_t)x[i] - c; v[i] = d < 0 ? -d : d; }
        return 1;
    }
    if (op == 163) { int64_t sm = 0; for (i = 0; i < N; i++) { sm += x[i]; v[i] = sm; } return 1; }
    if (op == 164) { v[0] = x[0]; for (i = 1; i < N; i++) v[i] = (int64_t)x[i] - x[i - 1]; return 1; }
    return 0;
}

static inline void eval_binary(int op, const int32_t *x, const int32_t *y, int64_t *v) {
    int i;
    switch (op) {
    case 0: for (i = 0; i < N; i++) v[i] = (int64_t)x[i] + y[i]; break;
    case 1: for (i = 0; i < N; i++) v[i] = (int64_t)x[i] - y[i]; break;
    case 2: for (i = 0; i < N; i++) v[i] = (int64_t)y[i] - x[i]; break;
    case 3: for (i = 0; i < N; i++) v[i] = (int64_t)x[i] * y[i]; break;
    case 4: for (i = 0; i < N; i++) v[i] = x[i] < y[i] ? x[i] : y[i]; break;
    default: for (i = 0; i < N; i++) v[i] = x[i] > y[i] ? x[i] : y[i]; break;
    }
}

static void st_init(St *s, const Ctx *c, Bufs *b, Acc *a) { s->c = c; s->b = b; s->a = a; s->qn = 0; s->cand = 0; }

/* candidates in order: a-major, op-minor. Returns the number of candidate slots (incl. skipped). */
int64_t run_unary(const Ctx *c, Bufs *b, Acc *a, const int32_t *store, const int64_t *maxabs,
                  const int32_t *aidx, int64_t na, const int32_t *ops, int32_t nops) {
    St s; st_init(&s, c, b, a);
    int64_t v[104] __attribute__((aligned(64)));
    for (int64_t ia = 0; ia < na; ia++) {
        const int32_t *x = store + (int64_t)aidx[ia] * N;
        const int64_t mx = maxabs[aidx[ia]];
        for (int io = 0; io < nops; io++) {
            if (eval_unary(ops[io], x, mx, v)) process(&s, v); else skip(&s);
        }
    }
    flushq(&s);
    return s.cand;
}

/* rect (tri=0): for a in aidx[0..na): for b in bidx[0..nb): for op.
 * tri  (tri=1): aidx points at class position a_pos0 of the class list bidx[0..nb);
 *               for the a at class position p: for b at positions p..nb-1: for op. */
int64_t run_binary(const Ctx *c, Bufs *b, Acc *a, const int32_t *store,
                   const int32_t *aidx, int64_t na, const int32_t *bidx, int64_t nb,
                   const int32_t *ops, int32_t nops, int32_t tri, int64_t a_pos0) {
    St s; st_init(&s, c, b, a);
    int64_t v[104] __attribute__((aligned(64)));
    for (int64_t ia = 0; ia < na; ia++) {
        const int32_t *x = store + (int64_t)aidx[ia] * N;
        for (int64_t ib = tri ? a_pos0 + ia : 0; ib < nb; ib++) {
            const int32_t *y = store + (int64_t)bidx[ib] * N;
            for (int io = 0; io < nops; io++) { eval_binary(ops[io], x, y, v); process(&s, v); }
        }
    }
    flushq(&s);
    return s.cand;
}

/* k_0=k0, k_1=k1, k_i = (ra*k_{i-1} + rb*k_{i-2} + rc) mod m, plus slope*i for slope in [s_lo, s_hi).
 * order: rc, k0, k1, slope. */
int64_t run_rec(const Ctx *c, Bufs *b, Acc *a, int32_t m, int32_t ra, int32_t rb,
                int32_t c_lo, int32_t c_hi, int32_t s_lo, int32_t s_hi) {
    St s; st_init(&s, c, b, a);
    int64_t v[104] __attribute__((aligned(64)));
    int32_t r[N];
    for (int32_t rc = c_lo; rc < c_hi; rc++)
        for (int32_t k0 = 0; k0 < m; k0++)
            for (int32_t k1 = 0; k1 < m; k1++) {
                r[0] = k0; r[1] = k1;
                for (int i = 2; i < N; i++) r[i] = (ra * r[i - 1] + rb * r[i - 2] + rc) % m;
                for (int32_t sl = s_lo; sl < s_hi; sl++) {
                    for (int i = 0; i < N; i++) v[i] = (int64_t)r[i] + (int64_t)sl * i;
                    process(&s, v);
                }
            }
    flushq(&s);
    return s.cand;
}

/* test hook: process raw int64 vectors [n][N] */
int64_t run_raw(const Ctx *c, Bufs *b, Acc *a, const int64_t *vecs, int64_t n) {
    St s; st_init(&s, c, b, a);
    for (int64_t i = 0; i < n; i++) process(&s, vecs + i * N);
    flushq(&s);
    return s.cand;
}

uint64_t sizeof_ctx(void) { return sizeof(Ctx); }
uint64_t sizeof_acc(void) { return sizeof(Acc); }
uint64_t sizeof_bufs(void) { return sizeof(Bufs); }
