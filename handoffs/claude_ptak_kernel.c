/* claude_ptak_kernel.c  -  relay turn 16 (Claude), 2026-12-05
 *
 * Plaintext autokey through one secret alphabet, exact enumeration of one (world, lag, sign, slope) cell.
 *
 * The caller (claude_ptak.py) has already solved the crib equations modulo 2 and modulo 13.  A solution is
 *     v = base + sum_k coef_k * basis_k          (one vector mod 13, one vector mod 2; variables = crib letters, then c)
 * and the value of a variable mod 26 is the CRT combination of the two.  This kernel walks an index range of the
 * mod-13 space, all of the mod-2 space, keeps the solutions that are one-to-one on the crib letters, decodes every
 * reached position through the per-position program
 *     x_p = sgn_p * u[anc_p] + kc_p + gc_p * c     (mod 26)
 * and scores the reduced-alphabet text (crib letters, '*' = some other letter, '?' = not reached) on the
 * marginalised quadgram table R (integer millionths of log10).
 *
 * Every one-to-one solution is also checked directly against all crib positions (n_bad must stay 0).
 *
 * Build: gcc -O3 -march=native -fPIC -shared -o kernel.so claude_ptak_kernel.c
 */
#include <stdint.h>
#include <string.h>

#define MAXV 16
#define MAXN 160
#define MAXPAR 16384

int64_t ptak_enum(int n, int nlet,
                  const int8_t *anc, const int8_t *sgn, const int8_t *kc, const int8_t *gc, const int8_t *crib,
                  int d13, const int8_t *b13, const int8_t *B13,
                  int d2, const int8_t *b2, const int8_t *B2,
                  int64_t lo, int64_t hi,
                  const int32_t *R,
                  int topk, int64_t *top_t, int8_t *top_v,
                  int64_t hist_lo, int64_t hist_w, int nb, int64_t *hist,
                  int64_t *stats)
{
    const int nv = nlet + 1;            /* crib letters, then c */
    const int S = nlet + 2;             /* reduced alphabet size */
    if (nv > MAXV || n > MAXN || n < 4 || d2 > 14 || d13 > 14) return -1;

    /* all mod-2 solutions as bit masks over the variables */
    static __thread uint32_t par[MAXPAR];
    const int npar = 1 << d2;
    for (int j = 0; j < npar; j++) {
        uint32_t m = 0;
        for (int v = 0; v < nv; v++) {
            int bit = b2[v];
            for (int k = 0; k < d2; k++) if ((j >> k) & 1) bit ^= B2[k * nv + v];
            m |= (uint32_t)(bit & 1) << v;
        }
        par[j] = m;
    }

    /* starting mod-13 vector at index lo */
    int coef[16];
    int v13[MAXV];
    {
        int64_t t = lo;
        for (int k = 0; k < d13; k++) { coef[k] = (int)(t % 13); t /= 13; }
        for (int v = 0; v < nv; v++) {
            int acc = b13[v];
            for (int k = 0; k < d13; k++) acc += coef[k] * B13[k * nv + v];
            v13[v] = acc % 13;
        }
    }

    int8_t m26[101], cmul[26];
    for (int k = 0; k < 101; k++) m26[k] = (int8_t)((k - 25 + 26) % 26);
    const int S3 = S * S * S;
    int64_t n_enum = 0, n_inj = 0, n_bad = 0, max_t = INT64_MIN;
    int filled = 0, min_i = 0;
    int8_t code[MAXN + 4];
    int8_t inv[26];
    int u[MAXV];

    for (int64_t idx = lo; idx < hi; idx++) {
        /* collisions of the crib letters mod 13: at most two letters may share a residue */
        int first[13], cnt[13];
        for (int r = 0; r < 13; r++) { cnt[r] = 0; first[r] = -1; }
        int p1[8], p2[8], np = 0, dead = 0;
        for (int l = 0; l < nlet; l++) {
            int r = v13[l];
            if (cnt[r] == 0) first[r] = l;
            else if (cnt[r] == 1) { if (np < 8) { p1[np] = first[r]; p2[np] = l; } np++; }
            else { dead = 1; break; }
            cnt[r]++;
        }
        n_enum += npar;
        if (!dead && np <= 8) {
            for (int j = 0; j < npar; j++) {
                const uint32_t m = par[j];
                int ok = 1;
                for (int q = 0; q < np; q++)
                    if ((((m >> p1[q]) ^ (m >> p2[q])) & 1u) == 0u) { ok = 0; break; }
                if (!ok) continue;

                /* one-to-one solution: CRT values, inverse map, decode, direct crib check, score */
                n_inj++;
                for (int v = 0; v < nv; v++) {
                    int r = v13[v];
                    u[v] = r + 13 * ((r ^ (int)((m >> v) & 1u)) & 1);
                }
                const int c = u[nlet];
                for (int x = 0; x < 26; x++) inv[x] = (int8_t)nlet;
                for (int l = 0; l < nlet; l++) inv[u[l]] = (int8_t)l;
                int bad = 0;
                for (int k = 0; k < 26; k++) cmul[k] = (int8_t)((k * c) % 26);
                for (int p = 0; p < n; p++) {
                    if (anc[p] < 0) { code[p] = (int8_t)(nlet + 1); continue; }
                    const int x = m26[sgn[p] * u[anc[p]] + kc[p] + cmul[gc[p]] + 25];   /* argument in -25..75 */
                    code[p] = inv[x];
                    if (crib[p] >= 0 && code[p] != crib[p]) bad = 1;
                }
                if (bad) { n_bad++; continue; }
                int64_t t = 0;
                int w = ((code[0] * S + code[1]) * S + code[2]) * S + code[3];
                t += R[w];
                for (int p = 4; p < n; p++) {
                    w = (w - code[p - 4] * S3) * S + code[p];
                    t += R[w];
                }
                if (t > max_t) max_t = t;
                if (nb > 0) {
                    int64_t b = (t - hist_lo) / hist_w;
                    if (t < hist_lo) b = 0;
                    if (b >= nb) b = nb - 1;
                    hist[b]++;
                }
                if (topk > 0) {
                    if (filled < topk) {
                        top_t[filled] = t;
                        for (int v = 0; v < nv; v++) top_v[filled * nv + v] = (int8_t)u[v];
                        filled++;
                        if (filled == topk) {
                            min_i = 0;
                            for (int q = 1; q < topk; q++) if (top_t[q] < top_t[min_i]) min_i = q;
                        }
                    } else if (t > top_t[min_i]) {
                        top_t[min_i] = t;
                        for (int v = 0; v < nv; v++) top_v[min_i * nv + v] = (int8_t)u[v];
                        min_i = 0;
                        for (int q = 1; q < topk; q++) if (top_t[q] < top_t[min_i]) min_i = q;
                    }
                }
            }
        }
        /* odometer step: adding basis_k thirteen times is the identity mod 13, so a wrap needs no correction */
        for (int k = 0; k < d13; k++) {
            for (int v = 0; v < nv; v++) { int a = v13[v] + B13[k * nv + v]; v13[v] = a >= 13 ? a - 13 : a; }
            if (++coef[k] < 13) break;
            coef[k] = 0;
        }
    }
    stats[0] = n_enum; stats[1] = n_inj; stats[2] = n_bad; stats[3] = max_t;
    return filled;
}
