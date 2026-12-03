"""Family versions of the reduced-alphabet language test (max over all class assignments consistent with the cribs).

T_M  primal structural (model M, key parity = position parity): symbol f(P_i) = par(C_i + i) is FIXED by the
     ciphertext; the unknown is which plaintext letters have a parity defect (p1, balanced even/odd): 1709 maps.
T_D  dual structural (model D): plaintext letter PARITY is predicted, par(P_i) = [C_i in c1] + par(C_i) + par(i);
     the unknown is the cipher-letter defect set c1 (balanced): 924 sets.  LM = letter parity of English.
T_H2 both structural (non-Quagmire, class preserving): 4-cell symbol; p1 x c1 with equal size: 415,674 pairs.
Statistic: max over assignments of log2-likelihood of the 73 non-crib symbols.  Null: same max on ciphertexts
whose 73 non-crib letters are shuffled.  English reference: held-out windows under the TRUE map (a lower bound
on the planted max statistic)."""
import sys, time, itertools
from multiprocessing import Pool
import numpy as np
from cellm import *

EVP, ODP = "GMQUWY", "DFJPVXZ"; EVC, ODC = "ACEIOUW", "BDHJX"
def p1_sets():
    return [("ABCHKR" + "".join(e) + "".join(o)) for b in range(3, 9) for e in itertools.combinations(EVP, b - 3) for o in itertools.combinations(ODP, b - 3)]
def c1_sets():
    return [("KLMNP" + "".join(e) + "".join(o)) for b in range(3, 9) for e in itertools.combinations(EVC, b - 2) for o in itertools.combinations(ODC, b - 3)]
PS, CS = p1_sets(), c1_sets()
NN = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
rng = np.random.default_rng(11)
tr, te = corpus()
SH = shuffles(NN, rng); W = windows(te, 4000, rng)
K4M = ((PAR[CTN] + IPAR) % 2)[None, :]; NULM = (PAR[SH] + IPAR[None, :]) % 2
C1IND = np.array([ind(c) for c in CS])                                  # (924, 26)
def cells_all(ctn):                                                     # (B,97) -> (924, B, 97)
    g = C1IND[:, ctn]; par = (g + PAR[ctn][None] + IPAR[None, None, :]) % 2
    return 2 * g + par
K4C = cells_all(CTN[None, :])[:, 0, :]                                  # (924, 97)
BSIZE_C = np.array([len(c) for c in CS]); BSIZE_P = np.array([len(p) for p in PS])

def work_M(p1):
    fm = (PAR + ind(p1)) % 2; lm = NGram([fm[x] for x in tr], 2, 8)
    return lm.score(K4M)[0], lm.score(NULM), lm.score(fm[W])

def work_H2(p1):
    cm = plain_cells(ind(p1)); lm = NGram([cm[x] for x in tr], 4, 6)
    sel = np.nonzero(BSIZE_C == len(p1))[0]
    k4 = lm.score(K4C[sel])                                             # (n_sel,)
    nul = np.full(NN, -1e9)
    for s0 in range(0, NN, 100):
        blk = cells_all(SH[s0:s0 + 100])[sel]                           # (n_sel, 100, 97)
        sc = lm.score(blk.reshape(-1, 97)).reshape(len(sel), -1)
        nul[s0:s0 + 100] = sc.max(axis=0)
    return int(sel[k4.argmax()]), float(k4.max()), nul, lm.score(cm[W])

if __name__ == "__main__":
    t0 = time.perf_counter()
    print(f"p1 maps {len(PS)}, c1 sets {len(CS)}, pairs {sum(int((BSIZE_C == len(p)).sum()) for p in PS)}, null shuffles {NN}", flush=True)
    # ---- T_D
    lmD = NGram([PAR[x] for x in tr], 2, 8)
    k4D = lmD.score(K4C % 2); nulD = np.full(NN, -1e9)
    for s0 in range(0, NN, 100):
        sc = lmD.score((cells_all(SH[s0:s0 + 100]) % 2).reshape(-1, 97)).reshape(len(CS), -1); nulD[s0:s0 + 100] = sc.max(axis=0)
    engD = lmD.score(PAR[W]); bD = int(k4D.argmax())
    print(f"T_D: K4 max {k4D.max():.2f} at c1={CS[bD]} | null max mean {nulD.mean():.2f} sd {nulD.std():.2f} p(null>=K4) {(nulD >= k4D.max()).mean():.4f}"
          f" | English(true map) mean {engD.mean():.2f} sd {engD.std():.2f}; P(English<=K4max) {(engD <= k4D.max()).mean():.4f}; power bound @null95 {(engD > np.quantile(nulD, 0.95)).mean():.2f}  ({time.perf_counter()-t0:.0f}s)", flush=True)
    top = np.argsort(-k4D)[:8]; print("     top c1:", [(CS[t], round(float(k4D[t]), 2)) for t in top], flush=True)
    # ---- T_M
    with Pool(8) as pool: res = pool.map(work_M, PS, chunksize=8)
    k4M = np.array([r[0] for r in res]); nulM = np.max(np.array([r[1] for r in res]), axis=0); engM = np.array([r[2] for r in res])
    bM = int(k4M.argmax()); engtrue = engM[rng.integers(0, len(PS), size=W.shape[0]), np.arange(W.shape[0])]
    print(f"T_M: K4 max {k4M.max():.2f} at p1={PS[bM]} | null max mean {nulM.mean():.2f} sd {nulM.std():.2f} p(null>=K4) {(nulM >= k4M.max()).mean():.4f}"
          f" | English(true map) mean {engtrue.mean():.2f} sd {engtrue.std():.2f}; P(English<=K4max) {(engtrue <= k4M.max()).mean():.4f}; power bound @null95 {(engtrue > np.quantile(nulM, 0.95)).mean():.2f}  ({time.perf_counter()-t0:.0f}s)", flush=True)
    top = np.argsort(-k4M)[:8]; print("     top p1:", [(PS[t], round(float(k4M[t]), 2)) for t in top], flush=True)
    # ---- T_H2
    with Pool(8) as pool: res = pool.map(work_H2, PS, chunksize=4)
    k4H = np.array([r[1] for r in res]); nulH = np.max(np.array([r[2] for r in res]), axis=0); bH = int(k4H.argmax())
    engH = np.array([r[3] for r in res]); engtrueH = engH[rng.integers(0, len(PS), size=W.shape[0]), np.arange(W.shape[0])]
    print(f"T_H2: K4 max {k4H.max():.2f} at p1={PS[bH]} c1={CS[res[bH][0]]} | null max mean {nulH.mean():.2f} sd {nulH.std():.2f} p(null>=K4) {(nulH >= k4H.max()).mean():.4f}"
          f" | English(true map) mean {engtrueH.mean():.2f} sd {engtrueH.std():.2f}; P(English<=K4max) {(engtrueH <= k4H.max()).mean():.4f}; power bound @null95 {(engtrueH > np.quantile(nulH, 0.95)).mean():.2f}  ({time.perf_counter()-t0:.0f}s)", flush=True)
    top = np.argsort(-k4H)[:8]; print("     top pairs:", [(PS[t], CS[res[t][0]], round(float(k4H[t]), 2)) for t in top], flush=True)
    np.savez("q11_family_tests.npz", k4D=k4D, nulD=nulD, k4M=k4M, nulM=nulM, k4H=k4H, nulH=nulH)
