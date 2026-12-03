"""H3 (minimal classes) reduced-alphabet language test + the two one-sided tests at the minimal sets."""
import sys, time
import numpy as np
from cellm import *
rng = np.random.default_rng(10); t0 = time.perf_counter()
tr, te = corpus(); print("train letters", sum(len(x) for x in tr), "held-out", sum(len(x) for x in te), flush=True)
P1 = ind("ABCHKR"); C1 = ind("KLMNOP")
def report(name, lm, k4seq, nullseq, engseq):
    s = lm.score(k4seq[None, :])[0]; n = lm.score(nullseq); e = lm.score(engseq)
    print(f"{name:34s} K4 {s:8.2f} | null mean {n.mean():8.2f} sd {n.std():5.2f} z {(s-n.mean())/n.std():+5.2f} p(null>=K4) {(n >= s).mean():.4f}"
          f" | English mean {e.mean():8.2f} sd {e.std():5.2f}  P(English<=K4) {(e <= s).mean():.4f} | power@null95 {(e > np.quantile(n, 0.95)).mean():.2f} @null99.9 {(e > np.quantile(n, 0.999)).mean():.2f}", flush=True)
W = windows(te, 20000, rng); SH = shuffles(20000, rng)
for order in (3, 4, 5, 6, 7, 8):
    cm = plain_cells(P1); lm = NGram([cm[x] for x in tr], 4, order)
    report(f"H3 4-cell order {order}", lm, k4_cells(CTN[None, :], C1)[0], k4_cells(SH, C1), cm[W])
for order in (4, 6, 8, 10, 12):
    lm = NGram([PAR[x] for x in tr], 2, order)                 # dual-structural: plaintext parity predicted
    report(f"D-side parity (c1=KLMNOP) order {order}", lm, k4_cells(CTN[None, :], C1)[0] % 2, k4_cells(SH, C1) % 2, PAR[W])
for order in (4, 6, 8, 10, 12):
    fm = (PAR + P1) % 2; lm = NGram([fm[x] for x in tr], 2, order)   # primal-structural: f(P) = par(C+i)
    k4 = (PAR[CTN] + IPAR) % 2; nul = (PAR[SH] + IPAR[None, :]) % 2
    report(f"M-side class (p1=ABCHKR) order {order}", lm, k4, nul, fm[W])
print(f"elapsed {time.perf_counter()-t0:.1f}s")
