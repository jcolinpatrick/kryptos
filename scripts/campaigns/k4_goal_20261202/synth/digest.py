"""digest.py - print a compact digest of results.json (no computation, just formatting)."""
import json
import sys
from pathlib import Path

p = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent / "results.json"
d = json.load(open(p))
t = d["totals"]
if d["id"] == "synth-slope":
    print(f"SLOPE CLOSURE  status {d['status_run']}  wall {d['wall_seconds']} s  candidates {t['candidate_expressions']:.4e}  "
          f"distinct functions {t['distinct_functions']:.4e} x 26 slopes  signatures ~{t['distinct_difference_signatures_est']:.4e}  event overflow {t['event_overflow']}")
    print("\nfamily   kind   best  full-survivors  count>=6 / >=7 / >=8 / >=9 / >=10   best by slope 0..25")
    for k, f in d["families"].items():
        c = f["count_ge_k"]
        print(f"{k:8s} {f['kind']:6s} {f['best_n_match']:3d}   {f['full_survivors']:6d}        {c['6']:9d} / {c['7']:8d} / {c['8']:6d} / {c['9']:4d} / {c['10']:3d}   {f['best_by_slope']}")
    r = d["real"]
    print(f"\nREAL family: best {r['best_n_match']}/11; survivors {len(r['survivors'])}; pfree survivors at slope 0: {r['pfree_survivors_slope0']}")
    for x in r["top_near_misses"][:30]:
        print(f"   {x['n_match']}/11  {x['expr'][:60]:60s} slope {x['slope']:2d}  verified={x['verified']} direct={x.get('direct_n_match_on_real_pairs')}  (x{x['n_expressions']})")
    for s_ in r["survivors"]:
        print("   SURVIVOR", s_)
    for c in r.get("survivor_completions", []):
        print("   COMPLETION", json.dumps(c)[:600])
    pl = d["planted"]
    print(f"\nPLANTED: {pl['recovered']}/{pl['n']} recovered exactly (or as negation); {pl['recovered_any_11']}/{pl['n']} with any 11/11")
    for x in pl["detail"]:
        print(f"   w{x['world']:3d} {x['stage']:4s} form {x['form']:+d} exact={str(x['recovered_exact']):5s} neg={str(x['recovered_as_negation']):5s} n11={x['n_candidates_at_11']:8d}  {x['planted'][:70]}")
    for kind in ("null", "pnull", "snull"):
        print(kind, d[kind])
    sys.exit(0)
print(f"status {d['status_run']}  wall {d['wall_seconds']} s  workers {d['env']['workers']}  batch {d['env']['batch_size']}  affinity {d['env']['affinity']}")
print(f"candidates {t['candidate_expressions']:.4e}  distinct functions {t['distinct_functions']:.4e} (table check {t['table_occupied_check']})"
      f"  distinct signatures ~{t['distinct_difference_signatures_est']:.4e}  expected chance survivors/world {t['expected_chance_survivors_per_world']:.2e}")
print(f"skipped by rule R2 {t['skipped_rule_R2']}  event overflow {t['event_overflow']}")
print("\nstage  kind   candidates      new distinct   sig~        sec   M/s  real_best  null/pnull/snull mean best  complete")
for s in d["stages"]:
    print(f"{s['name']:5s} {s['kind']:6s} {s['n_cand']:13d} {s['n_new']:13d} {16*s['n_signew']:11d} {s['seconds']:7.1f} "
          f"{s['n_cand']/max(s['seconds'],1e-9)/1e6:5.2f}  {s['real_best']:3d}      "
          f"{s['null_best_mean']:.2f}/{s['pnull_best_mean']:.2f}/{s['snull_best_mean']:.2f}   {s['complete']}")
r = d["real"]
print("\nREAL cribs: best n_match", r["best_n_match"], " hist(>=5):", r["hist_n_match_ge5"], " pfree survivors:", len(r["pfree_survivors"]))
for x in r["top_near_misses"][:40]:
    print(f"   {x['n_match']}/11  {x['expr'][:70]:70s} stage {x['stage']:4s} verified={x['verified']} pfree={x.get('pfree_n_match')} "
          f"fails {','.join(x.get('failed_pairs', []))}  (x{x['n_expressions']})")
for s in r["pfree_survivors"]:
    print("   SURVIVOR", s)
for c in r.get("survivor_completions", []):
    print("   COMPLETION", json.dumps(c)[:600])
pl = d["planted"]
print(f"\nPLANTED: {pl['recovered']}/{pl['n']} recovered exactly (vector hash, or its negation); {pl['recovered_any_11']}/{pl['n']} worlds with any 11/11")
for x in pl["detail"]:
    print(f"   w{x['world']:2d} {x['stage']:4s} form {x['form']:+d} exact={str(x['recovered_exact']):5s} neg={str(x['recovered_as_negation']):5s} "
          f"n11={x['n_candidates_at_11']:8d}  {x['planted'][:58]:58s} -> {x.get('example_recovered', '')[:40]}")
for kind in ("null", "pnull", "snull"):
    n = d[kind]
    print(f"\n{kind.upper()} ({n['worlds']} worlds): best n_match distribution {n['best_n_match_distribution']}; worlds with a full survivor "
          f"{n['worlds_with_full_survivor']}; worlds with best >= real best {n['worlds_best_ge_real_best']}; p = {n['p_value_best_ge_real']:.3f}")
    print("   count of candidates at n_match >= k   (real | null median | null max | frac of null worlds >= real)")
    for k in ("6", "7", "8", "9", "10", "11"):
        c = n["count_ge_k"][k]
        print(f"     k={k:2s}  {c['real']:9d} | {c['null_median']:10.1f} | {c['null_max']:9d} | {c['frac_null_worlds_ge_real']:.3f}")
    for e in n["examples_best_ge9"][:6]:
        print("   example", e)
