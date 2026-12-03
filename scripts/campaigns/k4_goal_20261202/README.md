# K4 goal session 2026-12-02/03: test scripts

Copies of the session's exact co-linear key-family tests. Write-up and results:
`docs/campaigns/k4_goal_session_2026_12_02.md`. The scripts still use the original run folder
(`/data/kryptos/analysis_runs/k4_goal_20261202`, local-only) as `HERE` for helper imports and output files,
so run them from there or edit `HERE`. Key entry points: `targets.py` / `pfree.py` (exact key-difference filters),
`q12_kwalpha_runkey.py`, `q13_q4_mitm.py` (meet-in-the-middle over keyword alphabets), `q14_clock.py`,
`synth/` (formula search; needs `kern.c` compiled). Every script has a planted mode and a null mode.
