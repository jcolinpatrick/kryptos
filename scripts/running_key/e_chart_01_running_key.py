#!/usr/bin/env python3
"""Compatibility entry point for the complete, explicit-input chart search.

The former heuristic search selected offsets before reversing transposition
and contained altered source texts. Its outputs cannot establish complete
composite coverage. The original script is preserved with the repair audit at
analysis_runs/composite_running_key_repair_20260918/legacy_e_chart_01_running_key.py.
It is also available at this path in the parent revision of the repair commit.

Usage:
    python3 scripts/running_key/e_chart_01_running_key.py --input request.json --output new_result.json

The new entry point requires an explicit finite input universe and refuses to
replace existing results. Importing this module does not run a target search.
"""
if __package__:
    from .e_chart_01_complete import main
else:
    from e_chart_01_complete import main


if __name__ == '__main__':
    main()
