#!/usr/bin/env python3
"""Complete finite running-key/columnar crib constraint search.

No implicit K4 inputs, heuristic preselection, Bean gate, or English scoring.
All candidates satisfy every supplied crib after undoing the full composition.
Physical columns are read top-to-bottom in column_order; omitted tail cells
remain absent. Exact crib contradictions prune branches, never partial scores.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import time

AZ = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
KA = 'KRYPTOSABCDEFGHIJLMNQUVWXZ'
VARIANTS = ('vig', 'beau', 'variant_beau')
ORDERS = ('transpose_outer', 'substitution_outer')


def encrypt_letter(p: int, k: int, variant: str) -> int:
    if variant == 'vig':
        return (p + k) % 26
    if variant == 'beau':
        return (k - p) % 26
    if variant == 'variant_beau':
        return (p - k) % 26
    raise ValueError('Unknown variant')


def decrypt_letter(c: int, k: int, variant: str) -> int:
    if variant == 'vig':
        return (c - k) % 26
    if variant == 'beau':
        return (k - c) % 26
    if variant == 'variant_beau':
        return (c + k) % 26
    raise ValueError('Unknown variant')


def _text(value, label):
    if not isinstance(value, str) or not value or any(c not in AZ for c in value):
        raise ValueError(f'{label} must be a nonempty uppercase A-Z string')


def source_streams(sources: dict[str, str], n: int) -> list[dict]:
    """Deduplicate actual key bytes, retaining all source/offset aliases."""
    if not isinstance(sources, dict) or not sources:
        raise ValueError('sources must be a nonempty mapping')
    if type(n) is not int or n < 1:
        raise ValueError('n must be positive')
    streams = {}
    for name, source in sorted(sources.items()):
        if not isinstance(name, str) or not name:
            raise ValueError('source names must be nonempty strings')
        _text(source, f'source {name}')
        if len(source) < n:
            count = len(source)
            material = source * ((n + len(source) - 2) // len(source) + 2)
        else:
            count = len(source) - n + 1
            material = source
        for offset in range(count):
            key = material[offset:offset + n]
            streams.setdefault(key, []).append({'source': name, 'offset': offset})
    return [{'key': key, 'bindings': bindings} for key, bindings in sorted(streams.items())]


class _Limit(Exception):
    pass


def search(ciphertext: str, cribs: dict[int, str], sources: dict[str, str],
           width: int = 8, alphabets: dict[str, str] | None = None,
           variants=VARIANTS, orders=ORDERS, timeout_seconds: float = 60.0,
           max_candidates: int = 100000) -> dict:
    _text(ciphertext, 'ciphertext')
    n = len(ciphertext)
    if type(width) is not int or not 1 <= width <= n:
        raise ValueError('width must be an integer between 1 and message length')
    if not isinstance(cribs, dict) or not cribs:
        raise ValueError('cribs must be a nonempty position-to-letter mapping')
    for pos, letter in cribs.items():
        if type(pos) is not int or not 0 <= pos < n:
            raise ValueError('crib position outside message')
        if not isinstance(letter, str) or len(letter) != 1 or letter not in AZ:
            raise ValueError('crib values must be uppercase A-Z letters')
    if alphabets is None:
        alphabets = {'AZ': AZ, 'KA': KA}
    if not isinstance(alphabets, dict) or not alphabets:
        raise ValueError('alphabets must be a nonempty mapping')
    for name, alphabet in alphabets.items():
        if not isinstance(name, str) or not name or not isinstance(alphabet, str) or len(alphabet) != 26 or set(alphabet) != set(AZ):
            raise ValueError('alphabets must be named permutations of A-Z')
    for values, allowed, label in [(variants, VARIANTS, 'variants'), (orders, ORDERS, 'orders')]:
        if not isinstance(values, (list, tuple)) or not values or len(set(values)) != len(values) or any(v not in allowed for v in values):
            raise ValueError(f'invalid {label}')
    if not isinstance(timeout_seconds, (int, float)) or not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError('timeout_seconds must be finite and positive')
    if type(max_candidates) is not int or max_candidates < 1:
        raise ValueError('max_candidates must be positive')

    started = time.monotonic()
    streams = source_streams(sources, n)
    columns = [list(range(c, n, width)) for c in range(width)]
    sizes = [len(col) for col in columns]
    crib_columns = [[(i // width, i) for i in col if i in cribs] for col in columns]
    candidates = []
    counts = {'cells_started': 0, 'cells_completed': 0, 'column_placements_checked': 0,
              'column_placements_rejected': 0, 'complete_permutations_retained': 0}
    expected_cells = len(streams) * len(alphabets) * len(variants) * len(orders)
    status, reason = 'COMPLETE', None

    def check_time():
        if time.monotonic() - started >= timeout_seconds:
            raise _Limit('timeout')

    try:
        for alphabet_name, alphabet in sorted(alphabets.items()):
            index = {c: i for i, c in enumerate(alphabet)}
            ct = [index[c] for c in ciphertext]
            pt_cribs = {i: index[c] for i, c in cribs.items()}
            for stream in streams:
                key = [index[c] for c in stream['key']]
                for variant in variants:
                    for order in orders:
                        check_time()
                        counts['cells_started'] += 1
                        if order == 'transpose_outer':
                            observed = ct
                            expected = {i: encrypt_letter(p, key[i], variant) for i, p in pt_cribs.items()}
                        else:
                            observed = [decrypt_letter(c, k, variant) for c, k in zip(ct, key)]
                            expected = pt_cribs
                        constraints = [[(row, expected[i]) for row, i in col] for col in crib_columns]

                        def visit(chosen, unused, start):
                            check_time()
                            if not unused:
                                restored = [0] * n
                                cursor = 0
                                for col in chosen:
                                    for pos in columns[col]:
                                        restored[pos] = observed[cursor]
                                        cursor += 1
                                if order == 'transpose_outer':
                                    restored = [decrypt_letter(c, k, variant) for c, k in zip(restored, key)]
                                plaintext = ''.join(alphabet[c] for c in restored)
                                if any(plaintext[i] != p for i, p in cribs.items()):
                                    raise AssertionError('Internal constraint/reconstruction disagreement')
                                if len(candidates) >= max_candidates:
                                    raise _Limit('candidate_limit')
                                candidates.append({'plaintext': plaintext, 'alphabet': alphabet_name,
                                    'variant': variant, 'order': order, 'key': stream['key'],
                                    'bindings': stream['bindings'], 'column_order': list(chosen)})
                                counts['complete_permutations_retained'] += 1
                                return
                            for col in unused:
                                counts['column_placements_checked'] += 1
                                if any(observed[start + row] != value for row, value in constraints[col]):
                                    counts['column_placements_rejected'] += 1
                                    continue
                                visit(chosen + [col], [c for c in unused if c != col], start + sizes[col])

                        visit([], list(range(width)), 0)
                        counts['cells_completed'] += 1
    except _Limit as exc:
        status, reason = 'INCONCLUSIVE', str(exc)
    if status == 'COMPLETE' and counts['cells_completed'] != expected_cells:
        raise AssertionError('Incomplete cell accounting')
    return {'status': status, 'limit_reason': reason, 'candidates': candidates,
            'stream_count': len(streams),
            'represented_bindings': sum(len(s['bindings']) for s in streams),
            'expected_cells': expected_cells,
            'permutations_per_cell': math.factorial(width),
            'declared_parameter_bindings': expected_cells * math.factorial(width),
            'counts': counts, 'elapsed_seconds': time.monotonic() - started,
            'scope': 'Exact supplied cribs; supplied source windows; specified alphabets, variants, layer orders and columnar width. Parameter bindings are not claimed to be distinct transformations.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True, help='JSON with ciphertext, cribs, sources and optional search parameters')
    parser.add_argument('--output', type=Path, required=True, help='New result JSON; refuses overwrite')
    args = parser.parse_args()
    if args.output.exists():
        parser.error('output already exists')
    engine_bytes = Path(__file__).read_bytes()
    raw = args.input.read_bytes()
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f'duplicate JSON key: {key}')
            result[key] = value
        return result
    request = json.loads(raw, object_pairs_hook=unique_object)
    # JSON keys are strings; reject noncanonical positions rather than silently aliasing.
    parsed_cribs = {}
    for pos, value in request['cribs'].items():
        if not isinstance(pos, str) or not pos.isdecimal() or str(int(pos)) != pos:
            parser.error('crib positions must be canonical nonnegative decimal keys')
        parsed_cribs[int(pos)] = value
    request['cribs'] = parsed_cribs
    result = search(**request)
    if Path(__file__).read_bytes() != engine_bytes:
        raise RuntimeError('engine changed during execution; refusing provenance claim')
    result['input_sha256'] = hashlib.sha256(raw).hexdigest()
    result['engine_sha256'] = hashlib.sha256(engine_bytes).hexdigest()
    with args.output.open('x') as handle:
        json.dump(result, handle, indent=2)
        handle.write('\n')
    print(json.dumps({k: result[k] for k in ('status', 'stream_count', 'expected_cells', 'counts', 'elapsed_seconds')}))


if __name__ == '__main__':
    main()
