"""Combine explicitly supplied comparison series for offline manual review."""
import argparse
from datetime import datetime, timezone
import json
import re
from pathlib import Path

from confirmation import evaluate
from inventory_diff import read_bounded_file
from private_file import write_private_new

MAX_SERIES = 10
MAX_COMPARISONS = 20
MAX_REPORT_BYTES = 65536


def combine(series, minimum_gap_seconds, max_age_seconds, now):
    if not isinstance(series, list) or not 1 <= len(series) <= MAX_SERIES:
        raise ValueError('expected one to ten explicitly supplied series')
    comparisons = []
    contexts = []
    for entry in series:
        if (not isinstance(entry, dict) or 'control_series' in entry or 'control_review' in entry
                or entry.get('network_changes') is not False
                or entry.get('automatically_approved') is not False
                or 'error_type' not in entry or entry.get('error_type') is not None
                or not isinstance(entry.get('review'), dict)
                or not isinstance(entry.get('comparisons'), list)
                or not 1 <= len(entry['comparisons']) <= MAX_COMPARISONS):
            raise ValueError('series is incomplete or invalid')
        review = entry['review']
        context = entry.get('context_label')
        if context is not None and (not isinstance(context, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,32}', context)):
            raise ValueError('invalid network context label')
        contexts.append(context)
        if (review.get('network_changes') is not False
                or review.get('automatically_approved') is not False
                or review.get('blocking_confirmed') is not False
                or review.get('target_route_verified', False) is not False
                or review.get('service_content_verified', False) is not False
                or review.get('same_network_verified', False) is not False
                or review.get('first_is_direct_verified', False) is not False):
            raise ValueError('invalid series safety metadata')
        comparisons.extend(entry['comparisons'])
    if len(series) > 1 and (any(context is None for context in contexts) or len(set(contexts)) != 1):
        raise ValueError('multiple series require the same explicit network context label')
    if len(comparisons) > MAX_COMPARISONS:
        raise ValueError('too many comparisons')
    review = evaluate(comparisons, minimum_gap_seconds, now, max_age_seconds)
    result = {'review': review, 'comparisons': comparisons, 'error_type': None,
              'context_label': contexts[0],
              'network_changes': False, 'automatically_approved': False,
              'note': ('Only explicitly supplied local histories were considered; omitted observations, '
                       'their authenticity, target route and full service health are not verified. '
                       'No network access or route changes occurred.')}
    if len((json.dumps(result, ensure_ascii=False, indent=2) + '\n').encode('utf-8')) > MAX_REPORT_BYTES:
        raise ValueError('combined history exceeds report size limit')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('series', nargs='+', type=Path)
    parser.add_argument('--gap-seconds', type=int, required=True)
    parser.add_argument('--max-age-seconds', type=int, required=True)
    parser.add_argument('--out', type=Path, help='optional new local report, never overwritten')
    args = parser.parse_args()
    try:
        if len(args.series) > MAX_SERIES:
            raise ValueError('too many series')
        payloads = [read_bounded_file(path, 65536, require_stable=True) for path in args.series]
        if sum(map(len, payloads)) > 512 * 1024:
            raise ValueError('series files exceed total size limit')
        entries = [json.loads(payload.decode('utf-8-sig')) for payload in payloads]
        result = combine(entries, args.gap_seconds, args.max_age_seconds, datetime.now(timezone.utc).isoformat())
        output = json.dumps(result, ensure_ascii=False, indent=2) + '\n'
        if args.out is None:
            print(output, end='')
        else:
            write_private_new(args.out, output)
            print('Local history saved; no network or routing settings changed.')
    except (OSError, UnicodeError, ValueError, TypeError, OverflowError) as exc:
        parser.exit(1, 'Confirmation history failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    main()
