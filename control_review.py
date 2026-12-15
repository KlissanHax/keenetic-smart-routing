"""Check an offline target series against contemporaneous independent control probes."""
import argparse
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path

from confirmation import evaluate, _time
from domain_policy import gaming_platform_scope, shared_platform_scope
from inventory_diff import read_bounded_file
from manual_apply import unique_fields


def assess(target, controls, now):
    if not isinstance(controls, list) or not 1 <= len(controls) <= 2:
        raise ValueError('supply one or two controls')
    context = None
    reviews = []
    networks = set()
    domains = set()
    for series in [target, *controls]:
        if (not isinstance(series, dict) or series.get('network_changes') is not False
                or series.get('automatically_approved') is not False or series.get('error_type') is not None
                or not series.get('context_label')):
            raise ValueError('incomplete or unlabeled series')
        label = series['context_label']
        if not isinstance(label, str) or len(label) > 32 or (context is not None and label != context):
            raise ValueError('different contexts')
        context = label
        report = evaluate(series.get('comparisons'), 300, now, 86400)
        if reviews and any(report[k] != reviews[0][k] for k in ('first_interface', 'second_interface')):
            raise ValueError('different interface pairs')
        network = ipaddress.ip_network(report['target_address'] + '/24', strict=False)
        suffix = '.'.join(report['domain'].split('.')[-2:])
        if network in networks or suffix in domains:
            raise ValueError('choose distinct control domains and networks')
        networks.add(network)
        domains.add(suffix)
        reviews.append(report)

    primary = reviews[0]
    def outcome(state):
        return dict(state=state, domain=primary['domain'], persistence_hint=primary['persistence_hint'],
                    references=[{'domain': r['domain'], 'evidence': r['evidence']} for r in reviews[1:]],
                    control_count=len(controls), blocking_confirmed=False, automatically_approved=False,
                    network_changes=False, target_route_verified=False)
    if primary['state'] == 'first_interface_root_responded_latest':
        return outcome('first_interface_responded')
    if primary['persistence_hint'] not in ('persistent_http_denial', 'persistent_transport_failure'):
        return outcome('insufficient_target_evidence')
    moments = [_time(row['started_at']) for row in primary['evidence'][-3:]]
    missing = False
    for report in reviews[1:]:
        seen = set()
        for row in report['evidence']:
            instant = _time(row['started_at'])
            if instant > _time(now):
                return outcome('invalid_control_time')
            if (instant - moments[0]).total_seconds() < -120:
                continue
            if (row['first_outcome'] != 'root_2xx' or row['egress_distinct'] is not True
                    or not row['second_statuses'] or any(not 200 <= s < 300 for s in row['second_statuses'])):
                return outcome('control_unhealthy')
            for index, moment in enumerate(moments):
                if abs((instant - moment).total_seconds()) <= 120:
                    seen.add(index)
        missing |= len(seen) != 3
    if missing:
        return outcome('missing_paired_controls')
    if gaming_platform_scope(primary['domain']) or shared_platform_scope(primary['domain']):
        return outcome('sensitive_scope_review')
    if primary['persistence_hint'] == 'persistent_http_denial':
        return outcome('http_policy_review')
    return outcome('transport_review')


def recovery_context(series, now):
    """Recompute evidence for a manual recovery review. Never grant write authority."""
    reference = series.get('control_series')
    if not isinstance(reference, dict) or series.get('purpose') != 'recovery':
        raise ValueError('expected paired recovery measurements')
    result = assess(series, [reference], now)
    result.update(state='recovery_incomplete', automatic_removal_allowed=False,
                  service_content_verified=False)
    for data in (series, reference):
        if 'error_type' not in data or len(data['comparisons']) != 3:
            return result
        previous = None
        for sample in data['comparisons']:
            stamp = _time(sample['started_at'])
            if (not 0 <= (_time(now) - stamp).total_seconds() <= 3600 or
                    previous and (stamp - previous).total_seconds() < 300):
                result['state'] = 'recovery_timing_invalid'
                return result
            previous = stamp
            if not healthy_pair(sample):
                result['state'] = 'recovery_inconclusive'
                return result
    for target, control in zip(series['comparisons'], reference['comparisons']):
        if not 0 <= (_time(control['started_at']) - _time(target['started_at'])).total_seconds() <= 120:
            result['state'] = 'recovery_timing_invalid'
            return result
    domain = result['domain']
    result['state'] = ('sensitive_scope_review' if gaming_platform_scope(domain) or shared_platform_scope(domain)
                       else 'recovery_manual_review')
    return result


def healthy_pair(sample):
    from confirmation import _statuses
    if sample.get('egress_distinct') is not True:
        return False
    for path in sample['observations']:
        codes = _statuses(path)
        if not codes or any(not 200 <= code < 300 for code in codes):
            return False
    return True


def paired_context(series, now):
    """Rebuild the control summary without trusting stored verdicts."""
    if 'control_series' not in series and 'control_review' not in series:
        return {}
    ref = series.get('control_series')
    if not isinstance(ref, dict):
        raise ValueError('missing reference series')
    if ref.get('comparisons') == []:
        if series.get('purpose') == 'recovery':
            return {'control_state': 'recovery_incomplete', 'references': []}
        return {'control_state': 'missing_paired_controls', 'references': []}
    assessment = (recovery_context(series, now) if series.get('purpose') == 'recovery'
                  else assess(series, [ref], now))
    return {'control_state': assessment['state'], 'references': assessment['references']}


class DeferredCandidate(ValueError):
    """Fixed reason code for a declined preview, with no report contents."""


def review_candidate(series, domain, context, first, second, now):
    """Conservative eligibility for a manual preview. Never issue write authority."""
    if (not isinstance(series, dict) or series.get('purpose') == 'recovery' or series.get('context_label') != context
            or not isinstance(series.get('control_series'), dict)):
        raise DeferredCandidate('context')
    reference = series['control_series']
    for data in (series, reference):
        if (not isinstance(data.get('comparisons'), list) or len(data['comparisons']) != 3
                or 'error_type' not in data or data['error_type'] is not None):
            raise DeferredCandidate('incomplete')
    result = assess(series, [reference], now)
    if result['domain'] != domain:
        raise DeferredCandidate('domain')
    deadlines = []
    for data in (series, reference):
        report = evaluate(data['comparisons'], 300, now, 3600)
        if (report['first_interface'], report['second_interface']) != (first, second):
            raise DeferredCandidate('interfaces')
        times = [_time(item['started_at']) for item in report['evidence']]
        if (not 0 <= (_time(now) - times[-1]).total_seconds() <= 600
                or (_time(now) - times[0]).total_seconds() > 3600
                or any(b <= a for a, b in zip(times, times[1:]))):
            raise DeferredCandidate('expired')
        deadlines.extend((times[0] + timedelta(hours=1), times[-1] + timedelta(minutes=10)))
        if any(row['egress_distinct'] is not True for row in report['evidence']):
            raise DeferredCandidate('exits')
    if result['state'] != 'transport_review':
        raise DeferredCandidate(result['state'])
    result['evidence_deadline_utc'] = min(deadlines).astimezone(timezone.utc).isoformat(timespec='seconds')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', type=Path)
    parser.add_argument('controls', nargs='+', type=Path)
    args = parser.parse_args()
    if len(args.controls) > 2:
        parser.error('at most two controls')
    def load(path):
        raw = read_bounded_file(path, 512 * 1024, require_stable=True)
        return json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_fields)
    try:
        result = assess(load(args.target), [load(p) for p in args.controls], datetime.now(timezone.utc).isoformat())
    except (ValueError, TypeError, OSError, OverflowError, RecursionError):
        parser.error('invalid or incompatible series')
    print(json.dumps(result, ensure_ascii=True))


if __name__ == '__main__':
    main()
