"""Small synthetic offline check, usable even if Python lacks unittest."""
import sys
if __name__ == '__main__':
    sys.dont_write_bytecode = True

import json
import struct


def maintenance_checks():
    """Exercise serial stop, resume and path loss with a virtual clock."""
    from datetime import datetime, timedelta, timezone
    import maintenance_scan as scan
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    ticks = [0]
    calls = []
    def now():
        return base + timedelta(seconds=ticks[0])

    def probe(name, first, second, *, timeout_seconds):
        calls.append((name, ticks[0]))
        return dict(domain=name, started_at=now().isoformat(), target_address='1.1.1.1',
                    automatic_route_change=False, egress_distinct=True,
                    observations=[dict(interface=i, egress_stable=True, attempts=[dict(http_status=200)])
                                  for i in (first, second)])

    def lost(*args, **kwargs):
        return dict(probe(*args, **kwargs), egress_distinct=False)

    snapshot = dict(network_changes=False, created_at=now().isoformat(), groups=[
        dict(name='demo', entries=['a.example', 'b.example', 'example.ru'], excluded_entries=[], routes=[])])
    plan = scan.prepare(snapshot, 'demo')
    timing = dict(clock=lambda: ticks[0], sleep=lambda dt: ticks.__setitem__(0, ticks[0] + dt), utcnow=now)
    previous = scan.validate_interfaces
    try:
        scan.validate_interfaces = lambda *_: None
        paused = scan.run(plan, 'wan', 'vpn', probe=probe, stop_requested=lambda: len(calls) == 1, **timing)
        plan, saved = scan.resume_plan(snapshot, 'demo', json.loads(json.dumps(paused)), now())
        complete = scan.run(plan, 'wan', 'vpn', probe=probe, resumed=saved, **timing)
        progress = scan.sequence_progress(snapshot, ['demo'], [complete], now())
        recovered = (paused['reason'] == 'interrupted' and progress['sequence_state'] == 'reports_complete'
                     and calls == [('a.example', 0), ('b.example', 2), ('a.example', 300),
                                   ('b.example', 302), ('a.example', 600), ('b.example', 602)]
                     and complete['automatic_removal_allowed'] is False)
        calls.clear()
        failed = scan.run(plan, 'wan', 'vpn', probe=lost, **timing)
        progress = scan.sequence_progress(snapshot, ['demo'], [failed], now())
        from audit_schedule import Schedule
        from audit_queue import plan_job
        from control_review import recovery_context
        schedule = Schedule('daily', '00:00')
        job = plan_job(snapshot, ['demo'], 'wan', 'vpn', schedule, False, now())
        common = dict(context_label='home', network_changes=False, automatically_approved=False, error_type=None)
        reference = dict(common, comparisons=[dict(sample, domain='check.test', target_address='8.8.8.8')
                                              for sample in complete['results'][1]['comparisons']])
        series = dict(common, comparisons=complete['results'][0]['comparisons'], purpose='recovery',
                      control_series=reference)
        verdict = recovery_context(series, now().isoformat())
        reference['comparisons'].pop()
        from dashboard import schedule_preview, review_outcome
        config = json.loads(schedule_preview('frequency=monthly&monthday=31', base, download=True))
        calendar = Schedule(**config['schedule'])
        next_month = calendar.next_after(calendar.next_after(base))
        return {'serial_pause_resume': recovered,
                'calendar_short_month': next_month.date().isoformat() == '2026-02-28',
                'manual_ignores_next_date': plan_job(snapshot, ['demo'], 'wan', 'vpn', schedule, True,
                                                     now())['next_planned_local'] is None,
                'interrupted_review_deferred': (review_outcome('interrupted',
                                                'repeated_root_responses_review_manually') == 'unknown'),
                'scheduled_queue_plan': job['rows'] == 2 and job['maximum_comparisons'] == 6,
                'scheduled_slot_once': (schedule.decide(base, busy=False)['action'] == 'scheduled' and
                                        schedule.decide(base, busy=False, last_slot=base)['action'] == 'wait'),
                'paired_recovery_review_only': (verdict['state'] == 'recovery_manual_review'
                                                and verdict['automatic_removal_allowed'] is False),
                'incomplete_reference_deferred': (recovery_context(series, now().isoformat())['state']
                                                  == 'recovery_incomplete'),
                'shared_exit_stops_batch': (len(calls) == 1 and failed['reason'] == 'paths_unverified'
                                            and progress['sequence_state'] == 'restart_batch'
                                            and progress['completed_rows'] == 0)}
    finally:
        scan.validate_interfaces = previous


def persistence_checks():
    """Verify synthetic boot-file differences without reading any actual settings."""
    from save_guard import _signature
    from persistence_check import compare_markers
    from maintenance_scan import paths_unverified
    from dashboard import review_outcome
    from rule_review import CoverageIndex
    base = (b'! $$$ Agent: demo\n! $$$ Last change: test\n! $$$ Md5 checksum: test\n!\n'
            b'object-group fqdn vpn\n    include old.example\n!\ndns-proxy\n!\n')
    edited = base.replace(b'    include old', b'    include new.example\n    include old')
    other = edited.replace(b'dns-proxy\n', b'dns-proxy\n    https demo.example\n')
    target = ('vpn', 'new.example')
    empty, present = _signature(base, target)
    marker = dict(salt='demo', created_at='2026-01-01T12:00:00+00:00', configuration='match',
                  dns_tag='synthetic', boot_tag='a', receipt_tag=None)
    after = dict(marker, boot_tag='b')
    overlap = CoverageIndex({name: dict(entries=['new.example'], excluded_entries=[]) for name in ('a', 'b')})
    state = 'repeated_root_responses_review_manually'
    limited = dict(egress_distinct=None, observations=[
        dict(egress_stable=True, attempts=[dict(http_status=429)]), dict(error='RateLimited')])
    skipped = not paths_unverified(limited)
    limited['observations'][0]['egress_stable'] = False
    return {
        'only_single_target_delta': not present and _signature(edited, target) == (empty, True),
        'unrelated_dns_change_detected': _signature(other, target)[0] != empty,
        'same_boot_not_proof': compare_markers(marker, marker)['result'] == 'same_boot',
        'dns_revision_after_reboot': compare_markers(marker, after)['result'] == 'dns_match_after_boot_change',
        'unsaved_change_not_proof': compare_markers(dict(marker, configuration='different'), after)['result'] == 'baseline_differed',
        'rate_limit_does_not_hide_unstable_path': skipped and paths_unverified(limited),
        'personal_policy_blocks_suggestion': review_outcome('completed', state, 'new.example', {'new.example'}) == 'guarded',
        'overlap_blocks_suggestion': review_outcome('completed', state, 'new.example', coverage=overlap) == 'overlap',
    }


def run():
    # Imports and checks below use synthetic in-memory data only.
    from domain_policy import excluded_from_vpn, ProtectedDomains, protected_scope, service_check
    from dns_reply import dns_error_from_frame
    from dns_match import QueryMatcher
    from dns_compare import question, parse_response
    from keenetic_inventory import inventory, compare_saved_running
    from report import summarize
    from review_queue import make_queue
    from import_plan import plan
    from managed_group_guard import inspect as inspect_managed_group
    from mutation_audit import audit as audit_mutation
    from inventory_audit import audit
    from dashboard import passive_choices
    from passive_review import prepare
    from verify_import import verify
    from rollback_preview import preview as rollback_preview
    from chunk_selection import chunks
    from conntrack_hint import summarize as conntrack_summary
    from confirmation import evaluate as evaluate_history
    from confirmation_history import combine as combine_history
    from control_review import review_candidate
    from declaration_review import reconcile
    from inventory_diff import dns_configuration_revision
    import interface_compare
    import confirmation_runner
    import diagnose as diagnosis
    import observer

    results = {}
    results['default_mode_passive'] = (observer.argument_parser().parse_args([]).passive_only is True
                                       and observer.argument_parser().parse_args(['--active-probes']).passive_only is False)
    results['ru_exclusion'] = excluded_from_vpn('site.ru') and not excluded_from_vpn('site.ru.com')
    protected = ProtectedDomains(['auth.example.org', 'api.example.net'])
    results['protected_parent_and_child'] = all(protected_scope(name, protected) for name in
                                                ('auth.example.org', 'example.org', 'v2.api.example.net'))
    results['protected_label_boundary'] = not any(protected_scope(name, protected) for name in
                                                  ('example.com', 'news.example.org', 'notauth.example.org'))
    results['voice_service_needs_review'] = bool(service_check('voice.discord.com'))
    line = ('ipv4 2 tcp 6 120 src=192.0.2.10 dst=198.51.100.1 bytes=5 '
            'src=198.51.100.1 dst=192.0.2.1 bytes=20')
    hint = conntrack_summary([line], '192.0.2.10', '198.51.100.1', {'vpn': '192.0.2.1'})
    results['conntrack_hint_is_not_route_proof'] = (hint['matched_by_translation']['vpn']['flows'] == 1
                                                     and hint['actual_egress_verified'] is False)
    def historical(time, direct):
        return {'domain': 'example.com', 'started_at': time, 'target_address': '8.8.8.8',
                'automatic_route_change': False, 'egress_distinct': True,
                'observations': [{'interface': 'wan', 'egress_stable': True, 'attempts': [{'http_status': direct}]},
                                 {'interface': 'vpn', 'egress_stable': True, 'attempts': [{'http_status': 200}]}]}
    history = [historical('2026-01-01T00:00:00+00:00', 403), historical('2026-01-01T00:05:00+00:00', 200)]
    confirmation = evaluate_history(history, 300, '2026-01-01T00:06:00+00:00', 3600)
    results['historical_recovery_not_approved'] = (confirmation['state'] == 'first_interface_root_responded_latest'
                                                     and confirmation['automatically_approved'] is False)
    def envelope(entries):
        return {'review': {'network_changes': False, 'automatically_approved': False, 'blocking_confirmed': False},
                'comparisons': entries, 'error_type': None, 'network_changes': False, 'automatically_approved': False,
                'context_label': 'home'}
    newer_failure = [historical('2026-01-01T00:10:00+00:00', 403),
                     historical('2026-01-01T00:15:00+00:00', 403)]
    combined = combine_history([envelope(history), envelope(newer_failure)], 300, 3600,
                               '2026-01-01T00:16:00+00:00')
    results['prior_recovery_not_forgotten'] = (combined['review']['state'] == 'inconclusive'
                                                and combined['automatically_approved'] is False)
    failure_history = [historical('2026-01-01T00:00:00+00:00', 403),
                       historical('2026-01-01T00:05:00+00:00', 403)]
    for item in failure_history:
        item['observations'][0]['attempts'] = [{'error': 'ConnectionResetError'}]
    failure = evaluate_history(failure_history, 300, '2026-01-01T00:06:00+00:00', 3600)
    results['transport_failure_not_confirmed'] = (failure['state'] == 'repeated_difference_manual_review'
                                                    and failure['blocking_confirmed'] is False)
    third = historical('2026-01-01T00:10:00+00:00', 403)
    third['observations'][0]['attempts'] = [{'error': 'ConnectionResetError'}]
    paired = envelope(failure_history + [third])
    paired['control_series'] = envelope([dict(historical(row['started_at'], 200),
                                              target_address='1.1.1.1', domain='reference.example')
                                         for row in paired['comparisons']])
    params = ('example.com', 'home', 'wan', 'vpn', '2026-01-01T00:11:00+00:00')
    checked = review_candidate(paired, *params)
    results['controlled_transport_manual_only'] = (checked['state'] == 'transport_review'
                                                   and checked['automatically_approved'] is False)
    paired['control_series']['comparisons'][1]['observations'][0]['attempts'] = [{'http_status': 503}]
    try:
        review_candidate(paired, *params)
    except ValueError:
        results['unhealthy_control_defers_proposal'] = True
    else:
        results['unhealthy_control_defers_proposal'] = False
    original_validate = confirmation_runner.validate_interfaces
    ticks, calls = [0], []
    from datetime import datetime, timedelta, timezone
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    def fake_probe(_domain, _first, _second):
        calls.append(True)
        return historical((base + timedelta(seconds=ticks[0])).isoformat(), 403 if len(calls) == 1 else 200)
    try:
        confirmation_runner.validate_interfaces = lambda *_args: None
        series = confirmation_runner.run('example.com', 'wan', 'vpn', 60, 300, rounds=3,
                                         probe=fake_probe, clock=lambda: ticks[0],
                                         sleep=lambda seconds: ticks.__setitem__(0, ticks[0] + seconds),
                                         utcnow=lambda: base + timedelta(seconds=ticks[0]))
        results['synthetic_retry_recovers_without_approval'] = (len(calls) == 2 and
                    series['review']['state'] == 'first_interface_root_responded_latest' and
                    series['automatically_approved'] is False)
    finally:
        confirmation_runner.validate_interfaces = original_validate
    original_resolve, original_probe = diagnosis.resolve, diagnosis.probe_domain
    def reject_network(*_args, **_kwargs):
        raise RuntimeError('unexpected network access in offline smoke check')
    try:
        diagnosis.resolve = diagnosis.probe_domain = reject_network
        try:
            diagnosis.diagnose('example.ru')
            results['manual_diagnosis_excludes_ru'] = False
        except ValueError:
            results['manual_diagnosis_excludes_ru'] = True
    finally:
        diagnosis.resolve, diagnosis.probe_domain = original_resolve, original_probe
    original_getaddrinfo = diagnosis.socket.getaddrinfo
    original_probe = diagnosis.probe_domain
    try:
        diagnosis.socket.getaddrinfo = lambda *_args, **_kwargs: [
            (None, None, None, None, ('8.8.8.%d' % n, 443)) for n in range(65)]
        diagnosis.probe_domain = reject_network
        overflow = diagnosis.diagnose('example.com')
        results['large_dns_result_is_inconclusive'] = (overflow['attempts'][0]['code'] == 'too_many_dns_addresses'
                                                       and overflow['dns']['addresses'] == [])
    finally:
        diagnosis.socket.getaddrinfo, diagnosis.probe_domain = original_getaddrinfo, original_probe
    q = question('example.com', 1)
    dns = struct.pack('!HHHHHH', 10, 0x8183, 1, 0, 0, 0) + q
    results['dns_response_parser'] = parse_response(dns, 'example.com', 1, 10)['rcode'] == 3
    from dns_compare import dns_advice, dns_proposal_guard, parse_response as parse_bound
    from dns_report import section
    positive = struct.pack('!HHHHHH', 10, 0x8180, 1, 1, 0, 0) + q + struct.pack(
        '!HHHIH4B', 0xc00c, 1, 1, 60, 4, 1, 1, 1, 1)
    good = parse_bound(positive, 'example.com', 1, 10)
    bad = parse_bound(dns, 'example.com', 1, 10)
    observations = [dict(interface='wan', result=good, tls_result=good),
                    dict(interface='vpn', result=bad, tls_result=good)]
    note = dns_advice(observations)
    results['dns_only_disagreement'] = (note['nxdomain_interface'] == 'vpn' and
                                         not note['blocking_confirmed'] and not note['automatic_route_change'])
    comparison = dict(domain='example.com', resolver='9.9.9.9', created_at=base.isoformat(),
                      results=observations, question_type='A')
    results['dns_conflict_defers_route'] = (dns_proposal_guard(comparison, 'example.com', ['wan','vpn'], base)
                                           == 'dns_difference')
    results['dns_guidance_on_copy'] = 'NXDOMAIN' in section(comparison, standalone=True)
    udp = struct.pack('!HHHH', 53, 50000, len(dns) + 8, 0) + dns
    ip = b'\x45\x00' + struct.pack('!H', len(udp) + 20) + b'\x00\x00\x00\x00\x40\x11\x00\x00' + b'\x01\x01\x01\x01\xc0\xa8\x01\x01'
    frame = b'\x00' * 12 + b'\x08\x00' + ip + udp
    reply = dns_error_from_frame(frame)
    results['passive_dns_parser'] = bool(reply and reply['response'] == 'NXDOMAIN')
    query = struct.pack('!HHHHHH', 10, 0x0100, 1, 0, 0, 0) + q
    query_udp = struct.pack('!HHHH', 50000, 53, len(query) + 8, 0) + query
    query_ip = (b'\x45\x00' + struct.pack('!H', len(query_udp) + 20) +
                b'\x00\x00\x00\x00\x40\x11\x00\x00' + b'\xc0\xa8\x01\x01\x01\x01\x01\x01')
    matcher = QueryMatcher()
    matcher.observe(b'\x00' * 12 + b'\x08\x00' + query_ip + query_udp, 10)
    results['passive_dns_query_match'] = matcher.observe(frame, 11) is True
    groups = 'config, name = fqdn:\n name: test\nconfig, name = include:\n address: example.ru\n'
    routes = 'config, name = route:\n group: test\n interface: tunnel0\n'
    results['route_inventory_parser'] = inventory(groups, routes)['groups'][0]['ru_entries'] == ['example.ru']
    compared = compare_saved_running(lambda command: groups if command.endswith('object-group fqdn') else routes)
    results['saved_running_comparison_synthetic'] = (compared['saved_and_running_dns_match'] is True
                                                       and compared['actual_route_verified'] is False
                                                       and 'example.ru' not in str(compared))
    sample = '2026-01-01 00:00:00 result site.ru dns_error'
    results['review_does_not_propose_ru'] = not make_queue(summarize([sample]), minimum=1)['candidates']
    queue = {'candidates': [{'domain': 'new.example', 'decision': 'manual_review_only'}]}
    batch_names = ['d%d.example' % index for index in range(301)]
    batch_queue = {'candidates': [{'domain': name, 'decision': 'manual_review_only'} for name in batch_names]}
    batch = chunks(batch_queue, batch_names)
    results['bounded_manual_chunks'] = ([len(part) for part in batch['parts']] == [300, 1]
                                         and batch['network_changes'] is False)
    snapshot = {'created_at': '2026-01-01T10:00:00+00:00', 'network_changes': False,
                'source_commands': ['show sc object-group fqdn', 'show sc dns-proxy route'], 'groups': [
        {'name': 'vpn', 'entries': ['existing.example'], 'excluded_entries': [], 'routes': []}]}
    planned = plan(queue, snapshot, 'vpn', ['new.example'], 1)
    results['import_plan_is_read_only'] = (planned['fits_assumed_limit'] is False
                                           and planned['projected_entries'] == 2
                                           and planned['network_changes'] is False)
    audit_result = audit({'network_changes': False, 'groups': [
        {'name': 'vpn', 'entries': ['example.ru', 'example.com', 'child.example.com'],
         'excluded_entries': [], 'routes': []}]})
    results['inventory_audit_read_only'] = (len(audit_result['findings']['ru_entries']) == 1
                                            and len(audit_result['findings']['parent_child']) == 1
                                            and audit_result['network_changes'] is False)
    after_snapshot = {'created_at': '2026-01-01T10:01:00+00:00', 'network_changes': False,
                      'source_commands': ['show sc object-group fqdn', 'show sc dns-proxy route'], 'groups': [
        {'name': 'vpn', 'entries': ['existing.example', 'new.example'], 'excluded_entries': [], 'routes': []}]}
    verification = verify(snapshot, after_snapshot, 'vpn', ['new.example'])
    ambiguous = audit_mutation(snapshot, after_snapshot, 'vpn', 'new.example', 'error')
    results['operation_error_does_not_authorize_retry'] = (
        ambiguous['state'] == 'expected_text_change_observed_after_error'
        and ambiguous['retry_allowed'] is False and ambiguous['automatic_rollback_allowed'] is False)
    rollback = rollback_preview(snapshot, after_snapshot, 'vpn', ['new.example'])
    results['rollback_preview_read_only'] = (rollback['entries_that_would_be_removed'] == ['new.example']
                                              and rollback['network_changes'] is False)
    results['import_verification_read_only'] = (verification['expected_dns_lists_match'] is True
                                                 and verification['actual_route_verified'] is False)
    guard_before = {'created_at': '2026-01-01T10:00:00+00:00', 'network_changes': False,
                    'source_commands': ['show rc object-group fqdn', 'show rc dns-proxy route'],
                    'groups': [{'name': 'managed', 'entries': [], 'excluded_entries': [],
                                'routes': [{'interface': 'Wireguard0'}]}]}
    guard_after = dict(guard_before, created_at='2026-01-01T10:01:00+00:00')
    guard = inspect_managed_group({'version': 1, 'group': 'managed', 'interface': 'Wireguard0', 'entries': []},
                                  guard_before, guard_after)
    results['managed_group_never_authorizes_change'] = (guard['ready_to_apply'] is False
                                                        and guard['network_changes'] is False
                                                        and 'automatic_write_not_implemented' in guard['blockers'])
    changed = dict(guard_after, created_at='2026-01-01T10:02:00+00:00',
                   groups=[dict(guard_after['groups'][0], entries=['new.example'])])
    saved = dict(changed, source_commands=['show sc object-group fqdn', 'show sc dns-proxy route'])
    receipt = dict(kind='manual-add-v1', group='managed', interface='Wireguard0', domain='new.example',
                   before=dns_configuration_revision(guard_after), after=dns_configuration_revision(changed))
    declaration = dict(version=1, group='managed', interface='Wireguard0', entries=[])
    refreshed = reconcile(declaration, guard_before, guard_after, receipt, changed, saved)
    results['refresh_declaration_on_copy'] = refreshed['entries'] == ['new.example'] and not declaration['entries']
    removal_backup = dict(changed, created_at='2026-01-01T10:03:00+00:00')
    removed = dict(guard_after, created_at='2026-01-01T10:04:00+00:00')
    removed_saved = dict(removed, source_commands=saved['source_commands'])
    removal_receipt = dict(receipt, kind='manual-remove-v1', before=receipt['after'], after=receipt['before'])
    reduced = reconcile(refreshed, changed, removal_backup, removal_receipt, removed, removed_saved, removal=True)
    results['remove_declaration_on_copy'] = reduced == declaration and refreshed['entries'] == ['new.example']
    try:
        reconcile(refreshed, changed, removal_backup, removal_receipt, removed, saved, removal=True)
        results['unverified_removal_rejected'] = False
    except ValueError:
        results['unverified_removal_rejected'] = True
    passive = passive_choices({'passive_dns_observations': [
        {'domain': 'example.ru', 'replies': {'A NXDOMAIN': 1}},
        {'domain': 'example.com', 'replies': {'A NXDOMAIN': 1}}]})
    results['passive_review_excludes_ru'] = set(passive) == {'example.com'}
    selected_passive = prepare({'passive_dns_observations': [
        {'domain': 'example.com', 'replies': {'A NXDOMAIN': 1}}]}, ['example.com'])
    results['passive_selection_no_network'] = (selected_passive['network_changes'] is False
                                               and selected_passive['automatically_approved'] is False)
    original_index = interface_compare.socket.if_nametoindex
    original_resolve, original_request, original_egress = (interface_compare.public_ipv4,
                                                            interface_compare.request,
                                                            interface_compare.egress)
    try:
        interface_compare.socket.if_nametoindex = lambda _: 1
        interface_compare.public_ipv4 = lambda _: '8.8.8.8'
        interface_compare.request = lambda *_args, **_kwargs: (200, None)
        interface_compare.egress = lambda interface, *_args: '8.8.8.8' if interface == 'wan' else '1.1.1.1'
        compared = interface_compare.measure('example.com', 'wan', 'vpn', target_address='9.9.9.9')
        results['fixed_target_comparison_simulated'] = (compared['target_address'] == '9.9.9.9'
                                                         and compared['automatic_route_change'] is False)
        try:
            interface_compare.measure('example.ru', 'wan', 'vpn')
            results['comparison_excludes_ru'] = False
        except ValueError:
            results['comparison_excludes_ru'] = True
    finally:
        interface_compare.socket.if_nametoindex = original_index
        interface_compare.public_ipv4, interface_compare.request, interface_compare.egress = (original_resolve,
                                                                                                original_request,
                                                                                                original_egress)
    original_events, original_log, original_thread = observer.events, observer.log_event, observer.threading.Thread
    original_consume = observer.consume_stop
    original_budget = (observer.stop, observer.records, observer.log_bytes, observer.log_byte_limit,
                       observer.log_byte_limit_reached, observer.log_write_failed)
    class NoActiveQueue:
        def put_nowait(self, value):
            raise RuntimeError('passive mode queued an active probe')
    def no_thread(*args, **kwargs):
        raise RuntimeError('passive mode started a worker')
    try:
        from contextlib import redirect_stdout
        from io import StringIO
        observer.stop = observer.threading.Event()
        observer.records, observer.log_bytes, observer.log_byte_limit = 0, 0, 100
        observer.log_byte_limit_reached = False
        observer.log_write_failed = False
        with redirect_stdout(StringIO()) as output:
            observer.log_event('result', 'example.com', 'x' * 200)
        results['log_byte_budget_stops_without_record'] = (observer.stop.is_set()
                                                            and observer.log_byte_limit_reached
                                                            and not output.getvalue())
        class FailedLog:
            def write(self, _value):
                raise OSError('synthetic write failure')
            def flush(self):
                pass
        observer.stop.clear()
        observer.log_byte_limit = 1024
        with redirect_stdout(FailedLog()):
            observer.log_event('seen', 'example.com')
        results['log_write_failure_requests_stop'] = observer.stop.is_set() and observer.log_write_failed
        def broken_control(*_args):
            raise OSError('synthetic failure')
        observer.consume_stop = broken_control
        results['broken_control_requests_safe_stop'] = observer.control_state(1, 'synthetic') == 'error'
        observer.stop.clear()
        observer.events = NoActiveQueue()
        observer.log_event = lambda *args: None
        observer.threading.Thread = no_thread
        seen = {}
        observer.start_worker(True)
        observer.dispatch_observation('example.com', 123, seen, True)
        results['passive_mode_no_active_probe'] = seen.get('example.com') == 123
        observer.dispatch_observation('example.ru', 124, seen, False)
        results['active_mode_excludes_ru'] = seen.get('example.ru') == 124
    finally:
        observer.events, observer.log_event, observer.threading.Thread = original_events, original_log, original_thread
        observer.consume_stop = original_consume
        (observer.stop, observer.records, observer.log_bytes, observer.log_byte_limit,
         observer.log_byte_limit_reached, observer.log_write_failed) = original_budget
    results.update(maintenance_checks())
    results.update(persistence_checks())
    return results


def main():
    try:
        results = run()
        ok = all(results.values())
        print(json.dumps({'synthetic_checks': results, 'ok': ok, 'network_changes': False,
                          'note': 'No network requests, capture, installation or router changes. '
                                  'This is not the complete test suite or proof of readiness.'}, indent=2))
        return 0 if ok else 1
    except Exception as exc:
        print(json.dumps({'ok': False, 'error_type': type(exc).__name__, 'network_changes': False}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
