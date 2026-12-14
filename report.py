"""Summarize observer output locally without modifying network settings."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import json
import re
from pathlib import Path
from inventory_diff import read_bounded_file

MAX_LOG_BYTES = 5 * 1024 * 1024
MAX_PHASES = 5


def load_log(path):
    """Load a complete bounded log; never silently truncate history."""
    return read_bounded_file(path, MAX_LOG_BYTES).decode('utf-8', errors='replace').splitlines()


def verdict(result):
    """Group observations, never assert a cause from one measurement."""
    attempts = result.get("attempts", [])
    attempt_statuses = {a.get('http_status') for a in attempts}
    if (any(isinstance(s, int) and not isinstance(s, bool) and 200 <= s < 300 for s in attempt_statuses)
            and any(isinstance(s, int) and not isinstance(s, bool) and 400 <= s < 600 for s in attempt_statuses)):
        return 'http_mixed_results'
    statuses = {hop.get("status") for hop in result.get("http", [])}
    statuses.update(a.get("http_status") for a in attempts)
    codes = {a.get("code") for a in attempts}
    if statuses & {403, 451}:
        return "http_access_denied"
    # An HTTP response is not necessarily a successful page load. These
    # statuses may be intentional API responses or rate limits, not censorship.
    if any(isinstance(status, int) and not isinstance(status, bool) and (status == 429 or 500 <= status <= 599) for status in statuses):
        return "http_server_or_rate_error"
    if any(isinstance(status, int) and not isinstance(status, bool) and 400 <= status <= 499 for status in statuses):
        return "http_client_error"
    if any(hop.get("error") for hop in result.get("http", [])):
        return "http_redirect_or_probe_incomplete"
    if "non_public_destination" in codes:
        return "not_public_skipped"
    if "too_many_dns_addresses" in codes:
        return "dns_address_limit"
    if "dns_hijack" in codes:
        return "dns_suspicious_answer"
    if codes & {"dns_error", "dns_name_unresolved", "dns_block"}:
        return "dns_error"
    if any(code and (code.startswith("tls_") or code == "tls_mitm") for code in codes):
        return "tls_error"
    if any(code and code.startswith("tcp_") for code in codes):
        return "tcp_error"
    if codes & {"http_timeout", "http_cutoff", "throttled", "isp_page"}:
        return "http_issue_needs_review"
    if attempts and all(a.get("code") == "ok" for a in attempts):
        return "responded" if any(isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 399 for status in statuses) else "response_status_unknown"
    return "needs_review"


def clustered_failures(domains):
    """Flag latest transport failures clustered in time, not the cause of the failures.

    Two trailing labels are only a rough way to avoid counting many subdomains
    of a service. They do not prove independent providers or ownership.
    """
    events = []
    for name, item in domains.items():
        if item['last_result'] not in ('dns_error', 'tcp_error', 'tls_error'):
            continue
        labels = name.lower().rstrip('.').split('.')
        if (len(labels) < 2 or len(name) > 254 or labels[-1].isdigit()
                or not all(re.fullmatch(r'[a-z0-9-]{1,63}', part) for part in labels)):
            continue
        events.append((item['last_time'], name, tuple(labels[-2:])))
    events.sort()
    suffixes = Counter()
    flagged = set()
    left = marked_until = 0
    for right, (stamp, _, suffix) in enumerate(events):
        suffixes[suffix] += 1
        while (stamp - events[left][0]).total_seconds() > 120:
            oldest = events[left][2]
            suffixes[oldest] -= 1
            if not suffixes[oldest]:
                del suffixes[oldest]
            left += 1
        if len(suffixes) >= 3:
            flagged.update(events[index][1] for index in range(max(left, marked_until), right + 1))
            marked_until = right + 1
    return flagged


def summarize(lines):
    domains = defaultdict(lambda: {"counts": Counter(), "first": None, "last": None, "last_result": None})
    passive = defaultdict(Counter)
    passive_matched = defaultdict(Counter)
    seen = {}
    invalid = 0
    omitted_results = 0
    invalid_passive = 0
    invalid_seen = 0
    last_result_time = None
    global_time_order_uncertain = False
    for line in lines:
        # date time stage domain result; other events are intentionally ignored
        parts = line.rstrip("\n").split(" ", 4)
        if len(parts) >= 3 and parts[2] == 'seen':
            if (len(parts) < 4 or len(parts[3]) > 253 or not re.fullmatch(r'[a-z0-9.-]+', parts[3])
                    or '.' not in parts[3]):
                invalid_seen += 1
            elif parts[3] in seen or len(seen) < 5000:
                item = seen.setdefault(parts[3], {'count': 0, 'last': ''})
                item['count'] += 1
                item['last'] = (parts[0] + ' ' + parts[1])[:40]
            else:
                invalid_seen += 1
            continue
        if len(parts) >= 4 and parts[2] == 'dns_reply':
            try:
                reply = json.loads(parts[4])
                if (not isinstance(reply, dict) or set(reply) not in ({'type', 'response'}, {'type', 'response', 'query_match'})
                        or reply['type'] not in ('A', 'AAAA') or reply['response'] not in ('NXDOMAIN', 'SERVFAIL')
                        or ('query_match' in reply and not isinstance(reply['query_match'], bool))
                        or not parts[3] or len(parts[3]) > 253):
                    raise ValueError('invalid passive response')
                # Bound memory for untrusted or corrupted historical files.
                if parts[3] in passive or len(passive) < 5000:
                    passive[parts[3]][reply['type'] + ' ' + reply['response']] += 1
                    if reply.get('query_match') is True:
                        passive_matched[parts[3]][reply['type'] + ' ' + reply['response']] += 1
                else:
                    invalid_passive += 1
            except (IndexError, ValueError, TypeError):
                invalid_passive += 1
            continue
        if len(parts) < 4 or parts[2] != "result":
            continue
        if len(parts) < 5:
            invalid += 1
            continue
        try:
            # Early observer versions stored only the probe code, not JSON.
            # Preserve that uncertainty; old "ok" records have no HTTP status.
            if parts[4].replace("_", "").isalnum() and " " not in parts[4]:
                result = {"domain": parts[3], "attempts": [{"code": parts[4]}]}
                legacy = True
            else:
                result = json.loads(parts[4])
                legacy = False
            if (not isinstance(result, dict) or result.get("domain") != parts[3]
                    or not isinstance(result.get("attempts", []), list)
                    or not isinstance(result.get("http", []), list)):
                raise ValueError("inconsistent record")
            group = verdict(result)
            if legacy and group == "response_status_unknown":
                group = "legacy_ok_http_status_unknown"
        except (ValueError, TypeError, AttributeError, RecursionError):
            invalid += 1
            continue
        if parts[3] not in domains and len(domains) >= 5000:
            omitted_results += 1
            continue
        item = domains[parts[3]]
        item["counts"][group] += 1
        timestamp = (parts[0] + " " + parts[1])[:40]
        try:
            parsed_time = datetime.strptime(timestamp, '%Y-%m-%d %H:%M:%S')
            if last_result_time is not None and parsed_time < last_result_time:
                global_time_order_uncertain = True
            last_result_time = parsed_time
            item['last_time'] = parsed_time
        except ValueError:
            global_time_order_uncertain = True
        if item['first'] is None:
            item['first'] = timestamp
        item["last"] = timestamp
        item["last_result"] = group
        attempts = result.get('attempts', [])
        item['latest_includes_2xx'] = any(
            type(status) is int and 200 <= status < 300
            for status in ([attempt.get('http_status') for attempt in attempts] +
                           [hop.get('status') for hop in result.get('http', [])]))
        last_status = attempts[-1].get('http_status') if attempts and isinstance(attempts[-1], dict) else None
        item['last_attempt_http_status'] = (last_status if isinstance(last_status, int) and not isinstance(last_status, bool)
                                            and 100 <= last_status <= 599 else None)
        phases = item.setdefault('phases', [])
        status = item['last_attempt_http_status']
        if phases and phases[-1]['result'] == group and phases[-1]['status'] == status:
            phases[-1]['count'] += 1
            phases[-1]['end'] = timestamp
        else:
            phases.append(dict(result=group, status=status, start=timestamp, end=timestamp, count=1))
            if len(phases) > MAX_PHASES:
                phases.pop(0)
                item['phases_truncated'] = True
    clustered = set() if global_time_order_uncertain else clustered_failures(domains)
    return {"domains": [{"domain": name, "counts": dict(item["counts"]), "first": item["first"], "last": item["last"], "last_result": item["last_result"],
                         "last_attempt_http_status": item.get('last_attempt_http_status'),
                         "latest_includes_2xx": item.get('latest_includes_2xx', False),
                         "phases": item['phases'], "phases_truncated": item.get('phases_truncated', False),
                         "log_time_order_uncertain": global_time_order_uncertain,
                         "clustered_failure": name in clustered,
                         "passive_dns_replies": dict(passive.get(name, {}))}
                        for name, item in sorted(domains.items())],
            "invalid_results": invalid,
            "omitted_result_records": omitted_results,
            "invalid_passive_replies": invalid_passive,
            "passive_dns_observations": [{"domain": name, "replies": dict(counts),
                                           "matched_queries": dict(passive_matched.get(name, {}))}
                                         for name, counts in sorted(passive.items())[:1000]],
            "passive_dns_truncated": len(passive) > 1000,
            "observed_domains": [{'domain': name, 'count': item['count'], 'last': item['last']}
                                 for name, item in sorted(seen.items())[:1000]],
            "observed_truncated": len(seen) > 1000, "invalid_seen": invalid_seen,
            "route": "unverified; not evidence of location or cause"}


def totals(summary):
    """Remove domain names and timestamps for a shareable aggregate view."""
    counts = Counter()
    for item in summary["domains"]:
        counts.update(item["counts"])
    passive_counts = Counter()
    passive_matched = Counter()
    labels = ('A NXDOMAIN', 'AAAA NXDOMAIN', 'A SERVFAIL', 'AAAA SERVFAIL')
    for item in summary.get('passive_dns_observations', []):
        replies = item.get('replies', {})
        matched = item.get('matched_queries', {})
        if not isinstance(replies, dict) or not isinstance(matched, dict):
            continue
        for label in labels:
            count, match = replies.get(label, 0), matched.get(label, 0)
            if isinstance(count, int) and not isinstance(count, bool) and 0 <= count <= 5000:
                passive_counts[label] += count
                if isinstance(match, int) and not isinstance(match, bool) and 0 <= match <= count:
                    passive_matched[label] += match
    return {"domain_count": len(summary["domains"]), "result_counts": dict(counts),
            "invalid_results": summary["invalid_results"],
            "omitted_result_records": summary.get("omitted_result_records", 0),
            "invalid_passive_replies": summary.get("invalid_passive_replies", 0),
            "passive_dns_shown": len(summary.get("passive_dns_observations", [])),
            "passive_dns_truncated": summary.get("passive_dns_truncated", False),
            "passive_dns_reply_counts_shown": dict(passive_counts),
            "passive_dns_matched_counts_shown": dict(passive_matched),
            "observed_shown": len(summary.get("observed_domains", [])),
            "observed_truncated": summary.get("observed_truncated", False),
            "invalid_seen": summary.get("invalid_seen", 0), "route": summary["route"]}


def main():
    parser = argparse.ArgumentParser(description="Summarize a private observer log locally.")
    parser.add_argument("log", type=Path)
    parser.add_argument("--summary-only", action="store_true", help="omit domain names and timestamps")
    args = parser.parse_args()
    try:
        summary = summarize(load_log(args.log))
        print(json.dumps(totals(summary) if args.summary_only else summary, ensure_ascii=False, indent=2))
    except (OSError, ValueError) as exc:
        parser.exit(1, 'Report failed: %s\n' % exc)


if __name__ == "__main__":
    main()
