"""Prepare a private manual-review queue from an observer log; no networking."""
import argparse
from datetime import datetime
import ipaddress
import json
from pathlib import Path

from report import load_log, summarize
from comparison_store import MAX_FILE_BYTES
from inventory_diff import read_bounded_file
from domain_policy import excluded_from_vpn, onion_name


ISSUES = frozenset({"http_access_denied", "http_server_or_rate_error", "http_client_error", "http_redirect_or_probe_incomplete", "http_mixed_results",
                    "dns_error", "dns_suspicious_answer", "tls_error", "tcp_error",
                    "http_issue_needs_review", "needs_review"})


def make_queue(summary, minimum=2):
    if minimum < 1:
        raise ValueError("minimum must be positive")
    queue = []
    for item in summary["domains"]:
        if excluded_from_vpn(item.get("domain")) or onion_name(item.get("domain")):
            continue
        counts = item["counts"]
        issues = {key: value for key, value in counts.items() if key in ISSUES and value > 0}
        total = sum(issues.values())
        if total >= minimum:
            queue.append({"domain": item["domain"], "issue_count": total,
                          "signals": issues, "all_results": counts, "last_observed": item["last"],
                          "first_observed": item.get("first"),
                          "last_result": item.get("last_result"),
                          "last_attempt_http_status": item.get('last_attempt_http_status'),
                          "latest_includes_2xx": item.get('latest_includes_2xx'),
                          "clustered_failure": item.get("clustered_failure") is True,
                          "log_time_order_uncertain": item.get("log_time_order_uncertain") is not False,
                          "passive_dns_replies": item.get("passive_dns_replies", {}),
                          "decision": "manual_review_only"})
    queue.sort(key=lambda row: (-row["issue_count"], row["domain"]))
    # Bound extra detail independently from the number of domains in the log.
    by_name = {item['domain']: item for item in summary['domains']}
    for row in queue[:250]:
        source = by_name[row['domain']]
        if source.get('phases'):
            row['phases'] = source['phases']
            row['phases_truncated'] = source.get('phases_truncated', False)
    return {"candidates": queue, "invalid_results": summary["invalid_results"],
            "omitted_result_records": summary.get("omitted_result_records", 0),
            "invalid_passive_replies": summary.get("invalid_passive_replies", 0),
            "passive_dns_observations": summary.get("passive_dns_observations", []),
            "passive_dns_truncated": summary.get("passive_dns_truncated", False),
            "observed_domains": summary.get("observed_domains", []),
            "observed_truncated": summary.get("observed_truncated", False),
            "invalid_seen": summary.get("invalid_seen", 0),
            "note": "Observations are not proof of blocking; no comparisons or route changes were made."}


def validate_comparison(comparison):
    """Validate all fields used when attaching a comparison."""
    if not isinstance(comparison, dict) or not isinstance(comparison.get("domain"), str):
        raise ValueError("comparison must be an interface-comparison object")
    if excluded_from_vpn(comparison["domain"]) or onion_name(comparison["domain"]):
        raise ValueError("domain is excluded from VPN review")
    if comparison.get("automatic_route_change") is not False or not isinstance(comparison.get("observations"), list):
        raise ValueError("comparison is missing expected safety metadata")
    target = comparison.get('target_address')
    dns_route = comparison.get('dns_route')
    if dns_route is not None and dns_route not in ('system_default_unverified', 'target_address_explicit'):
        raise ValueError('invalid comparison DNS source')
    started_at = comparison.get('started_at')
    if started_at is not None and (not isinstance(started_at, str) or not 1 <= len(started_at) <= 40):
        raise ValueError('invalid comparison timestamp')
    if started_at is not None:
        try:
            timestamp = datetime.fromisoformat(started_at)
            if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                raise ValueError('timezone required')
        except ValueError as exc:
            raise ValueError('invalid comparison timestamp') from exc
    address = None
    if target is not None:
        if not isinstance(target, str):
            raise ValueError('invalid comparison destination')
        address = ipaddress.ip_address(target)
        if address.version != 4 or not address.is_global or address.is_multicast:
            raise ValueError('invalid comparison destination')
    if dns_route == 'target_address_explicit' and address is None:
        raise ValueError('explicit comparison destination is missing')
    return address


def attach_comparison(queue, comparison):
    """Attach one saved comparison to an existing candidate; never add a route."""
    address = validate_comparison(comparison)
    for item in queue["candidates"]:
        if item["domain"] == comparison["domain"]:
            if "comparison" in item:
                raise ValueError("duplicate comparison for the same domain")
            item["comparison"] = {"source": "saved_file_not_independently_verified",
                                  "review_hint": comparison.get("review_hint"),
                                  "egress_distinct": comparison.get("egress_distinct"),
                                  "observations": comparison["observations"]}
            if address is not None:
                item['comparison']['target_address'] = str(address)
            if comparison.get('dns_route') is not None:
                item['comparison']['dns_route'] = comparison['dns_route']
            if comparison.get('started_at') is not None:
                item['comparison']['started_at'] = comparison['started_at']
            queue["note"] = "Comparison came from a local file; no route changes were made."
            return queue
    raise ValueError("comparison domain is not present in the review queue")


def attach_available(queue, comparisons):
    """Attach local comparisons only to matching, non-excluded review entries."""
    if not isinstance(queue, dict) or not isinstance(queue.get("candidates"), list):
        raise ValueError("expected a review queue")
    if any(not isinstance(item, dict) for item in queue["candidates"]):
        raise ValueError("invalid review entry")
    domains = [item.get("domain") for item in queue["candidates"]]
    if any(not isinstance(domain, str) for domain in domains) or len(set(domains)) != len(domains):
        raise ValueError("invalid or duplicate review domains")
    by_domain = dict(zip(domains, queue["candidates"]))
    counts = {"attached": 0, "unmatched": 0, "excluded": 0}
    pending = []
    seen = set()
    for comparison in comparisons:
        domain = comparison.get("domain") if isinstance(comparison, dict) else None
        if (not isinstance(domain, str) or comparison.get("automatic_route_change") is not False
                or not isinstance(comparison.get("observations"), list)):
            raise ValueError("invalid comparison domain")
        if excluded_from_vpn(domain) or onion_name(domain):
            counts["excluded"] += 1
        elif domain not in by_domain:
            counts["unmatched"] += 1
        else:
            item = by_domain[domain]
            if domain in seen or "comparison" in item:
                raise ValueError("duplicate comparison for the same domain")
            validate_comparison(comparison)
            seen.add(domain)
            pending.append(comparison)
            counts["attached"] += 1
    for comparison in pending:
        attach_comparison(queue, comparison)
    queue["comparison_import"] = counts
    return queue


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--minimum", type=int, default=2, help="minimum separate recorded results (default: 2)")
    parser.add_argument("--comparison", type=Path, action="append", default=[], help="attach a saved interface comparison; may be repeated")
    args = parser.parse_args()
    try:
        queue = make_queue(summarize(load_log(args.log)), args.minimum)
        if len(args.comparison) > 100:
            raise ValueError("at most 100 comparisons can be attached")
        for comparison_file in args.comparison:
            comparison = json.loads(read_bounded_file(comparison_file, MAX_FILE_BYTES).decode("utf-8-sig"))
            queue = attach_comparison(queue, comparison)
        print(json.dumps(queue, ensure_ascii=False, indent=2))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
