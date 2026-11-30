"""Prepare a private manual-review queue from an observer log; no networking."""
import argparse
import json
from pathlib import Path

from report import summarize
from domain_policy import excluded_from_vpn


ISSUES = frozenset({"http_access_denied", "http_redirect_or_probe_incomplete",
                    "dns_error", "dns_suspicious_answer", "tls_error", "tcp_error",
                    "http_issue_needs_review", "needs_review"})


def make_queue(summary, minimum=2):
    if minimum < 1:
        raise ValueError("minimum must be positive")
    queue = []
    for item in summary["domains"]:
        if excluded_from_vpn(item.get("domain")):
            continue
        counts = item["counts"]
        issues = {key: value for key, value in counts.items() if key in ISSUES and value > 0}
        total = sum(issues.values())
        if total >= minimum:
            queue.append({"domain": item["domain"], "issue_count": total,
                          "signals": issues, "all_results": counts, "last_observed": item["last"],
                          "decision": "manual_review_only"})
    queue.sort(key=lambda row: (-row["issue_count"], row["domain"]))
    return {"candidates": queue, "invalid_results": summary["invalid_results"],
            "note": "Observations are not proof of blocking; no comparisons or route changes were made."}


def attach_comparison(queue, comparison):
    """Attach one saved comparison to an existing candidate; never add a route."""
    if not isinstance(comparison, dict) or not isinstance(comparison.get("domain"), str):
        raise ValueError("comparison must be an interface-comparison object")
    if excluded_from_vpn(comparison["domain"]):
        raise ValueError(".ru domains are excluded from VPN review")
    if comparison.get("automatic_route_change") is not False or not isinstance(comparison.get("observations"), list):
        raise ValueError("comparison is missing expected safety metadata")
    for item in queue["candidates"]:
        if item["domain"] == comparison["domain"]:
            if "comparison" in item:
                raise ValueError("duplicate comparison for the same domain")
            item["comparison"] = {"source": "saved_file_not_independently_verified",
                                  "review_hint": comparison.get("review_hint"),
                                  "egress_distinct": comparison.get("egress_distinct"),
                                  "observations": comparison["observations"]}
            queue["note"] = "Comparison came from a local file; no route changes were made."
            return queue
    raise ValueError("comparison domain is not present in the review queue")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--minimum", type=int, default=2, help="minimum separate recorded results (default: 2)")
    parser.add_argument("--comparison", type=Path, action="append", default=[], help="attach a saved interface comparison; may be repeated")
    args = parser.parse_args()
    try:
        with args.log.open(encoding="utf-8", errors="replace") as source:
            queue = make_queue(summarize(source), args.minimum)
        if len(args.comparison) > 100:
            raise ValueError("at most 100 comparisons can be attached")
        for comparison_file in args.comparison:
            comparison = json.loads(comparison_file.read_text(encoding="utf-8-sig"))
            queue = attach_comparison(queue, comparison)
        print(json.dumps(queue, ensure_ascii=False, indent=2))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
