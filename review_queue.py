"""Prepare a private manual-review queue from an observer log; no networking."""
import argparse
import json
from pathlib import Path

from report import summarize


ISSUES = frozenset({"http_access_denied", "http_redirect_or_probe_incomplete",
                    "dns_error", "dns_suspicious_answer", "tls_error", "tcp_error",
                    "http_issue_needs_review", "needs_review"})


def make_queue(summary, minimum=2):
    if minimum < 1:
        raise ValueError("minimum must be positive")
    queue = []
    for item in summary["domains"]:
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--minimum", type=int, default=2, help="minimum separate recorded results (default: 2)")
    args = parser.parse_args()
    try:
        with args.log.open(encoding="utf-8", errors="replace") as source:
            print(json.dumps(make_queue(summarize(source), args.minimum), ensure_ascii=False, indent=2))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
