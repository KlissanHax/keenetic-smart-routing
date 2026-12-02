"""Compare two previously captured diagnostics without asserting their routes."""
import argparse
import json
from pathlib import Path

from report import verdict
from comparison_store import MAX_FILE_BYTES
from inventory_diff import read_bounded_file


def compare(first, second):
    if not isinstance(first, dict) or not isinstance(second, dict):
        raise ValueError("Both inputs must be JSON objects")
    domain = first.get("domain")
    if not isinstance(domain, str) or not domain or second.get("domain") != domain:
        raise ValueError("Inputs must refer to the same domain")
    return {
        "domain": domain,
        "first": {"observation": verdict(first), "route": first.get("route", "unknown")},
        "second": {"observation": verdict(second), "route": second.get("route", "unknown")},
        "routes_independently_verified": False,
        "automatic_routing_recommendation": False,
        "note": "Input labels do not verify egress. Differences are not proof of blocking.",
    }


def main():
    parser = argparse.ArgumentParser(description="Compare saved JSON diagnostics of the same domain.")
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    args = parser.parse_args()
    try:
        first = json.loads(read_bounded_file(args.first, MAX_FILE_BYTES).decode("utf-8-sig"))
        second = json.loads(read_bounded_file(args.second, MAX_FILE_BYTES).decode("utf-8-sig"))
        print(json.dumps(compare(first, second), ensure_ascii=False, indent=2))
    except (OSError, ValueError, TypeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
