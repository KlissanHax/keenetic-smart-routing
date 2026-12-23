"""Create a source-only bundle from an explicit allowlist, without installation."""
import argparse
import os
from pathlib import Path
import stat
import zipfile

from inventory_diff import read_bounded_file

BUNDLE_FILES = (
    "binding_helper.py",
    "examples/review.html",
    "audit_queue.py", "audit_report.py", "audit_schedule.py", "audit_session.py", "domain_session.py", "cleanup_review.py", "save_guard.py", "persistence_check.py",
    "README.md", "START-HERE.html", "Start-Demo.cmd", "ROADMAP.md", "STATUS.md", "KEENETIC_ROUTING.md", "HOW_IT_WORKS_RU.md", "examples/demo-queue.json",
    "backup_evidence.py", "build_bundle.py", "chunk_selection.py", "compare.py", "compare_selected.py", "comparison_store.py", "confirmation.py", "confirmation_history.py", "confirmation_runner.py", "conntrack_delta.py", "conntrack_hint.py", "dashboard.py", "demo_dashboard.py", "demo_cases.py", "diagnose.py", "dns_answers.py", "dns_compare.py", "dns_report.py", "dns_reply.py", "dns_match.py", "dns_overlap.py", "domain_policy.py", "emergency_stop.py", "export_selection.py",
    "fqdn_runtime.py", "interface_compare.py", "inventory_diff.py", "inventory_audit.py", "import_plan.py", "keenetic_inventory.py", "maintenance_scan.py", "managed_group_guard.py", "manual_apply.py", "mutation_audit.py", "observer.py", "offline_smoke.py", "passive_review.py", "private_file.py", "process_hint.py", "process_identity.py",
    "recovery_review.py", "rehearsal.py", "approval_view.py", "confirm_change.py", "control_review.py", "declaration_review.py", "report.py", "review_queue.py", "rollback_preview.py", "rule_review.py", "selection_preview.py", "self_check.py", "static_report.py", "stop_control.py", "trial_preflight.py", "verify_import.py", "verify_removal.py", "verify_bundle.py",
    "core/UPSTREAM-LICENSE", "core/__init__.py", "core/log_buffer.py", "core/models.py", "core/probe_mark.py",
    "core/testers/__init__.py", "core/testers/config.py", "core/testers/dpi_classifier.py",
    "core/testers/isp_detector.py", "core/testers/probe.py", "core/testers/proxy.py", "core/testers/tls_tester.py",
)
MAX_TOTAL_BYTES = 8 * 1024 * 1024


def read_sources(source):
    root = Path(source).resolve(strict=True)
    contents = []
    total = 0
    for relative in BUNDLE_FILES:
        path = root
        for part in relative.split("/"):
            path = path / part
            if path.is_symlink():
                raise ValueError("bundle source cannot contain symlinks")
        if not path.is_file() or not path.resolve(strict=True).is_relative_to(root):
            raise ValueError("missing or invalid bundle source")
        data = read_bounded_file(path, MAX_TOTAL_BYTES - total, require_stable=True)
        total += len(data)
        contents.append((relative, data))
    return contents


def build(source, output):
    contents = read_sources(source)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(output, flags, 0o600)
    created = os.fstat(fd)
    try:
        with os.fdopen(fd, "wb") as target:
            with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
                for relative, data in contents:
                    info = zipfile.ZipInfo(relative, date_time=(2020, 1, 1, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = 0o100644 << 16
                    bundle.writestr(info, data)
    except Exception:
        try:
            current = os.stat(output, follow_symlinks=False)
            if stat.S_ISREG(current.st_mode) and (current.st_dev, current.st_ino) == (created.st_dev, created.st_ino):
                os.unlink(output)
        except OSError:
            pass
        raise
    return len(contents)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new local ZIP file; will not overwrite")
    args = parser.parse_args()
    try:
        count = build(Path(__file__).resolve().parent, args.out)
        print("Source-only bundle created with %d files; not installed or started." % count)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
