"""Read-only Linux process identity based on boot ID and /proc start ticks."""
from pathlib import Path
import re


def read_identity(pid, proc_root=Path("/proc")):
    if not isinstance(pid, int) or isinstance(pid, bool) or not 1 <= pid <= 4194304:
        raise ValueError("invalid PID")
    root = Path(proc_root)
    try:
        with (root / "sys/kernel/random/boot_id").open("rb") as source:
            boot = source.read(129).decode("ascii").strip()
        with (root / str(pid) / "stat").open("rb") as source:
            stat = source.read(4097)
        if not re.fullmatch(r"[0-9a-fA-F-]{32,64}", boot) or len(stat) > 4096 or b")" not in stat:
            return None
        fields = stat.rsplit(b")", 1)[1].strip().split()
        if len(fields) < 20 or not fields[19].isdigit():
            return None
        return {"boot_id": boot.lower(), "start_ticks": int(fields[19])}
    except (OSError, UnicodeError, ValueError):
        return None
