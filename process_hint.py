"""Conservative local process hint; never starts, signals, or modifies a process."""
from pathlib import Path
import datetime
import json
import re
from process_identity import read_identity


def inspect_observer(pid, proc_root=Path("/proc"), expected_identity=None):
    if pid is None:
        return "PID наблюдателя не задан; состояние не определяется."
    if not isinstance(pid, int) or isinstance(pid, bool) or not 1 <= pid <= 4194304:
        raise ValueError("invalid PID")
    proc_root = Path(proc_root)
    if not proc_root.is_dir():
        return "Проверка процессов в этой системе недоступна."
    directory = proc_root / str(pid)
    try:
        with (directory / "cmdline").open("rb") as source:
            raw = source.read(16385)
        if len(raw) > 16384:
            return "Команда процесса слишком длинная; состояние не подтверждено."
        with (directory / "stat").open("rb") as source:
            stat = source.read(4097)
        if len(stat) > 4096 or b")" not in stat:
            return "Сведения о процессе неполные; состояние не подтверждено."
    except (OSError, PermissionError):
        return "Сведения о PID недоступны; нельзя определить состояние наблюдателя."
    suffix = stat.rsplit(b")", 1)[1].strip().split(None, 1)
    if not suffix:
        return "Сведения о процессе неполные; состояние не подтверждено."
    if suffix[0] == b"Z":
        return "Найден завершившийся процесс; работа наблюдателя не подтверждена."
    arguments = [part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part]
    if not any(Path(arg).name == "observer.py" for arg in arguments):
        return "PID не соответствует observer.py; состояние наблюдателя не подтверждено."
    if expected_identity is not None:
        actual = read_identity(pid, proc_root)
        if (not isinstance(expected_identity, dict) or set(expected_identity) != {"boot_id", "start_ticks"}
                or not isinstance(expected_identity.get("boot_id"), str)
                or not isinstance(expected_identity.get("start_ticks"), int)
                or isinstance(expected_identity.get("start_ticks"), bool) or actual is None):
            return "Идентификатор запуска недоступен; состояние наблюдателя не подтверждено."
        if actual != expected_identity:
            return "PID относится к другому запуску; состояние наблюдателя не подтверждено."
        return "Идентификатор процесса совпадает с записью; обработка трафика не подтверждена."
    return "Найден процесс с аргументом observer.py; обработка трафика не подтверждена, PID мог измениться."


def latest_lifecycle(lines):
    """Find the last well-formed lifecycle entry in the already bounded log tail."""
    for line in reversed(lines):
        parts = line.split(" ", 4)
        if len(parts) != 5 or parts[2] not in ("started", "heartbeat", "stopped") or parts[3] != "-":
            continue
        try:
            timestamp = parts[0] + " " + parts[1]
            datetime.datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")
            data = json.loads(parts[4])
            pid = data.get("pid") if isinstance(data, dict) else None
            if not isinstance(pid, int) or isinstance(pid, bool) or not 1 <= pid <= 4194304:
                continue
            identity = data.get("identity")
            if identity is not None and not isinstance(identity, dict):
                continue
            skipped = data.get('skipped_capacity')
            if (not isinstance(skipped, dict) or set(skipped) != {'queries', 'dns_replies'}
                    or any(not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 2**63 - 1 for value in skipped.values())):
                skipped = None
            token = data.get('control_token')
            if not isinstance(token, str) or not re.fullmatch(r'[0-9a-f]{32}', token):
                token = None
            reason = data.get('reason')
            if reason not in ('control', 'control_error', 'capture_error', 'signal', 'log_limit', 'log_byte_limit', 'log_write_error', 'time_limit', 'packet_rate_limit'):
                reason = None
            mode = data.get('mode')
            if mode not in ('active', 'passive'):
                mode = None
            traffic = data.get('traffic_counts')
            if (not isinstance(traffic, dict) or set(traffic) != {'packets', 'dns_queries', 'dns_errors', 'matched_dns_errors'}
                    or any(not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 2**63 - 1 for value in traffic.values())
                    or traffic['dns_queries'] > traffic['packets'] or traffic['dns_errors'] > traffic['packets']
                    or traffic['matched_dns_errors'] > traffic['dns_errors']):
                traffic = None
            return {"stage": parts[2], "timestamp": timestamp, "pid": pid, "identity": identity,
                    "skipped_capacity": skipped, "control_token": token, "reason": reason, "mode": mode,
                    "traffic_counts": traffic}
        except (ValueError, TypeError):
            continue
    return None


def lifecycle_freshness(entry, now=None):
    """Describe timestamp age without treating it as proof of scanner health."""
    if not isinstance(entry, dict) or not isinstance(entry.get("timestamp"), str):
        return "Время служебной записи не определено."
    try:
        when = datetime.datetime.strptime(entry["timestamp"], "%Y-%m-%d %H:%M:%S")
        delta = ((now or datetime.datetime.now()) - when).total_seconds()
    except (ValueError, TypeError, OverflowError):
        return "Время служебной записи не определено."
    if delta < -30:
        return "Время записи впереди локальных часов; свежесть неизвестна."
    if delta > 180:
        return "Последняя служебная запись старше трёх минут; проверьте часы и журнал."
    return "Служебная запись получена недавно по локальным часам; обработка трафика не подтверждена."
