"""Conservative local process hint; never starts, signals, or modifies a process."""
from pathlib import Path


def inspect_observer(pid, proc_root=Path("/proc")):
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
    return "Найден процесс с аргументом observer.py; обработка трафика не подтверждена, PID мог измениться."
