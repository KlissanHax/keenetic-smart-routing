"""Foreground, opt-in scheduler for one operator-pinned read-only audit plan."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from html import escape
import json
import os
from pathlib import Path
import threading
import time

from audit_queue import audit_archive_full, execute, load_calendar, resume_digest, scope_key
from audit_schedule import Schedule, dispatch, skip_current_slot
from compare_selected import private_directory
from maintenance_scan import stop_marker
from trial_preflight import binding_check
import domain_session

IDLE = ('ready', 'complete', 'busy', 'site_complete', 'site_full', 'archive_full')


class BindingUnavailable(ValueError):
    """A local interface could not be used, before measuring any website."""


def binding_problem(report):
    states = report.get('binding_in_order', ())
    if 'unsupported' in states:
        return 'На этой системе нет привязки сокета к сетевому интерфейсу.'
    if 'permission_denied' in states:
        return 'Ядро не разрешило этой учётной записи привязать сокет к одному из интерфейсов.'
    if 'unavailable' in states:
        return 'Один из интерфейсов отсутствует или недоступен.'
    if report['both_bindings_verified'] is True:
        return 'У одного из подключений нет IPv4-адреса.'
    return 'Не удалось подтвердить привязку к обоим интерфейсам.'


def validate_interfaces(first, second, *, binding_socket=None):
    report = binding_check(first, second, binding_socket=binding_socket)
    if report['both_bindings_verified'] is not True or report['ready_for_comparison'] is not True:
        raise BindingUnavailable(binding_problem(report))


def utcnow():
    return datetime.now(timezone.utc)


class AuditSession:
    """Only the worker calls execute. HTTP can request the fixed job or stop it."""
    def __init__(self, source, directory, groups, first, second, *, calendar=None, protect=None,
                 clock=utcnow, controls=None, binding_socket=None):
        self.source = Path(source)
        self.root = Path(directory)
        self.groups = tuple(groups)
        self.first, self.second = first, second
        self.binding_socket = Path(binding_socket) if binding_socket is not None else None
        self.calendar = calendar
        self.protect = protect
        self.clock = clock
        self.controls = domain_session.settings(*controls) if controls else None
        self.site = self.site_progress = self.site_result = None
        self.recheck = False
        self.site_limits = {}
        self.reference_limited = False
        self.schedule = load_calendar(calendar) if calendar else Schedule()
        self.timed = self._plan(False)
        self.manual = self._plan(True)
        self.scope_id = scope_key(self.manual['job'])
        if self.manual['job']['snapshot'] != self.timed['job']['snapshot']:
            raise ValueError('snapshot changed during preview')
        binding = ['session-v1', self.manual['digest'], self.timed['digest'], str(self.root.resolve())]
        if self.controls:
            binding.append(self.controls)
        if self.binding_socket is not None:
            if not self.binding_socket.is_absolute():
                raise ValueError('binding helper socket must use an absolute path')
            binding.append(str(self.binding_socket))
        self.digest = sha256(json.dumps(binding).encode()).hexdigest()
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.cancel = threading.Event()
        self.pause = threading.Event()
        self.resume_plan = None
        self.shutdown = threading.Event()
        self.binding_lost = False
        self.binding_message = None
        self.next_binding_check = 0
        self.state = 'preview'
        self.revision = 0
        self.next_slot = None
        self.skipped_slot = None
        self.thread = None

    def _plan(self, manual, **kwargs):
        return execute(self.source, self.root, list(self.groups), self.first, self.second,
                       self.schedule, manual=manual, clock=self.clock, protect_file=self.protect,
                       save_rounds=True, **kwargs)

    def preview(self):
        result = dict(session_digest=self.digest, plan=self.timed['job'], manual_allowed=True,
                    domain_checks=list(self.controls) if self.controls else None,
                    protected_count=self.timed['protected_count'], save_rounds=True,
                    rows=self.timed['rows'], parts=len(self.timed['batches']),
                    maximum_comparisons=self.timed['maximum_comparisons'],
                    next_planned_local=self.timed['next_planned_local'], network_changes=False,
                    probes_started=False)
        if self.binding_socket is not None:
            result['binding_socket'] = str(self.binding_socket)
        return result

    def _check(self):
        directory = private_directory(self.root)
        if (not os.path.samestat(directory.stat(), self.identity)
                or stop_marker(directory / 'STOP', self.identity)
                or self.calendar and load_calendar(self.calendar) != self.schedule):
            raise ValueError('session inputs changed or stopped')

    def should_stop(self):
        if self.cancel.is_set() or self.pause.is_set() or self.binding_lost:
            return True
        now = time.monotonic()
        if now >= self.next_binding_check:
            try:
                self._validate_binding()
            except BindingUnavailable as exc:
                self.binding_message = str(exc) or None
                self.binding_lost = True
                return True
            self.next_binding_check = now + 30
        return False

    def _validate_binding(self):
        if self.binding_socket is None:
            validate_interfaces(self.first, self.second)
        else:
            validate_interfaces(self.first, self.second, binding_socket=self.binding_socket)

    def _check_binding_helper(self):
        if self.binding_socket is not None and not self.binding_socket.is_socket():
            raise BindingUnavailable('Временный помощник привязки больше недоступен.')

    def arm(self, expected):
        if self.state != 'preview' or expected != self.digest:
            raise ValueError('check the session plan')
        self._validate_binding()
        self.identity = private_directory(self.root).stat()
        reserved = {(self.root / name).resolve() for name in
                    ('queue-status.json', 'audit.lock', 'schedule.lock', 'last-slot.utc', 'STOP')}
        if any(Path(p).resolve() in reserved for p in (self.source, self.calendar, self.protect) if p):
            raise ValueError('input overlaps session state')
        self._check()
        now = self.clock()
        self.next_slot = self.schedule.next_after(now.replace(second=0, microsecond=0) - timedelta(seconds=1))
        self.state = 'ready'

    def start(self):
        if self.thread is not None or self.state != 'ready':
            raise ValueError('no armed plan')
        thread = threading.Thread(target=self._loop, name='audit-session')
        thread.start()
        self.thread = thread

    def close(self):
        self.shutdown.set()
        self.cancel.set()
        self.wake.set()
        if self.thread is not None:
            self.thread.join()

    def _change(self, state):
        self.state = state
        self.revision += 1

    def view(self):
        with self.lock:
            return self.state, self.revision, self.next_slot

    def available(self, action):
        # Called with the lock held by request(), or as a non-authoritative UI hint.
        if action in ('run', 'site', 'recovery'):
            return self.state in IDLE
        if action == 'pause':
            return self.state == 'running' and self.site is None
        if action == 'resume':
            return self.state == 'paused'
        return action == 'stop' and self.state in ('requested', 'running', 'paused', 'pausing') + IDLE

    def request(self, action, revision, name=None):
        with self.lock:
            if self.revision != revision or self.shutdown.is_set() or not self.available(action):
                return False
            if action in ('run', 'resume') and audit_archive_full(self.root):
                return False
            if action in ('run', 'site', 'recovery'):
                if action in ('site', 'recovery'):
                    if not self.controls or self.reference_limited or domain_session.archive_full(self.root):
                        return False
                    try:
                        name = domain_session.site_name(name, self.controls[0])
                    except ValueError:
                        return False
                    if name in self.site_limits:
                        until = self.site_limits[name]
                        if until is None or self.clock() < until:
                            return False
                self.site = name if action != 'run' else None
                self.recheck = action == 'recovery'
                if self.site and self.site_result and self.site_result['name'] == self.site:
                    self.site_result = None
                self.site_progress = None
                self.resume_plan = None
                self._change('requested')
            elif action == 'pause':
                self.pause.set()
                self._change('pausing')
            elif action == 'resume':
                self.pause.clear()
                self._change('requested')
            else:
                self.cancel.set()
                self._change('stopping')
            self.wake.set()
            return True

    def tick(self):
        """One serial decision, with no catch-up for a missed minute."""
        self._check()
        with self.lock:
            if self.cancel.is_set():
                self._change('stopped')
                return False
            self._check_binding_helper()
            now = self.clock().astimezone(timezone.utc)
            due = self.next_slot.astimezone(timezone.utc) if self.next_slot else None
            if self.state == 'paused':
                if due is not None and due <= now:
                    skip_current_slot(self.schedule, self.root, now)
                    self.skipped_slot = self.next_slot, 'очередь на паузе'
                    self.next_slot = self.schedule.next_after(now)
                return True
            manual = self.state == 'requested'
            if not manual and (due is None or now < due):
                return True
            if due is not None and now >= due + timedelta(minutes=1):
                self.skipped_slot = self.next_slot, 'назначенная минута прошла'
                self.next_slot = self.schedule.next_after(now.replace(second=0, microsecond=0) - timedelta(seconds=1))
                if not manual and self.next_slot.astimezone(timezone.utc) > now:
                    return True
            slot_at_start = self.next_slot
            # A stop dialog opened after a manual request still refers to this run.
            if manual:
                self.state = 'running'
            else:
                self.site = None
                self.resume_plan = None
                self._change('running')
            self.next_slot = self.schedule.next_after(now)
            name, resume, recheck = self.site, self.resume_plan, self.recheck
        self.next_binding_check = 0
        if self.should_stop() and self.binding_lost:
            with self.lock:
                self._change('binding_lost')
            return False
        site_result = None
        try:
            if name:
                def check():
                    nonlocal site_result
                    if self._plan(True)['digest'] != self.manual['digest']:
                        raise ValueError('review inputs changed')
                    site_result = domain_session.measure(self, name, recovery=recheck)
                result = dispatch(self.schedule, self.root, check, manual=True, clock=self.clock)
            else:
                plan = resume or (self.manual if manual else self.timed)
                result = self._plan(manual, expected=plan['digest'], resume=plan.get('resume'),
                                    cancelled=self.should_stop, cancel_active=self.cancel.is_set,
                                    binding_socket=self.binding_socket)
                if (self.pause.is_set() and result.get('outcome') in ('stopped', 'interrupted')
                        and result.get('checkpoint') and not self.cancel.is_set()):
                    # Pin the exact report chain that this run just wrote. Recheck on resume.
                    resume = self._plan(True, resume=result['folder'])
                    if (resume['job'] != self.manual['job'] or resume.get('restart_batch')
                            or self._plan(True)['digest'] != self.manual['digest']
                            or resume['digest'] != resume_digest(self.manual['digest'], result['folder'], result['manifest'])):
                        raise ValueError('pause inputs changed')
        except domain_session.SiteArchiveFull:
            # Another job may have filled the archive since confirmation.
            result = {'started': False, 'action': 'site_full'}
        except InterruptedError:
            if not self.cancel.is_set() and not self.binding_lost:
                raise
            result = {'started': False}
        with self.lock:
            finished_at = self.clock().astimezone(timezone.utc)
            if self.next_slot and self.next_slot.astimezone(timezone.utc) <= finished_at:
                self.skipped_slot = self.next_slot, 'очередь была занята'
            elif slot_at_start and slot_at_start.astimezone(timezone.utc) <= now:
                if result.get('action') == 'busy':
                    self.skipped_slot = slot_at_start, 'очередь была занята'
                elif result.get('outcome') == 'archive_full':
                    self.skipped_slot = slot_at_start, 'архив отчётов заполнен'
                elif manual and result.get('started'):
                    self.skipped_slot = slot_at_start, 'совпал с ручным запуском'
            self.next_slot = self.schedule.next_after(finished_at)
            if self.binding_lost:
                self._change('binding_lost')
                return False
            if self.cancel.is_set():
                self._change('stopped')
                return False
            self.site_progress = None
            if (self.pause.is_set() and result.get('outcome') in ('interrupted', 'stopped')
                    or resume and (not result['started'] or result.get('outcome') == 'archive_full')):
                self.resume_plan = resume or self.manual
                self._change('paused')
            elif site_result:
                self.site_result = site_result
                self.reference_limited = site_result['reason'] == 'reference_limited'
                self.site_limits[name] = None if site_result['reason'] == 'limited' else site_result['retry_after']
                self._change('site_complete')
            elif result.get('action') == 'site_full':
                self._change('site_full')
            elif result.get('outcome') == 'archive_full':
                self._change('archive_full')
            elif result['started']:
                if result['outcome'] != 'reports_complete':
                    self._change('halted')
                    return False
                self._change('complete')
            else:
                self._change('busy' if result['action'] == 'busy' else 'ready')
            if self.state != 'paused':
                self.pause.clear()
                self.resume_plan = None
            return True

    def _loop(self):
        try:
            while not self.shutdown.is_set():
                self.wake.clear()
                if not self.tick():
                    return
                self.wake.wait(5)
        except BindingUnavailable as exc:
            with self.lock:
                self.binding_message = str(exc)
                self._change('binding_lost')
        except Exception:
            # Never include paths, input names or raw network errors in the browser.
            with self.lock:
                self._change('failed')


def calendar_summary(schedule, due, skipped, state, now):
    if schedule.frequency == 'off':
        return '<h3>Расписание сеанса</h3><p>Регулярные проверки отключены.</p>'
    if schedule.frequency == 'weekly':
        weekday = ('пн', 'вт', 'ср', 'чт', 'пт', 'сб', 'вс')[schedule.day - 1]
        repeat = f'Еженедельно, {weekday}'
    elif schedule.frequency == 'monthly':
        repeat = f'Ежемесячно, {schedule.day}-го числа'
    else:
        repeat = 'Ежедневно'
    text = f'<h3>Расписание сеанса</h3><p>{repeat} в {schedule.at} ({escape(schedule.zone)}).</p>'
    if skipped:
        slot, reason = skipped
        text += '<p>Пропущен запуск ' + slot.strftime('%d.%m.%Y %H:%M') + ' — ' + reason + '.</p>'
    if state in IDLE or state in ('running', 'requested', 'pausing', 'paused'):
        start = now.astimezone(timezone.utc)
        minute = start.replace(second=0, microsecond=0)
        if due is None or due.astimezone(timezone.utc) < minute:
            due = schedule.next_after(minute - timedelta(seconds=1))
        text += ('<details><summary>Ближайшая дата по календарю · ' +
                 due.strftime('%d.%m.%Y %H:%M %z') + '</summary><p>Следующие две даты при свободной очереди</p><ol>')
        for _ in range(2):
            due = schedule.next_after(due)
            text += '<li>' + due.strftime('%d.%m.%Y %H:%M %z') + '</li>'
        text += '</ol></details>'
    return text


def panel(session, fingerprint):
    with session.lock:
        state, due, skipped = session.state, session.next_slot, session.skipped_slot
    if session.manual['job']['snapshot'] != fingerprint:
        return ('<p>Снимок изменён. Подготовьте новый план проверки.</p>' +
                ('<a href="/session-stop">Остановить сеанс</a>' if session.available('stop') else ''))
    labels = {'ready': 'Готово к запуску', 'requested': 'Запрос принят', 'running': 'Очередь занята',
              'paused': 'Проверка на паузе', 'pausing': 'Завершаем текущий запрос перед паузой',
              'stopping': 'Останавливаем проверку и расписание',
              'stopped': 'Проверка и расписание остановлены',
              'complete': 'Проход завершён', 'busy': 'Запуск пропущен. Очередь была занята.',
              'site_complete': 'Проверка отдельного домена завершена',
              'site_full': 'Проверка домена пропущена. Архив отдельных проверок был заполнен.',
              'archive_full': 'Проход пропущен. В архиве ревизии не было места для нового отчёта.',
              'binding_lost': 'Сеанс остановлен. У одного из подключений нет IPv4 или недоступна привязка. Проверьте оба интерфейса и права пользователя.',
              'halted': 'Проход прерван. Расписание приостановлено. Посмотрите журнал.',
              'failed': 'Сеанс прерван. Проверьте снимок, календарь, защиту, подключения и папку очереди.'}
    text = '<section class="review-group"><h2>Проверка выбранных списков</h2><p role="status">' + labels[state] + '</p>'
    if state == 'binding_lost' and session.binding_message:
        text += '<p>' + escape(session.binding_message) + '</p>'
    with session.lock:
        progress, result = session.site_progress, session.site_result
    if progress and state == 'running':
        name, stage, index, earliest = progress
        label = 'Ожидание перед раундом' if stage == 'waiting' else 'Раунд'
        text += f'<p><code>{escape(name)}</code> · {label} {index} из 3.'
        if earliest:
            text += ' Следующий замер не раньше ' + earliest.strftime('%d.%m.%Y %H:%M:%S UTC') + '.'
        text += '</p>'
    if result:
        text += domain_session.summary(result, session.clock())
    if session.binding_socket is not None:
        text += '<p>Для привязки используются сокеты временного помощника.</p>'
    if session.controls and domain_session.archive_full(session.root):
        text += ('<p>В папке сеанса уже 32 отчёта отдельных проверок. Перенесите старые файлы '
                 '<code>site-*.json</code> в закрытый архив. Ревизия списков доступна отдельно.</p>')
    full = audit_archive_full(session.root)
    if full:
        text += ('<p>В папке сеанса уже 32 прохода. Перенесите старые папки <code>audit-*</code> в закрытый архив. '
                 'Оставьте последний отчёт и данные прохода, который ещё на паузе.</p>')
    text += '<p>' + escape(', '.join(session.groups)) + f" · записей — {session.manual['rows']}.</p>"
    text += calendar_summary(session.schedule, due, skipped, state, session.clock())
    if state in ('stopped', 'halted', 'failed', 'stopping', 'binding_lost'):
        return text + '<p>Для нового запуска потребуется заново открыть сеанс из терминала.</p></section>'
    if state == 'paused':
        with session.lock:
            saved = session.resume_plan or {}
        reused = saved.get('recorded_in_complete_parts', 0) + saved.get('reuse_samples', 0)
        text += f'<p>Сохранено сравнений — {reused}. Пока действует пауза, запуски по календарю пропускаются.</p>'
    text += '<p><a href="/schedule">Подготовить расписание для следующего сеанса</a></p>'
    text += '<nav class="review-actions" aria-label="Управление проверкой">'
    if state == 'paused' and not full:
        text += '<a class="primary" href="/session-resume">Продолжить проверку</a>'
    elif state in IDLE and not full:
        text += '<a class="primary" href="/session-run">Проверить сейчас</a>'
    if session.available('pause'):
        text += '<a href="/session-pause">Поставить на паузу</a>'
    return text + '<a href="/maintenance">Обновить</a><a class="stop" href="/session-stop">Остановить сеанс</a></nav></section>'
