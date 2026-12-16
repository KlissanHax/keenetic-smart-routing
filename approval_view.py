"""Single-decision loopback UI. Standard library only, no router control or disk writes."""
import base64
import html
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import re
import secrets
import sys
import time
from urllib.parse import parse_qsl


class Panel(HTTPServer):
    def __init__(self, view, *, clock=time.monotonic):
        self.view = view
        self.clock = clock
        self.deadline = clock() + 120
        self.password = secrets.token_urlsafe(24)
        self.token = secrets.token_urlsafe(32)
        self.decision = None
        super().__init__(('127.0.0.1', 0), Handler)
        self.host = '127.0.0.1:' + str(self.server_port)

    def wait(self):
        while self.decision is None:
            remaining = self.deadline - self.clock()
            if remaining <= 0:
                return 'expired'
            self.timeout = min(remaining, 1)
            self.handle_request()
        return self.decision

    def handle_error(self, request, client_address):
        # Never output headers, password, request path or form fields.
        pass


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(3)

    def log_message(self, *args):
        pass

    def reply(self, status, message):
        body = ('<!doctype html><html lang="ru"><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width,initial-scale=1">'
                '<title>Проверка изменения DNS</title><style>'
                'body{font:16px/1.5 system-ui;background:#101820;color:#eef6fa;max-width:620px;'
                'margin:2rem auto;padding:0 1rem;overflow-wrap:anywhere}h1{font-size:1.55rem}'
                'dl{background:#19303b;border-radius:1rem;padding:1rem}dt{font-size:.85rem;color:#bed3df}'
                'dd{margin:0 0 .6rem;color:#93efdd;font-weight:600}strong{color:#ffd590}'
                'button{background:#24516a;color:white;font:inherit;border:0;border-radius:.5rem;'
                'padding:.7rem 1rem;cursor:pointer;margin:.4rem}button:last-child{background:#9e363b}'
                '</style><main>' + message + '</main></html>').encode('utf-8')
        self.send_response(status)
        if status == 401:
            self.send_header('WWW-Authenticate', 'Basic realm="DNS review"')
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Referrer-Policy', 'same-origin')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
        self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)

    def valid(self):
        server = self.server
        if self.path != '/' or self.headers.get_all('Host', []) != [server.host]:
            self.reply(400, 'Invalid request')
            return False
        expected = b'Basic ' + base64.b64encode(('viewer:' + server.password).encode('ascii'))
        values = self.headers.get_all('Authorization', [])
        if len(values) != 1 or not secrets.compare_digest(values[0].encode('latin1'), expected):
            self.reply(401, 'Authentication required')
            return False
        # A framed POST is drained below before returning a stale-token error.
        # Closing a socket with an unread body can reset the response on Windows.
        if self.command == 'GET' and (server.decision is not None or server.clock() >= server.deadline):
            self.reply(409, 'Сеанс завершён.')
            return False
        return True

    def do_GET(self):
        if not self.valid():
            return
        view = self.server.view
        if view.get('kind') == 'change':
            action = view['operation']
            button = {'add': 'Добавить домен', 'remove': 'Исключить домен', 'restore': 'Вернуть домен'}[action]
            count = view['rows_used']
            after = count + (-1 if action == 'remove' else 1)
            fields = [('Домен', view['domain']), ('Список', view['group']), ('Подключение', view['interface']),
                      ('Строк с исключениями', f'{count} → {after}'), ('Код текущих правил', view['revision'])]
            rows = ''.join('<dt>' + label + '</dt><dd>' + html.escape(value) + '</dd>' for label, value in fields)
            extra = {'cleanup': 'Сверены решение, квитанция и контрольные замеры.',
                     'controls': 'Сверены заявка и контрольные замеры.',
                     'receipt': 'Сверена квитанция. Доступность сайта не проверялась.',
                     'manual': 'Ручное добавление без проверки доступности.'}[view['basis']]
            if view['later_edits']:
                extra += ' Есть более поздние изменения правил. Они сохранятся.'
            return self.show_choice(button + ' на роутере?', rows,
                                    'Изменение затронет устройства, использующие список. Роутер сохранит '
                                    'всю текущую конфигурацию, включая другие несохранённые настройки. '
                                    'Копия сканера содержит только списки DNS и их маршруты. ' + extra, button)
        if view.get('kind') == 'queue':
            rows = ('<dt>Списки по порядку</dt><dd>' +
                    ' → '.join(html.escape(group) for group in view['groups']) +
                    '</dd><dt>Подключения</dt><dd>' + html.escape(view['first']) + ' и ' +
                    html.escape(view['second']) + '</dd><dt>Записей</dt><dd>' + str(view['rows']) +
                    '</dd><dt>Максимум сравнений</dt><dd>' + str(3 * view['rows']) +
                    '</dd><dt>Частей по 30 записей или меньше</dt><dd>' + str(view['batches']) +
                    '</dd><dt>Код плана</dt><dd>' + view['digest'] + '</dd>')
            if 'reused' in view:
                rows += ('<dt>Сохранено сравнений</dt><dd>' + str(view['reused']) +
                         '</dd><dt>Осталось не более</dt><dd>' + str(3 * view['rows'] - view['reused']) + '</dd>')
            if view.get('save_rounds'):
                rows += '<dt>Восстановление</dt><dd>Сохранять промежуточные замеры после каждого раунда при наличии места.</dd>'
            if 'restart' in view:
                rows += ('<dt>После сбоя подключения</dt><dd>Часть ' + str(view['restart']) +
                         ' проверим с начала. Замеры из неё не используются.</dd>')
            return self.show_choice('Продолжить проверку?' if 'reused' in view else 'Проверить списки сейчас?', rows,
                                    'Сканер по очереди обратится к сайтам из выбранных списков и к api.ipify.org '
                                    'через оба подключения. Проверка может занять несколько часов. Правила VPN '
                                    'не меняются. Для остановки создайте файл STOP в папке состояния.',
                                    'Проверить сейчас')
        if view.get('kind') == 'dns':
            rows = ''.join('<dt>' + label + '</dt><dd>' + html.escape(view[field]) + '</dd>'
                           for field, label in [('domain', 'Проверяемое имя'), ('record', 'Тип записи'),
                                                ('resolver', 'Сервер DNS'), ('first', 'Первый путь'),
                                                ('second', 'Второй путь')])
            count = (6 if view['repeat'] else 2) * (2 if view['secure'] else 1)
            rows += '<dt>Максимум запросов</dt><dd>' + str(count) + '</dd>'
            method = 'Обычный DNS и DNS с проверкой сертификата.' if view['secure'] else 'Только обычный DNS.'
            timing = 'Три раунда с паузами по пять минут.' if view['repeat'] else 'Один раунд.'
            return self.show_choice('Сравнить ответы DNS?', rows, method + ' ' + timing +
                                    ' Сервер увидит имя сайта. Сканер не откроет сайт и не изменит маршруты.',
                                    'Проверить сейчас')
        if view.get('kind') == 'domain':
            rows = ''.join('<dt>' + label + '</dt><dd>' + html.escape(view[field]) + '</dd>'
                           for field, label in [('domain', 'Проверяемый домен'), ('control', 'Контрольный сайт'),
                                                ('first', 'Первый путь'), ('second', 'Второй путь')])
            return self.show_choice('Проверить домен?', rows,
                                    'Сканер отправит HTTPS-запросы к этим сайтам и проверит внешние адреса через '
                                    'api.ipify.org. До трёх раундов с интервалом пять минут. Правила VPN не меняются. '
                                    'Для остановки нажмите Ctrl+C в терминале.', 'Проверить сейчас')
        if view.get('kind') == 'batch':
            rows = '<dt>Группа</dt><dd>' + html.escape(view['group']) + '</dd>'
            rows += '<dt>Интерфейсы</dt><dd>' + html.escape(view['first']) + ' и ' + html.escape(view['second']) + '</dd>'
            rows += '<dt>Лимит времени проверки</dt><dd>' + str(view['seconds']) + ' с</dd>'
            rows += '<dt>Домены</dt><dd><ol>' + ''.join('<li>' + html.escape(name) + '</li>'
                                                    for name in view['selected']) + '</ol></dd>'
            return self.show_choice('Запустить ревизию?', rows,
                                    'Будут отправлены реальные сетевые запросы. До трёх последовательных сравнений '
                                    'на домен. Записи в списках останутся без изменений. Остановка через Ctrl+C в терминале.',
                                    'Начать проверку')
        fields = [('Домен', view['domain']), ('Группа', view['group']), ('Интерфейс', view['interface']),
                  ('Строк с исключениями', str(view['rows_used']) + ' → ' + str(view['rows_used'] + 1))]
        rows = ''.join('<dt>' + label + '</dt><dd>' + html.escape(value) + '</dd>' for label, value in fields)
        heading = 'Проверить добавление на копии?'
        warning = 'Создаются только временные локальные файлы. Настройки роутера останутся прежними.'
        button = 'Проверить на копии'
        self.show_choice(heading, rows, warning, button)

    def show_choice(self, heading, rows, warning, button):
        self.reply(200, '<h1>' + heading + '</h1><dl>' + rows + '</dl><p><strong>' + warning +
                   '</strong></p><p>Блокировка и фактический маршрут не подтверждены. Время на ответ — две минуты '
                   'с запуска панели. Итог смотрите в терминале.</p>'
                   '<form method="post" action="/"><input type="hidden" name="token" value="' +
                   self.server.token + '"><button name="choice" value="cancel">Отмена</button>'
                   '<button name="choice" value="confirm">' + button + '</button></form>')

    def do_POST(self):
        if not self.valid():
            return
        lengths = self.headers.get_all('Content-Length', [])
        if (len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,3}', lengths[0]) or not 1 <= int(lengths[0]) <= 256
                or self.headers.get_all('Transfer-Encoding', [])):
            return self.reply(403, 'Invalid request')
        try:
            raw = self.rfile.read(int(lengths[0]))
            if (self.headers.get_all('Origin', []) != ['http://' + self.server.host]
                    or self.headers.get_all('Content-Type', []) != ['application/x-www-form-urlencoded']):
                return self.reply(403, 'Invalid request')
            pairs = parse_qsl(raw.decode('ascii'), strict_parsing=True, max_num_fields=2)
            fields = dict(pairs)
            if (len(raw) != int(lengths[0]) or set(fields) != {'token', 'choice'}
                    or fields['choice'] not in ('confirm', 'cancel')
                    or not secrets.compare_digest(fields['token'].encode(), self.server.token.encode())):
                raise ValueError('invalid confirmation')
        except (ValueError, OSError):
            return self.reply(403, 'Invalid confirmation')
        if self.server.clock() >= self.server.deadline or self.server.decision is not None:
            return self.reply(409, 'Сеанс завершён.')
        self.server.decision = fields['choice']
        self.reply(200, 'Отменено.' if fields['choice'] == 'cancel' else
                   'Подтверждение принято. Результат операции проверьте в терминале.')


def parse_view(raw):
    if len(raw) > 16384:
        raise ValueError('oversized view')
    data = json.loads(raw.decode('utf-8'))
    if isinstance(data, dict) and data.get('kind') == 'change':
        bases = {'add': ('manual', 'controls'), 'remove': ('receipt', 'cleanup'), 'restore': ('receipt',)}
        if (set(data) != {'kind', 'operation', 'domain', 'group', 'interface', 'revision', 'rows_used', 'basis', 'later_edits'}
                or not all(isinstance(data[k], str) for k in ('operation', 'domain', 'group', 'interface', 'revision', 'basis'))
                or data['basis'] not in bases.get(data['operation'], ())
                or type(data['later_edits']) is not bool or data['later_edits'] and data['operation'] != 'restore'
                or not re.fullmatch('[a-f0-9]{64}', data['revision'])
                or any(not re.fullmatch('[a-zA-Z0-9_.-]{1,253}', data[k]) for k in ('domain', 'interface', 'group'))
                or type(data['rows_used']) is not int
                or data['rows_used'] not in (range(1, 301) if data['operation'] == 'remove' else range(300))):
            raise ValueError('invalid change view')
        return data
    if isinstance(data, dict) and data.get('kind') == 'queue':
        if (set(data) - {'reused', 'restart', 'save_rounds'} != {'kind', 'first', 'second', 'groups', 'rows', 'batches', 'digest'}
                or 'save_rounds' in data and data['save_rounds'] is not True
                or not isinstance(data['groups'], list) or not 1 <= len(data['groups']) <= 32
                or not all(isinstance(s, str) and 1 <= len(s) <= 253 and s.isprintable()
                           for s in [data['first'], data['second'], *data['groups']])
                or len(set(data['groups'])) != len(data['groups']) or data['first'] == data['second']
                or type(data['batches']) is not int or not 1 <= data['batches'] <= 32
                or type(data['rows']) is not int or not data['batches'] <= data['rows'] <= 30 * data['batches']
                or 'reused' in data and (type(data['reused']) is not int or not 0 <= data['reused'] <= 3 * data['rows'])
                or 'restart' in data and ('reused' not in data or type(data['restart']) is not int
                                          or not 1 <= data['restart'] <= data['batches'])
                or not isinstance(data['digest'], str) or not re.fullmatch('[a-f0-9]{64}', data['digest'])):
            raise ValueError('invalid queue')
        return data
    if isinstance(data, dict) and data.get('kind') == 'dns':
        if (set(data) != {'kind','first','second','domain','resolver','record','secure','repeat'}
                or type(data['secure']) is not bool or type(data['repeat']) is not bool
                or data['record'] not in ('A','AAAA') or data['first'] == data['second']
                or not all(isinstance(data[k], str) and re.fullmatch(r'[A-Za-z0-9._-]{1,15}', data[k])
                           for k in ('first','second'))
                or not isinstance(data['domain'], str) or not re.fullmatch(r'[a-z0-9.-]{1,253}', data['domain'])
                or not isinstance(data['resolver'], str) or not re.fullmatch(r'[0-9.]{7,15}', data['resolver'])):
            raise ValueError('invalid DNS query')
        return data
    if isinstance(data, dict) and data.get('kind') == 'domain':
        if (set(data) != {'kind', 'first', 'second', 'domain', 'control'}
                or not all(isinstance(v, str) and 1 <= len(v) <= 253 and v.isascii() and v.isprintable()
                           for v in data.values())
                or data['first'] == data['second'] or data['domain'] == data['control']):
            raise ValueError('invalid single check')
        return data
    if isinstance(data, dict) and data.get('kind') == 'batch':
        if (set(data) != {'kind', 'first', 'second', 'group', 'seconds', 'selected'}
                or not isinstance(data['selected'], list) or not 1 <= len(data['selected']) <= 30
                or not all(isinstance(s, str) and 1 <= len(s) <= 253 and s.isprintable()
                           for s in [data['first'], data['second'], data['group'], *data['selected']])
                or type(data['seconds']) is not int or not 60 <= data['seconds'] <= 1800):
            raise ValueError('invalid batch')
        return data
    if (not isinstance(data, dict) or data.get('simulation') is not True
            or set(data) != {'simulation', 'domain', 'group', 'interface', 'rows_used'}
            or type(data['rows_used']) is not int or not 0 <= data['rows_used'] < 300
            or not all(isinstance(data[k], str) for k in ('domain', 'group', 'interface'))):
        raise ValueError('invalid view')
    return data


def main():
    data = parse_view(sys.stdin.buffer.read(16385))
    if data.get('kind') in ('batch', 'domain', 'queue', 'change', 'dns') and (os.name != 'posix' or os.geteuid() == 0
                                        or os.getegid() == 0 or 0 in os.getgroups()):
        raise PermissionError('non-root panel required')
    with Panel(data) as server:
        print('http://' + server.host + '/  Login: viewer  Password: ' + server.password, file=sys.stderr, flush=True)
        decision = server.wait()
    print(decision, flush=True)


if __name__ == '__main__':
    main()
