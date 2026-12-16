"""Read-only, synthetic examples evaluated by the same comparison logic as local reports."""
from datetime import datetime, timedelta, timezone
from html import escape

from control_review import assess, review_candidate, DeferredCandidate

CASES = {
    'recovery': ('Доступ вернулся', ('reset', 'reset', 200), (200, 200, 200)),
    'outage': ('Общий сбой', ('reset', 'reset', 'reset'), (200, 503, 200)),
    'denied': ('Отказ HTTP 403', (403, 403, 403), (200, 200, 200)),
    'unstable': ('Ошибки меняются', ('reset', 'timeout', 'reset'), (200, 200, 200)),
    'shared': ('Выходы совпали', ('reset', 'reset', 'reset'), (200, 200, 200)),
    'expired': ('Замеры устарели', ('reset', 'reset', 'reset'), (200, 200, 200)),
    'persistent': ('Повторяющийся сброс', ('reset', 'reset', 'reset'), (200, 200, 200)),
}
LABELS = {'reset': 'Сброс соединения', 'timeout': 'Истекло время ожидания'}
REASONS = {
    'exits': 'В 12:05 оба интерфейса показали один внешний IP. Даже при разных ответах сайта сравнение ненадёжно. Проверьте разделение маршрутов и повторите серию.',
    'expired': 'Сейчас 12:21. Последний запрос к сайту был в 12:10. Прошло больше десяти минут, за это время доступ мог восстановиться. Нужны свежие замеры.',
    'first_interface_responded': 'При третьей проверке главная страница ответила по первому пути. Дайте сервису поработать без изменения маршрута.',
    'control_unhealthy': 'Вторая проверка контрольного сайта тоже завершилась ошибкой. Проверьте подключение и доступность контрольного сайта. Общий сбой возможен, его причина пока неизвестна.',
    'http_policy_review': 'Сайт вернул HTTP 403. Так может отвечать сам сервис. Проверьте условия доступа, учётную запись и регион вручную.',
    'insufficient_target_evidence': 'Ошибки менялись. Повторите проверку позже, когда сеть будет работать стабильно.',
    'transport_review': 'Три сброса с интервалом пять минут. По второму пути и на контрольном сайте ответы успешны. Стоит проверить домен и пересечения с действующими правилами.',
}


def example(case):
    title, target_values, control_values = CASES[case]
    base = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    now = (base + timedelta(minutes=11)).isoformat()

    def series(name, address, values, shift):
        items = []
        for i, value in enumerate(values):
            attempt = ({'http_status': value} if isinstance(value, int) else
                       {'error': 'ConnectionResetError' if value == 'reset' else 'TimeoutError'})
            items.append(dict(domain=name, target_address=address, automatic_route_change=False,
                              started_at=(base + timedelta(minutes=5*i, seconds=shift)).isoformat(),
                              egress_distinct=True, observations=[
                                  dict(interface='wan', egress_stable=True, attempts=[attempt]),
                                  dict(interface='vpn', egress_stable=True, attempts=[{'http_status': 200}])]))
        return dict(context_label='demo', comparisons=items, network_changes=False,
                    automatically_approved=False, error_type=None)

    target = series('target.example', '8.8.8.8', target_values, 0)
    reference = series('reference.example', '1.1.1.1', control_values, 20)
    if case == 'shared':
        target['comparisons'][1]['egress_distinct'] = False
    elif case == 'expired':
        now = (base + timedelta(minutes=21)).isoformat()
    decision = assess(target, [reference], now)
    try:
        review_candidate(dict(target, control_series=reference), 'target.example', 'demo', 'wan', 'vpn', now)
        passed = True
    except DeferredCandidate as exc:
        decision['deferred_reason'] = str(exc)
        passed = False
    return title, decision, passed


def render_case(key):
    title, decision, passed = example(key)
    nav = ''.join('<a href="/examples/' + case + '"' +
                  (' aria-current="page"' if key == case else '') + '>' + escape(values[0]) + '</a>'
                  for case, values in CASES.items())
    def display(value):
        return LABELS.get(value, 'HTTP ' + str(value))
    rows = []
    for i, (target, ref) in enumerate(zip(CASES[key][1], CASES[key][2])):
        rows.append('<section><strong>12:%02d</strong><dl><dt>Сайт напрямую</dt><dd>%s</dd>'
                    '<dt>Сайт через VPN</dt><dd>HTTP 200</dd><dt>Контроль напрямую</dt><dd>%s</dd>'
                    '<dt>Контроль через VPN</dt><dd>HTTP 200</dd></dl></section>' %
                    (5*i, display(target), display(ref)))
    verdict = 'Перейти к ручной сверке' if passed else 'Отложить заявку'
    return ('<style>.rounds{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,220px),1fr));gap:.8rem}'
            '.rounds section{padding:1rem;background:#19303b;border-radius:.9rem}.rounds dt{font-size:.87rem;color:#c3d6e0}'
            '.rounds dd{margin:0 0 .7rem}.rounds strong{color:#91efdc}.review a[aria-current]{background:#176857;color:white}'
            '</style><nav class="review"><a href="/maintenance">К ревизии</a><a href="/">К панели</a></nav>'
            '<h1>Почему сканер откладывает заявку</h1><p>Учебные примеры. Все ответы вымышлены. '
            'Выберите ситуацию, чтобы увидеть результат проверки.</p><nav class="review">' + nav +
            '</nav><h2>' + escape(title) + '</h2><strong>' + verdict + '</strong><p>' +
            escape(REASONS[decision.get('deferred_reason', decision['state'])]) + '</p><div class="rounds">' + ''.join(rows) +
            '</div><p>Здесь показан разбор готовой истории. При реальном запуске сканер может остановиться '
            'раньше, например при отказе контрольного сайта. Причина отказа и реальный маршрут не установлены. '
            'В демо запросов к сайтам и изменений настроек нет.</p>')


def render_cycle(*, offline=False):
    """Run a complete rehearsal using fixed synthetic names and temporary copies."""
    from manual_apply import prepare, proposal
    from rehearsal import rehearse
    snapshot = dict(network_changes=False, groups=[
        dict(name='demo', entries=['photos.example', 'music.example'], excluded_entries=[],
             routes=[dict(interface='DemoVPN')])])
    data = proposal(prepare(snapshot, 'demo', 'DemoVPN', 'news.example'))
    result = rehearse(snapshot, data)
    if not result['return_verified_on_copy'] or result['network_changes']:
        raise ValueError('incomplete rehearsal')
    steps = [
        ('Добавили домен', 'Прямое соединение несколько раз прерывалось. После проверки пользователь '
         'направил news.example через VPN. Сканер сохранил исходный список и квитанцию добавления.', True),
        ('Исключили из VPN', 'Позже сайт и контрольный адрес стабильно отвечали. Пользователь проверил '
         'нужную функцию и подтвердил исключение. Для возврата нужны копия перед исключением и квитанция удаления.', False),
        ('Вернули одну запись', 'Оказалось, что без VPN перестал работать вход. Сканер сверил квитанцию '
         'с копией и вернул только news.example. Остальные строки сохранились.', True),
        ('Проверили отмену возврата', 'На копии для проверки использовали новую квитанцию и ещё раз отменили '
         'добавление. Итог совпал с исходным списком. В обычной работе этот шаг не нужен.', False)]
    cards = []
    for index, (title, text, present) in enumerate(steps, 1):
        names = list(snapshot['groups'][0]['entries'])
        if present:
            names.append(result['domain'])
        cards.append('<details class="info"' + (' open' if index == 1 else '') + '><summary>' +
                     str(index) + '. ' + title + ' · записей ' + str(len(names)) + '</summary><p>' + text +
                     '</p><p>Через VPN идут</p><ul>' +
                     ''.join('<li><code>' + escape(name) + '</code></li>' for name in names) + '</ul></details>')
    heading = ('<h2 id="restore">Как вернуть домен</h2>' if offline else
               '<nav class="review"><a href="/maintenance">К ревизии</a></nav><h1>Как вернуть домен</h1>')
    return (heading +
            '<p>Демонстрация на вымышленных данных. Раскройте шаги, чтобы сравнить списки. '
            'Исходно через VPN направлены photos.example и music.example.</p>' + ''.join(cards) +
            '<p>Все четыре операции проверены на временной копии. Запросов к сайтам и роутеру не было. '
            'Сценарий с отказом входа вымышлен. Сканер не проверяет вход в ваш аккаунт.</p>')


def sample_summary():
    from pathlib import Path
    from tempfile import TemporaryDirectory
    from dashboard import maintenance_summary, read_maintenance_report
    from demo_dashboard import demo_files
    now = datetime.now(timezone.utc)
    with TemporaryDirectory() as work:
        _, report = demo_files(Path(work), now)
        batch = read_maintenance_report(report, now.isoformat())
        return maintenance_summary(batch)


def queue_example():
    """Render two ordered synthetic batches through the same offline validator as a real report."""
    import json
    from pathlib import Path
    from tempfile import TemporaryDirectory
    from audit_report import render_report
    from demo_dashboard import demo_files
    from private_file import write_private_new
    end = datetime(2026, 12, 16, 12, tzinfo=timezone.utc)
    with TemporaryDirectory() as work:
        root = Path(work)
        snapshot, first = demo_files(root, end - timedelta(minutes=12))
        data = json.loads(first.read_bytes())
        template = data['results'][2]['comparisons']
        data.update(created_at=end.isoformat(), source_group='demo-2', results=[], skipped_special_or_invalid=0)
        for index, name in enumerate(('media.example', 'recovered.example', 'updates.example')):
            items = [dict(item, domain=name,
                          started_at=(end - timedelta(minutes=11-5*i) + timedelta(seconds=index*2)).isoformat())
                     for i, item in enumerate(template)]
            data['results'].append(dict(domain=name, comparisons=items, error_type=None))
        second = root / 'second.json'
        write_private_new(second, json.dumps(data))
        return render_report(snapshot, [first, second], end, demo=True, protected={'media.example'})


def dns_example():
    """Use the same comparison decision as the CLI without issuing any requests."""
    from dns_compare import dns_advice
    positive = dict(truncated=False, rcode=0, public_answer=True, advertised_answer_count=2)
    negative = dict(truncated=False, rcode=3, public_answer=False, advertised_answer_count=0)
    rows = [dict(interface='direct', result=positive, tls_result=positive),
            dict(interface='vpn', result=negative, tls_result=positive)]
    advice = dns_advice(rows)
    if not advice or advice['nxdomain_interface'] != 'vpn' or advice['automatic_route_change']:
        raise ValueError('unexpected DNS example')
    return ('<section id="dns"><h2>Сайт работает, но браузер не находит адрес</h2>'
            '<p>Допустим, браузер пишет NXDOMAIN при открытии news.example. Это значит, что сервер DNS '
            'сообщил об отсутствии имени. Сравним ответы одного сервера по двум подключениям.</p>'
            '<ol><li><strong>Напрямую</strong>Обычный и защищённый DNS возвращают адрес.</li>'
            '<li><strong>Через VPN</strong>Обычный DNS сообщает, что имени нет. Защищённый возвращает адрес.</li>'
            '<li><strong>Проверка сайта</strong>С полученным адресом сайт открывается напрямую. '
            'Браузер принимает сертификат сайта.</li></ol>'
            '<p><strong>Решение в этом примере</strong> — использовать защищённый DNS для этого имени. '
            'Сам сайт можно оставить на прямом подключении. Сканер не меняет настройки и не определяет, '
            'кто сформировал ошибочный ответ.</p></section>')


def offline_page():
    """Standalone, no scripts, external resources, examples of real hosts or session data."""
    cards = []
    for index, key in enumerate(CASES, 1):
        title, decision, passed = example(key)
        badge = 'Ручная сверка' if passed else 'Отложить'
        rows = []
        for i, (value, control) in enumerate(zip(CASES[key][1], CASES[key][2])):
            def cell(code):
                label = LABELS.get(code, 'HTTP ' + str(code))
                return '<td class="' + ('ok' if code == 200 else 'err') + '">' + escape(label) + '</td>'
            rows.append('<tr><th scope="row">12:%02d</th>' % (i * 5) +
                        cell(value) + cell(200) + cell(control) + cell(200) + '</tr>')
        cards.append('<details' + (' open' if index == 1 else '') + '><summary><span>' + f'{index:02d}' +
                     '</span><b>' + escape(title) + '</b><small class="' + ('ok' if passed else 'err') + '">' +
                     badge + '</small></summary><div><p>' + escape(REASONS[decision.get('deferred_reason', decision['state'])]) +
                     '</p><table><caption>Ответы в трёх раундах</caption><thead><tr><th rowspan="2">Время</th>'
                     '<th colspan="2">Проверяемый сайт</th><th colspan="2">Контрольный сайт</th></tr>'
                     '<tr><th>Напрямую</th><th>VPN</th><th>Напрямую</th><th>VPN</th></tr></thead><tbody>' +
                     ''.join(rows) + '</tbody></table></div></details>')
    return """<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Как сканер проверяет сбои · Keenetic Smart Routing</title>
<style>
*{box-sizing:border-box}body{background:#0d151e;color:#edf4fc;font:16px/1.55 system-ui,sans-serif;margin:0}
main{width:min(920px,94%);margin:clamp(1rem,5vw,4rem) auto}
header{padding:1rem 0 1.2rem}header b,summary span{color:#8eddd1;font:600 .85rem ui-monospace,monospace}
h1{font-size:clamp(1.7rem,5vw,2.7rem);line-height:1.15;letter-spacing:-.03em;margin:.8rem 0}
ol{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,235px),1fr));gap:1rem;padding:0;list-style:none}
li{border-top:2px solid #49877f;padding:.7rem 0;color:#c5d5e6}li strong{display:block;color:#edf4fc;margin-bottom:.3rem}
h2{font-size:1.2rem;margin:1.5rem 0 .4rem}
p{max-width:76ch;color:#c5d5e6}details{background:#162634;border:1px solid #294152;border-radius:1rem;margin:.75rem 0}
summary{display:flex;align-items:center;padding:1.1rem;cursor:pointer;gap:.9rem;flex-wrap:wrap}
summary::after{content:'+';font-size:1.3rem}details[open] summary::after{content:'−'}
summary b{flex:1}summary small{background:#101d29;padding:.3rem .6rem;border-radius:.5rem;font-weight:600}
summary:hover b{color:#a7e7dc}summary:focus-visible{outline:2px solid #95ecdc;border-radius:1rem}
div{padding:0 1.2rem 1.2rem}div p{margin-top:0}table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:.94rem}
caption{text-align:left;color:#c5d5e6;padding:.4rem 0}td,th{text-align:center;border:1px solid #375161;padding:.5rem .3rem;overflow-wrap:anywhere}
th{background:#10202d;font-weight:500}th[rowspan]{width:13%}.ok{color:#97efd2}.err{color:#ffcd97}
nav{display:flex;flex-wrap:wrap;gap:.8rem}a{color:#8eddd1}
details>p,details>ul{margin:0 1rem 1rem}details>ul{padding:0;list-style:none}code{overflow-wrap:anywhere}
footer{padding:.5rem;color:#adc1d4;font-size:.92rem}
@media(max-width:600px){summary{gap:.5rem;padding:.8rem}summary small{order:4;margin-left:1.7rem}
summary b{min-width:72%}div{padding:0 .6rem .9rem}table{font-size:clamp(.65rem,2.6vw,.8rem)}
td,th{padding:.45rem .1rem}th[rowspan]{width:14%}}
@media print{body,main,details,th,summary small{background:white;color:black}details{break-inside:avoid}
p,.err,.ok,footer,caption,header b,summary span{color:black}summary::after{display:none}}
</style></head><body><main><header><b>KEENETIC SMART ROUTING / ДЕМО</b>
<h1>Когда стоит проверить маршрут</h1>
<p>Один сбой ещё ничего не говорит о блокировке. Сканер помогает решить, стоит ли отправлять домен на ручную проверку для добавления в VPN.</p>
<ol><li><strong>1. Заметить сбой</strong>Наблюдатель отмечает проблемы с DNS. Можно и самому указать домен. Запись в очереди не меняет маршрут.</li>
<li><strong>2. Сравнить два пути</strong>По запросу сканер открывает главную страницу напрямую и через VPN. Второй сайт помогает заметить общий сбой.</li>
<li><strong>3. Проверить повторно</strong>В строгом режиме нужны три пары замеров с интервалами от пяти минут. Если доступ вернулся, заявка откладывается.</li></ol>
<nav><a href="#cases">Примеры сбоев</a><a href="#dns">Ошибка DNS</a><a href="#results">Результаты ревизии</a><a href="#restore">Возврат домена</a></nav>
<h2 id="cases">Как меняется решение</h2>
<p>Раскройте любой пример. HTTP 200 означает, что страница ответила. Видео, звонки и вход в аккаунт могут работать иначе.</p></header>""" + ''.join(cards) + dns_example() + """
<section id="results"><h2>Что делать с уже добавленными доменами</h2>
<p>Пример проверки трёх записей. Раскройте рекомендацию, чтобы увидеть причину и адрес сайта.</p>
""" + sample_summary() + '</section>' + render_cycle(offline=True) + """
<h2>Как попробовать панель</h2>
<p>Для просмотра этой страницы ничего устанавливать не нужно. Если хотите попробовать панель, распакуйте архив на ПК. Нужен Python 3.9 или новее.</p>
<ol><li><strong>1. Запустите демо</strong>В Windows откройте Start-Demo.cmd. В Linux из папки проекта выполните <code>python3 demo_dashboard.py</code>.</li>
<li><strong>2. Откройте показанный адрес</strong>Скопируйте его из окна в браузер на том же компьютере. Введите логин viewer и временный пароль из окна. Не пересылайте пароль.</li>
<li><strong>3. Попробуйте ревизию</strong>Откройте «Расписание» или «Как вернуть домен». Через десять минут демо закроется. Для досрочной остановки нажмите Ctrl+C в окне запуска.</li></ol>
<p>Если браузер не подключается, проверьте, что окно запуска открыто. При повторном запуске адрес и пароль могут измениться.</p>
<footer>Все данные вымышлены. При реальном сбое контрольного сайта проверка может остановиться раньше.
Даже три одинаковых отказа не устанавливают причину блокировки. Перед добавлением домена нужно проверить его назначение,
пересечения и маршрут. Эта страница работает без сети и не меняет настройки.</footer></main></body></html>"""


if __name__ == '__main__':
    import argparse
    from pathlib import Path
    from private_file import write_private_new
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    write_private_new(parser.parse_args().out, offline_page())
