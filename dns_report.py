"""Private offline rendering of one DNS comparison, without access to the observed sites."""
import argparse
from datetime import datetime, timezone
from html import escape as text
from pathlib import Path

from dns_compare import read_dns_comparison
from private_file import write_private_new


def display_time(value):
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is not None:
            return stamp.astimezone(timezone.utc).strftime('%d.%m.%Y · %H:%M:%S UTC')
    except (ValueError, OverflowError):
        pass
    return text(value)


def section(dns_comparison, *, standalone=False):
    observations = []
    from dns_compare import dns_advice
    advice = dns_advice(dns_comparison['results'])
    guidance = ''
    if advice:
        guidance = ('<p><strong>Сначала проверьте DNS.</strong> Через <code>' +
                    text(advice['nxdomain_interface']) + '</code> сервер вернул NXDOMAIN '
                    '(имя не найдено), а через <code>' + text(advice['address_interface']) +
                    '</code> тот же сервер вернул публичный адрес. Повторите проверку через защищённый DNS. '
                    'Если сайт с правильным адресом работает напрямую, достаточно исправить DNS для домена. '
                    'Добавлять его в VPN по этому признаку не нужно.</p>')
    series = dns_comparison.get('dns_series_state')
    if advice and all((item.get('tls_result') or {}).get('public_answer') is True
                      for row in dns_comparison.get('rounds', [dns_comparison]) for item in row['results']):
        guidance = guidance.replace('Повторите проверку через защищённый DNS.',
                                    'Защищённый DNS вернул публичный адрес по обоим путям.')
    if series == 'consistent_difference':
        guidance = '<p>Разница повторилась на одном подключении во всех трёх раундах.</p>' + guidance
    elif series:
        guidance = '<p>' + {
            'expired': 'Замеры устарели или часы расходятся. Повторите проверку DNS.',
            'unstable_difference': 'Разница в DNS непостоянна. Оставьте маршруты без изменений и проверьте позже.',
            'inconclusive': 'Серия не выявила устойчивого расхождения NXDOMAIN и публичного адреса.'
        }[series] + '</p>'
    for number, row in enumerate(dns_comparison.get('rounds', [dns_comparison]), 1):
        values = []
        for item in row['results']:
            warning = True
            if 'error' in item:
                status = label = 'ошибка: ' + item['error']
            else:
                result = item['result']
                status = label = 'код DNS: ' + str(result['rcode'])
                if result['truncated']:
                    label = 'ответ усечён'
                elif result['rcode'] == 3:
                    label = 'имя не найдено (NXDOMAIN)'
                elif result['rcode'] == 2:
                    label = 'ошибка сервера (SERVFAIL)'
                elif result['rcode'] == 0 and result.get('public_answer') is True:
                    label = 'получен публичный адрес'
                    warning = False
                elif result['rcode'] == 0 and result.get('public_answer') is False:
                    label = 'публичного адреса этого типа нет'
                if label != status:
                    status += ' · ' + label
            secure = ''
            if 'tls_error' in item:
                secure = 'не проверен'
            elif 'tls_result' in item:
                tls = item['tls_result']
                if tls['public_answer']:
                    secure = 'вернул публичный адрес'
                elif tls['truncated']:
                    secure = 'ответ усечён'
                else:
                    secure = 'без публичного адреса, код ' + str(tls['rcode'])
            if standalone:
                values.append('<li><b>' + text(item['interface']) +
                              '</b><dl><dt>Обычный DNS</dt><dd class="' + ('warn' if warning else '') +
                              '">' + text(label) + '</dd>' +
                              ('<dt>Защищённый DNS</dt><dd>' + text(secure) + '</dd>' if secure else '') +
                              '</dl></li>')
            else:
                if secure:
                    status += ' · защищённый DNS ' + secure
                values.append('<li>' + text(item['interface']) + ': ' + text(status) + '</li>')
        if series:
            observations.append('<h3>Раунд ' + str(number) + '</h3><p>' + display_time(row['created_at']) + '</p>')
        observations.append('<ul>' + ''.join(values) + '</ul>')
    if standalone:
        return ('<section><p class="meta">Сервер ' + text(dns_comparison['resolver']) + ' · ' +
                text(dns_comparison['question_type']) + '<br>' + display_time(dns_comparison['created_at']) +
                '</p>' + guidance + '<h2>Ответы по подключениям</h2>' + ''.join(observations) + '</section>')
    return ('<section><h2>Сохранённое сравнение DNS</h2><p>' + text(dns_comparison['domain']) + ' (' +
                   text(dns_comparison['question_type']) + '), резолвер: ' + text(dns_comparison['resolver']) +
                   ', время: ' + display_time(dns_comparison['created_at']) +
                   '. Результат из локального файла, самостоятельно панель его не проверяла. '
                   'Данные ответа и фактический путь не подтверждены.</p>' + guidance + ''.join(observations) + '</section>')


def document(path, expected=None):
    data = read_dns_comparison(path, expected=expected)
    return """<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Проверка DNS · Keenetic Smart Routing</title>
<style>
body{background:#101820;color:#f1f5fa;font:1rem/1.55 system-ui,sans-serif;margin:0}
main{width:min(48rem,90%);margin:2rem auto;overflow-wrap:anywhere}
header,strong,code{color:#8ce4cf}
header{letter-spacing:.1em;font-size:.8rem}h1{font-size:clamp(1.6rem,6vw,2.4rem);line-height:1.15}
h2{font-size:1.3rem}h3{margin-bottom:0}h3+p{margin-top:0;font-size:.93rem}
ul{list-style:none;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,19rem),1fr));gap:.8rem}
dl{margin:.5rem 0 0}dt,.meta{color:#b6c8d6;font-size:.88rem}dd{margin:0 0 .45rem}.warn{color:#ffc991}
li b{display:block;border-bottom:1px solid #375161;padding-bottom:.5rem}li{padding:1rem;margin:.5rem 0;background:#1a2c39;border-radius:.75rem}
footer{color:#b6c8d6;padding-top:1.1rem;border-top:1px solid #375161}
@media print{body,main,li,header,strong,code,footer{background:white;color:black}li{break-inside:avoid}}
</style></head><body><main><header>KEENETIC SMART ROUTING</header><h1>""" + text(data['domain']) + """</h1>""" + section(data, standalone=True) + """
<footer>Отчёт отражает момент проверки. Текущий маршрут и источник ошибки не установлены.
Настройки сети не изменены.</footer></main></body></html>"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('comparison', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    try:
        write_private_new(args.out, document(args.comparison), sync=True)
    except FileExistsError:
        parser.error('Choose an unused path.')
    except (OSError, ValueError, RecursionError, TypeError, OverflowError):
        parser.error('Check comparison data and output folder.')


if __name__ == '__main__':
    main()
