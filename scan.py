#!/usr/bin/env python3
# SNAKE-SCAN v1.2 :: интерактивный сканер + анализ уязвимостей + детектор ловушек
import socket, argparse, json
from datetime import datetime
from pathlib import Path
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor

GREEN, YELLOW, RED, CYAN, GREY, END = ("\033[92m", "\033[93m", "\033[91m",
                                       "\033[96m", "\033[90m", "\033[0m")

ART = r"""
          /^\/^\
        _|__|  O|
   \/  /     /~~\___/
    \_/          /
    /     \_____/
    S N A K E - S C A N  v1.2
    port scanner + vuln analyzer
    white-hat edition
"""

# порт: имя, риск, что это, что делать
PORT_DB = {
    20: dict(name="FTP-data", risk="low", what="Канал данных FTP, напрямую почти не используется.", advice="Если FTP не нужен — выключить."),
    21: dict(name="FTP", risk="critical", what="Передача файлов; пароли летят открытым текстом.", advice="Отключить FTP или заменить на SFTP."),
    22: dict(name="SSH", risk="medium", what="Удалённый доступ к терминалу.", advice="Отключить вход по паролю, использовать только ключи."),
    23: dict(name="Telnet", risk="critical", what="Устаревший удалённый доступ без шифрования.", advice="Немедленно закрыть, перейти на SSH."),
    25: dict(name="SMTP", risk="medium", what="Отправка почты.", advice="Проверить, что сервер не open relay."),
    53: dict(name="DNS", risk="medium", what="Разрешение имён сайтов.", advice="Запретить рекурсию для чужих адресов."),
    80: dict(name="HTTP", risk="low", what="Веб-интерфейс: страницы, админки.", advice="Настроить редирект на HTTPS."),
    110: dict(name="POP3", risk="medium", what="Получение почты без шифрования.", advice="Перейти на POP3S (порт 995)."),
    135: dict(name="RPC", risk="high", what="Службы Windows — снаружи не нужен.", advice="Закрыть файрволом."),
    139: dict(name="NetBIOS", risk="high", what="Сетевые папки Windows.", advice="Закрыть файрволом."),
    143: dict(name="IMAP", risk="medium", what="Почта без шифрования.", advice="Перейти на IMAPS (порт 993)."),
    161: dict(name="SNMP", risk="high", what="Управление устройствами; часто со стандартными паролями.", advice="Сменить пароли, ограничить по IP."),
    443: dict(name="HTTPS", risk="low", what="Веб по защищённому каналу.", advice="Проверить TLS и сертификат."),
    445: dict(name="SMB", risk="critical", what="Общий доступ к файлам Windows; через него шёл WannaCry.", advice="Закрыть доступ из сети — обязательно."),
    465: dict(name="SMTPS", risk="low", what="Отправка почты с шифрованием.", advice="Оставить только с аутентификацией."),
    587: dict(name="SMTP-sub", risk="medium", what="Отправка почты клиентами.", advice="Требовать аутентификацию и TLS."),
    631: dict(name="IPP", risk="medium", what="Сетевые принтеры.", advice="Закрыть, если принтеры не в общем доступе."),
    873: dict(name="rsync", risk="high", what="Синхронизация файлов; часто без пароля.", advice="Закрыть или включить аутентификацию."),
    1080: dict(name="SOCKS", risk="high", what="Прокси-сервер.", advice="Открытый прокси быстро находят боты — закрыть."),
    1433: dict(name="MS SQL", risk="high", what="База данных Microsoft SQL Server.", advice="Не показывать наружу, доступ только из VPN."),
    1723: dict(name="PPTP VPN", risk="high", what="Устаревший протокол VPN.", advice="Перейти на WireGuard или OpenVPN."),
    2049: dict(name="NFS", risk="high", what="Сетевые файловые системы Unix.", advice="Ограничить по IP, не показывать наружу."),
    3000: dict(name="Node/стенд", risk="medium", what="Часто отладочный веб-сервер разработчика.", advice="Убедиться, что это не отладка снаружи."),
    3128: dict(name="Squid", risk="high", what="HTTP-прокси.", advice="Закрыть для чужих адресов."),
    3306: dict(name="MySQL", risk="high", what="База данных.", advice="Ограничить по IP, требовать пароль."),
    3389: dict(name="RDP", risk="critical", what="Удалённый рабочий стол Windows; магнит для перебора паролей.", advice="VPN + ограничение по IP, включить NLA."),
    5000: dict(name="Flask/стенд", risk="medium", what="Часто отладочный веб-сервер.", advice="Не держать отладку в общей сети."),
    5432: dict(name="PostgreSQL", risk="high", what="База данных.", advice="Ограничить по IP, сложный пароль."),
    5555: dict(name="ADB", risk="critical", what="Отладка Android: полный доступ к устройству.", advice="Закрыть обязательно."),
    5900: dict(name="VNC", risk="high", what="Удалённое управление экраном.", advice="Только через VPN, сложный пароль."),
    6379: dict(name="Redis", risk="critical", what="База-кэш; без пароля даёт доступ ко всей системе.", advice="Пароль + файрвол, не показывать наружу."),
    6667: dict(name="IRC", risk="medium", what="Чат-система.", advice="Закрыть, если чаты не нужны."),
    8000: dict(name="HTTP-alt", risk="medium", what="Веб-сервер на нестандартном порту.", advice="Выяснить, что это, и закрыть, если не нужен."),
    8080: dict(name="HTTP-alt", risk="medium", what="Часто админ-панели и прокси.", advice="Проверить, что это не админка, закрыть по IP."),
    8443: dict(name="HTTPS-alt", risk="medium", what="Веб по TLS на нестандартном порту.", advice="Выяснить, что это за сервис."),
    8888: dict(name="Jupyter", risk="high", what="Ноутбуки для кода; часто без пароля.", advice="Закрыть или защитить токеном."),
    9000: dict(name="PHP-FPM", risk="high", what="Обработчик PHP — снаружи не нужен.", advice="Закрыть файрволом."),
    9200: dict(name="Elasticsearch", risk="high", what="Поисковая база; частые утечки данных.", advice="Включить аутентификацию, закрыть."),
    27017: dict(name="MongoDB", risk="critical", what="База данных; без пароля — публичная утечка.", advice="Пароль + закрыть наружу."),
    32400: dict(name="Plex", risk="low", what="Медиасервер.", advice="Ок, если открыт сознательно."),
}
DEFAULT_PORTS = sorted(PORT_DB)
WEIGHTS = {"critical": 100, "high": 50, "medium": 20, "low": 5}
RISK_COLORS = {"critical": "#ff2a6d", "high": "#ffb000", "medium": "#f5ff00",
               "low": "#05ffa1", "good": "#05ffa1", "trap": "#00e5ff",
               "unknown": "#00ff41"}
COMMON_PORTS = [
    (21, "FTP — передача файлов (устарел, так снаружи не открывают)"),
    (22, "SSH — безопасный удалённый доступ к терминалу"),
    (25, "SMTP — отправка почты"),
    (53, "DNS — превращает имена сайтов в IP-адреса"),
    (80, "HTTP — сайты без шифрования"),
    (443, "HTTPS — сайты с шифрованием"),
    (445, "SMB — сетевые папки Windows"),
    (3306, "MySQL — базы данных"),
    (3389, "RDP — удалённый рабочий стол Windows"),
    (8080, "HTTP-alt — админки, прокси, тестовые серверы"),
]
OUT = Path(__file__).parent / "docs"


def probe(ip, port, timeout):
    try:
        for _ in range(2):  # двойная проверка против ложных срабатываний
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((ip, port)) != 0:
                    return None
        banner = ""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            try:
                s.settimeout(0.8)
                if port in (80, 3000, 5000, 8000, 8080, 8888, 9000):
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                data = s.recv(256)
                banner = data.decode("utf-8", "replace").strip().split("\n")[0][:80]
            except OSError:
                pass
        return {"port": port, "banner": banner}
    except OSError:
        return None


def scan(ip, ports, timeout):
    print(f"[*] Сканирую {ip}: {len(ports)} портов…")
    found = []
    with ThreadPoolExecutor(max_workers=100) as pool:
        for r in pool.map(lambda p: probe(ip, p, timeout), ports):
            if r:
                found.append(r)
                print(f"  {GREEN}[+]{END} {r['port']} OPEN  {GREY}{r['banner'][:50]}{END}")
    return sorted(found, key=lambda x: x["port"])


def analyze(open_ports, scanned_count):
    closed = [p for p in DEFAULT_PORTS if p not in {f["port"] for f in open_ports}]

    # ДЕТЕКТОР ЛОВУШКИ: отвечает почти всё подряд и баннеры пустые
    if scanned_count >= 15 and len(open_ports) >= scanned_count * 0.6 \
            and all(not f["banner"] for f in open_ports):
        return dict(level="trap",
            summary=("Отвечает почти каждый проверенный порт, а баннеров нет. Так не живут настоящие "
                     "сервисы. Два объяснения: 1) honeypot — намеренная ловушка ИБ, сеть-приманка для "
                     "изучения действий злоумышленников; 2) ложное срабатывание — роутер, прокси или "
                     "фаервол формально принимает любые соединения."),
            findings=[], closed=[], recommendations=[
                "Не взаимодействуй с открытыми портами дальше: на настоящих honeypot любые активные действия фиксируются.",
                "Проверь на роутере проброс портов: если там пусто — это артефакт сети, а не реальные сервисы.",
                "Попробуй перепроверить с другим таймаутом: python scan.py IP --timeout 2",
                "Сверь результат с внешней проверкой портов, если сканируешь свой публичный адрес."])

    if not open_ports:
        return dict(level="good",
            summary="Ни один проверенный порт не отвечает: на соединения никто не слушает. Так и должно быть.",
            findings=[], closed=closed,
            recommendations=["Повторяй скан периодически — конфигурация сети меняется."])

    findings = []
    for item in open_ports:
        info = PORT_DB.get(item["port"], dict(
            name="Нестандартный порт", risk="medium",
            what="Порт вне списка известных сервисов — его кто-то слушает сознательно.",
            advice="Выяснить, что за сервис, и закрыть, если он не нужен."))
        findings.append({**item, **info})
    score = sum(WEIGHTS[f["risk"]] for f in findings)
    if score >= 100:
        level, summary = "critical", "Есть критически опасные открытые порты — в первую очередь закрыть их."
    elif score >= 50:
        level, summary = "high", "Серьёзные риски: часть сервисов стоит закрыть или ограничить."
    elif score >= 20:
        level, summary = "medium", "В целом нормально, но есть что улучшить."
    else:
        level, summary = "low", "Открыты только необязательные порты — хорошая конфигурация."
    groups = OrderedDict()
    for f in sorted(findings, key=lambda x: -WEIGHTS[x["risk"]]):
        groups.setdefault(f["advice"], []).append(f["port"])
    recs = [f"Порты {', '.join(map(str, ps))} — {adv}" if len(ps) > 1
            else f"Порт {ps[0]} — {adv}" for adv, ps in groups.items()]
    return dict(level=level, summary=summary, findings=findings,
                closed=closed, recommendations=recs)


def make_dashboard(data):
    a = data["analysis"]
    color = RISK_COLORS.get(a["level"], "#00ff41")
    rows = ""
    for f in a["findings"]:
        c = RISK_COLORS.get(f["risk"], "#00ff41")
        rows += (f"<tr><td class='glow'>{f['port']}</td>"
                 f"<td><b>{f['name']}</b><br><span class='what'>{f['what']}</span></td>"
                 f"<td class='glow' style='color:{c}'>{f['risk'].upper()}</td>"
                 f"<td class='dim'>{f['banner'] or '---'}</td></tr>")
    if not rows:
        rows = "<tr><td colspan='4' class='ok'>[ OK ] ОТКРЫТЫХ ПОРТОВ НЕ НАЙДЕНО</td></tr>"
    chips = "".join(f"<span class='chip'>{p} ✗ {PORT_DB[p]['name']}</span>"
                    for p in a["closed"])
    recs = "".join(f"<li>{r}</li>" for r in a["recommendations"])
    common = "".join(f"<tr><td class='glow'>{p}</td><td class='dim'>{w}</td></tr>"
                     for p, w in COMMON_PORTS)
    return f"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SNAKE-SCAN :: {data['target']}</title>
<style>
  body {{ background:#050a05; color:#00ff41; max-width:680px; margin:0 auto;
    padding:16px; font-family:'Courier New',monospace;
    text-shadow:0 0 6px rgba(0,255,65,.4) }}
  body::after {{ content:""; position:fixed; inset:0; pointer-events:none;
    background:repeating-linear-gradient(0deg, rgba(0,0,0,.2) 0 2px, transparent 2px 4px) }}
  pre {{ font-size:12px; line-height:1.25; overflow-x:auto;
    text-shadow:0 0 8px rgba(0,255,65,.6) }}
  h1 {{ font-size:17px; word-break:break-all }}
  .panel {{ border:1px solid #00ff41; border-radius:6px; padding:12px; margin:14px 0;
    box-shadow:0 0 10px rgba(0,255,65,.3), inset 0 0 20px rgba(0,255,65,.06) }}
  .verdict b {{ color:{color}; text-transform:uppercase; font-size:1.2em;
    text-shadow:0 0 12px {color} }}
  .note {{ font-size:12px; color:#0f8f2f; text-shadow:none }}
  table {{ border-collapse:collapse; width:100%; table-layout:fixed; margin-top:8px }}
  th,td {{ border:1px solid rgba(0,255,65,.4); padding:5px 6px; text-align:left;
    font-size:13px; word-break:break-word }}
  td:first-child,th:first-child {{ width:56px }}
  th {{ background:rgba(0,255,65,.12); font-size:12px; text-transform:uppercase }}
  .what {{ font-size:11px; color:#0f8f2f; text-shadow:none }}
  .dim {{ color:#0f8f2f; font-size:11px; text-shadow:none }}
  .chip {{ display:inline-block; border:1px solid rgba(0,255,65,.4); border-radius:10px;
    padding:2px 8px; margin:3px; font-size:11px; color:#0f8f2f; text-shadow:none }}
  .ok {{ text-align:center; color:#05ffa1; padding:12px }}
  .glow {{ text-shadow:0 0 8px currentColor }}
  li {{ margin:7px 0; font-size:13px; line-height:1.45; word-break:break-word }}
  footer {{ margin-top:20px; color:#0f8f2f; font-size:11px; text-shadow:none; text-align:center }}
</style></head><body>
<pre>{ART}</pre>
<h1>root@snake:~$ scan {data['target']}</h1>
<div class="panel verdict">[ ВЕРДИКТ ] уровень риска: <b>{a['level']}</b><br><br>
{a['summary']}<br><span class="note">Открытый порт — на нём живёт сервис и принимает соединения;
закрытый — соединения отклоняются, снаружи туда не попасть. Сканировать разрешено только свои
устройства: чужие серверы и сети трогать нельзя.</span></div>
<div class="panel">[ ОТКРЫТЫЕ ПОРТЫ ] :: {data['scanned_at']}
<table><tr><th>Порт</th><th>Сервис</th><th>Риск</th><th>Баннер</th></tr>{rows}</table></div>
<div class="panel">[ ИЗВЕСТНЫЕ ЗАКРЫТЫЕ ПОРТЫ ]<div class="chips">{chips}</div></div>
<div class="panel">[ РЕКОМЕНДАЦИИ ПО ЗАЩИТЕ ]<ol>{recs}</ol></div>
<div class="panel">[ СПРАВКА: САМЫЕ ЧАСТЫЕ ПОРТЫ ]
<table><tr><th>Порт</th><th>Зачем</th></tr>{common}</table>
<span class="note">Если порт из таблицы открыт — сверься с таблицей открытых портов выше.</span></div>
<footer>SNAKE-SCAN v1.2 // white-hat portfolio // scan responsibly</footer>
</body></html>"""


def choose_target():
    print("Цель сканирования (только свои устройства!):")
    print("  1) 192.168.1.1 — обычно роутер")
    print("  2) 127.0.0.1 — этот самый терминал")
    print("  3) ввести IP вручную")
    c = input("Выбор [1/2/3]: ").strip()
    if c == "1":
        return "192.168.1.1"
    if c == "2":
        return "127.0.0.1"
    while True:
        t = input("IP или имя хоста: ").strip()
        if not t:
            continue
        try:
            socket.gethostbyname(t)
            return t
        except OSError:
            print("Не похоже на IP или имя. Попробуй ещё раз, например 192.168.1.1")


def main():
    parser = argparse.ArgumentParser(description="SNAKE-SCAN: сканер портов с анализом")
    parser.add_argument("target", nargs="?", help="IP или имя хоста (если не указать — спросит)")
    parser.add_argument("-s", "--start", type=int, default=1)
    parser.add_argument("-e", "--end", type=int, default=65535)
    parser.add_argument("--full", action="store_true", help="сканировать весь диапазон 1-65535")
    parser.add_argument("--timeout", type=float, default=1.0)
    args = parser.parse_args()

    print(ART)
    target = args.target or choose_target()
    if args.full:
        ports = list(range(args.start, args.end + 1))
    else:
        ports = [p for p in DEFAULT_PORTS if args.start <= p <= args.end]
    open_ports = scan(target, ports, args.timeout)
    analysis = analyze(open_ports, len(ports))

    OUT.mkdir(exist_ok=True)
    data = {"target": target,
            "scanned_at": datetime.now().strftime("%d.%m.%Y %H:%M"),
            "open_ports": open_ports, "analysis": analysis}
    (OUT / "results.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    (OUT / "index.html").write_text(make_dashboard(data), encoding="utf-8")
    lvl = analysis["level"].upper()
    col = RED if lvl == "CRITICAL" else YELLOW if lvl in ("HIGH", "MEDIUM") else CYAN if lvl == "TRAP" else GREEN
    print(f"\n[ВЕРДИКТ] {col}{lvl}{END} — {analysis['summary']}")
    print(f"[*] Отчёт: {OUT / 'index.html'} и {OUT / 'results.json'}")


if __name__ == "__main__":
    main()
