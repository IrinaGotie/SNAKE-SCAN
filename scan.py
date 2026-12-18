#!/usr/bin/env python3
# SNAKE-SCAN v2.1 :: скан в Termux -> страницы на GitHub Pages
import socket, json
from datetime import datetime
from pathlib import Path
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor

DB = {
    21: ("FTP", "critical", "передача файлов, пароли открытым текстом", "отключить или заменить на SFTP"),
    22: ("SSH", "medium", "удалённый терминал", "вход только по ключам"),
    23: ("Telnet", "critical", "доступ без шифрования", "закрыть немедленно"),
    25: ("SMTP", "medium", "отправка почты", "проверить, что не open relay"),
    53: ("DNS", "medium", "разрешение имён", "запретить рекурсию для чужих"),
    80: ("HTTP", "low", "веб-интерфейс", "сделать редирект на HTTPS"),
    110: ("POP3", "medium", "почта без шифрования", "перейти на порт 995"),
    135: ("RPC", "high", "службы Windows", "закрыть файрволом"),
    139: ("NetBIOS", "high", "сетевые папки Windows", "закрыть файрволом"),
    143: ("IMAP", "medium", "почта без шифрования", "перейти на порт 993"),
    161: ("SNMP", "high", "управление устройствами", "сменить пароли по умолчанию"),
    443: ("HTTPS", "low", "защищённый веб", "проверить TLS и сертификат"),
    445: ("SMB", "critical", "сетевые папки Windows (WannaCry)", "закрыть снаружи"),
    587: ("SMTP-sub", "medium", "отправка почты клиентами", "требовать аутентификацию"),
    631: ("IPP", "medium", "сетевые принтеры", "закрыть, если не нужен общий доступ"),
    873: ("rsync", "high", "синхронизация файлов", "включить аутентификацию"),
    1080: ("SOCKS", "high", "прокси-сервер", "закрыть, боты найдут быстро"),
    1433: ("MS SQL", "high", "база данных Microsoft", "доступ только из VPN"),
    2049: ("NFS", "high", "сетевые файловые системы", "ограничить по IP"),
    3000: ("Node/стенд", "medium", "отладочный веб-сервер", "не держать отладку снаружи"),
    3128: ("Squid", "high", "HTTP-прокси", "закрыть для чужих адресов"),
    3306: ("MySQL", "high", "база данных", "ограничить по IP, сложный пароль"),
    3389: ("RDP", "critical", "удалённый рабочий стол Windows", "VPN + фильтр по IP"),
    5000: ("Flask/стенд", "medium", "отладочный веб-сервер", "не держать отладку снаружи"),
    5432: ("PostgreSQL", "high", "база данных", "ограничить по IP, сложный пароль"),
    5555: ("ADB", "critical", "полный доступ к Android", "закрыть обязательно"),
    5900: ("VNC", "high", "удалённое управление экраном", "только через VPN"),
    6379: ("Redis", "critical", "база-кэш без пароля", "пароль + файрвол"),
    6667: ("IRC", "medium", "чат-система", "закрыть, если не нужен"),
    8000: ("HTTP-alt", "medium", "веб на нестандартном порту", "выяснить, что это"),
    8080: ("HTTP-alt", "medium", "часто админки и прокси", "закрыть по IP"),
    8443: ("HTTPS-alt", "medium", "веб по TLS на нестандартном порту", "выяснить, что это"),
    8888: ("Jupyter", "high", "ноутбуки для кода", "закрыть или защитить токеном"),
    9000: ("PHP-FPM", "high", "обработчик PHP", "закрыть файрволом"),
    9200: ("Elasticsearch", "high", "поисковая база", "включить аутентификацию"),
    27017: ("MongoDB", "critical", "база данных", "пароль + закрыть наружу"),
    32400: ("Plex", "low", "медиасервер", "ок, если открыт сознательно"),
}
DP = sorted(DB)
W = {"critical": 100, "high": 50, "medium": 20, "low": 5}
RC = {"critical": "#ff2a6d", "high": "#ffb000", "medium": "#f5ff00",
      "low": "#05ffa1", "good": "#05ffa1", "trap": "#00e5ff"}
COMMON = [(21, "FTP — передача файлов"), (22, "SSH — терминал"),
          (53, "DNS — имена сайтов"), (80, "HTTP — сайты"),
          (443, "HTTPS — защищённые сайты"), (445, "SMB — папки Windows"),
          (3306, "MySQL — базы данных"), (3389, "RDP — рабочий стол Windows"),
          (8080, "HTTP-alt — админки, прокси")]

CSS = """
body{background:#050a05;color:#00ff41;max-width:640px;margin:0 auto;padding:14px;
font-family:'Courier New',monospace;text-shadow:0 0 5px rgba(0,255,65,.35)}
h1{font-size:18px;text-shadow:0 0 10px #00ff41}
.nav{margin:6px 0 12px}
.btn{display:inline-block;border:1px solid #00ff41;border-radius:5px;padding:7px 14px;
color:#00ff41;text-decoration:none;font-size:13px;margin-right:8px;
background:rgba(0,255,65,.08);box-shadow:0 0 8px rgba(0,255,65,.25)}
.panel{border:1px solid #00ff41;border-radius:6px;padding:11px;margin:12px 0;
box-shadow:0 0 10px rgba(0,255,65,.25)}
table{border-collapse:collapse;width:100%;font-size:12px;table-layout:fixed}
th,td{border:1px solid rgba(0,255,65,.4);padding:5px 6px;text-align:left;word-break:break-word}
th{background:rgba(0,255,65,.12);font-size:11px;text-transform:uppercase}
.dim{color:#0f8f2f;text-shadow:none;font-size:11px}
.chip{display:inline-block;border:1px solid rgba(0,255,65,.4);border-radius:10px;
padding:2px 8px;margin:3px;font-size:11px;color:#0f8f2f;text-shadow:none}
li{margin:8px 0;font-size:13px;line-height:1.45}
.note{font-size:11px;color:#0f8f2f;text-shadow:none}
.ok{text-align:center;color:#05ffa1;padding:10px}
a{color:#00ff41}
"""


def probe(ip, port):
    try:
        for _ in range(2):
            with socket.socket() as s:
                s.settimeout(0.6)
                if s.connect_ex((ip, port)) != 0:
                    return None
        banner = ""
        try:
            with socket.socket() as s:
                s.settimeout(0.6)
                s.connect((ip, port))
                s.settimeout(0.8)
                if port in (80, 3000, 5000, 8000, 8080, 8888, 9000):
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s.recv(256).decode("utf-8", "replace").strip().split("\n")[0][:60]
        except OSError:
            pass
        return {"port": port, "banner": banner}
    except OSError:
        return None


def choose():
    print("Цель сканирования (только СВОИ устройства):")
    print("  1) 192.168.1.1 — обычно роутер")
    print("  2) 127.0.0.1 — этот телефон")
    print("  3) ввести IP вручную")
    c = input("Выбор [1/2/3]: ").strip()
    if c == "1":
        return "192.168.1.1"
    if c == "2":
        return "127.0.0.1"
    while True:
        t = input("IP или имя хоста: ").strip()
        if t:
            try:
                socket.gethostbyname(t)
                return t
            except OSError:
                print("Не похоже на адрес. Пример: 192.168.1.1")


def analyze(ip, found):
    closed = [p for p in DP if p not in {f["port"] for f in found}]
    ts = datetime.now().strftime("%d.%m.%Y %H:%M")
    if len(found) >= len(DP) * 0.6 and all(not f["banner"] for f in found):
        return dict(level="trap", target=ip, ts=ts,
            summary=("Отвечает почти каждый порт, баннеров нет. Два объяснения: "
                     "1) honeypot — ловушка ИБ, сеть-приманка: все действия там фиксируются; "
                     "2) ложное срабатывание — роутер формально принимает любые соединения."),
            f=[], closed=[], recs=[
                "Не взаимодействуй с портами дальше: на honeypot всё логируется.",
                "Проверь проброс портов в настройках роутера.",
                "Перепроверь с другим таймаутом."])
    if not found:
        return dict(level="good", target=ip, ts=ts,
            summary="Все важные порты закрыты. Так и должно быть.",
            f=[], closed=closed,
            recs=["Повторяй скан периодически — конфигурация сети меняется."])
    data = [dict(port=f["port"], banner=f["banner"], n=DB[f["port"]][0],
                 r=DB[f["port"]][1], w=DB[f["port"]][2], a=DB[f["port"]][3]) for f in found]
    score = sum(W[x["r"]] for x in data)
    lvl = "critical" if score >= 100 else "high" if score >= 50 else "medium" if score >= 20 else "low"
    summ = {"critical": "Есть критически опасные открытые порты — закрыть в первую очередь.",
            "high": "Серьёзные риски: часть сервисов стоит закрыть или ограничить.",
            "medium": "В целом нормально, но есть что улучшить.",
            "low": "Открыты только необязательные порты — хорошая конфигурация."}[lvl]
    groups = OrderedDict()
    for x in sorted(data, key=lambda x: -W[x["r"]]):
        groups.setdefault(x["a"], []).append(x["port"])
    recs = ["Порт(ы) {}: {}".format(", ".join(map(str, ps)), adv) for adv, ps in groups.items()]
    recs.append("Проверено портов: {}. Пустой баннер не всегда безопасен.".format(len(DP)))
    return dict(level=lvl, target=ip, ts=ts, summary=summ,
                f=data, closed=closed, recs=recs)


def table_of(a):
    rows = ""
    for x in a["f"]:
        rows += ("<tr><td>{p}</td><td><b>{n}</b></td><td class='dim'>{w}</td>"
                 "<td style='color:{c}'>{r}</td><td class='dim'>{ad}</td></tr>").format(
            p=x["port"], n=x["n"], w=x["w"], c=RC[x["r"]],
            r=x["r"].upper(), ad=x["a"])
    if not rows:
        rows = "<tr><td colspan='5' class='ok'>[ OK ] ОТКРЫТЫХ ПОРТОВ НЕ НАЙДЕНО</td></tr>"
    return rows


def report_page(a, archived):
    c = RC.get(a["level"], "#00ff41")
    if archived:
        nav = ("<a class='btn' href='../archive.html'>&larr; НАЗАД В АРХИВ</a>"
               "<a class='btn' href='../index.html'>ВЫЙТИ ИЗ АРХИВА</a>")
    else:
        nav = "<a class='btn' href='archive.html'>АРХИВ</a>"
    chips = "".join("<span class='chip'>{p} ✗ {n}</span>".format(p=p, n=DB[p][0])
                    for p in a["closed"])
    recs = "".join("<li>{}</li>".format(r) for r in a["recs"]) or "<li>Всё в порядке.</li>"
    ref = "".join("<tr><td>{}</td><td class='dim'>{}</td></tr>".format(p, w)
                  for p, w in COMMON)
    return ("""<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SNAKE-SCAN :: {target}</title><style>{css}</style></head><body>
<div class="nav">{nav}</div>
<h1>SNAKE-SCAN v2.1</h1>
<div class="panel" style="border-color:{c}">[ ВЕРДИКТ :: {target} ] :: {ts}<br>
уровень: <b style="color:{c}">{lvl}</b><br><br>{summary}</div>
<div class="panel">[ ОТКРЫТЫЕ ПОРТЫ ]<table>
<tr><th>Порт</th><th>Сервис</th><th>Что это</th><th>Риск</th><th>Что сделать</th></tr>
{rows}</table></div>
<div class="panel">[ ЗАКРЫТО И ПРОВЕРЕНО: {nclosed} ]<div>{chips}</div></div>
<div class="panel">[ РЕКОМЕНДАЦИИ ПО ЗАЩИТЕ ]<ol>{recs}</ol></div>
<div class="panel">[ СПРАВКА: ЧАСТЫЕ ПОРТЫ ]<table>
<tr><th>Порт</th><th>Зачем</th></tr>{ref}</table></div>
<p class="note">Открытый порт — на нём живёт сервис и принимает соединения. Закрытый —
отклоняет их. Анализ ориентировочный. Сканируй только свои устройства.</p>
</body></html>""").format(css=CSS, nav=nav, c=c, target=a["target"], ts=a["ts"],
                           lvl=a["level"].upper(), summary=a["summary"],
                           rows=table_of(a), nclosed=len(a["closed"]),
                           chips=chips, recs=recs, ref=ref)


def archive_page(history):
    nav = "<a class='btn' href='index.html'>НАЗАД К ОТЧЁТУ</a>"
    if history:
        items = ""
        for h in reversed(history):
            c = RC.get(h["level"], "#00ff41")
            items += ("<li><a href='{f}'>{ts} — {t} — "
                      "<b style='color:{c}'>{lvl}</b> ({n} откр.)</a></li>").format(
                f=h["file"], ts=h["ts"], t=h["target"], c=c,
                lvl=h["level"].upper(), n=h["count"])
    else:
        items = "<li class='dim'>Пока пусто — сделай первый скан.</li>"
    return ("""<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SNAKE-SCAN :: АРХИВ</title><style>{css}</style></head><body>
<div class="nav">{nav}</div>
<h1>[ АРХИВ СКАНОВ ]</h1>
<div class="panel"><ul>{items}</ul></div>
<p class="note">Каждая строка — отдельный скан со своими данными. Открывается в том же стиле.</p>
</body></html>""").format(css=CSS, nav=nav, items=items)


def main():
    print("SNAKE-SCAN v2.1 :: white-hat edition")
    ip = choose()
    print("[*] Сканирую {}: {} портов…".format(ip, len(DP)))
    with ThreadPoolExecutor(40) as t:
        found = sorted([r for r in t.map(lambda p: probe(ip, p), DP) if r],
                       key=lambda x: x["port"])
    for f in found:
        print("  [+] {} OPEN  {}".format(f["port"], f["banner"][:40]))
    a = analyze(ip, found)

    docs = Path(__file__).parent / "docs"
    hist = docs / "history"
    hist.mkdir(parents=True, exist_ok=True)

    meta = docs / "history.json"
    history = []
    if meta.exists():
        try:
            history = json.loads(meta.read_text(encoding="utf-8"))
        except ValueError:
            history = []

    stamp = datetime.now().strftime("%Y%m%d_%H%M")
    fresh = "scan_{}.html".format(stamp)
    (hist / fresh).write_text(report_page(a, archived=True), encoding="utf-8")
    history.append({"file": "history/" + fresh, "target": ip,
                    "ts": a["ts"], "level": a["level"], "count": len(found)})
    history = history[-50:]
    meta.write_text(json.dumps(history, ensure_ascii=False, indent=2), encoding="utf-8")

    (docs / "index.html").write_text(report_page(a, archived=False), encoding="utf-8")
    (docs / "archive.html").write_text(archive_page(history), encoding="utf-8")
    (docs / "results.json").write_text(
        json.dumps(a, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n[ВЕРДИКТ] {} — {}".format(a["level"].upper(), a["summary"]))
    print("[*] Страницы готовы. Теперь отправь их на GitHub:")
    print("    git add . && git commit -m 'scan {}' && git push".format(stamp))
    print("[*] Через минуту открой свой ярлык — там будет свежий отчёт.")


if __name__ == "__main__":
    main()
