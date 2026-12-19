def add_edu(page_html):
    import re
    from edu import EDU, RANGE_EDU, DEFAULT_EDU
    def one(m):
        block = m.group(0)
        pm = re.search(r'class="pnum">(\d+)<', block)
        nm = re.search(r'class="pname">([^<]+)', block)
        info = None
        if pm:
            p = int(pm.group(1))
            info = EDU.get(p)
            if not info and 49152 <= p <= 49157:
                info = (None, RANGE_EDU)
        if not info and nm:
            name = nm.group(1).strip().lower()
            for k, v in EDU.items():
                if isinstance(k, str) and name.startswith(k):
                    info = v
                    break
        if not info:
            info = (None, DEFAULT_EDU)
        tip = '<div class="edu">🎓 ' + info[1] + '</div>'
        return block.replace('</details>', tip + '</details>', 1)
    return re.sub(r'<details class="card".*?</details>', one, page_html, flags=re.S)
import scanner_core as sc

import json, os, re, html, sys, threading, subprocess
from datetime import datetime
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

PORT_DB = {
    21:  {"service": "FTP", "risk": "critical", "what": "Передача файлов без шифрования.", "why": "Работает FTP-сервер.", "todo": "Заменить на SFTP (порт 22)."},
    22:  {"service": "SSH", "risk": "medium", "what": "Удалённый доступ с шифрованием.", "why": "Запущен SSH-сервер.", "todo": "Сильный пароль или только ключи."},
    23:  {"service": "Telnet", "risk": "critical", "what": "Удалённый доступ БЕЗ шифрования.", "why": "Древняя служба включена.", "todo": "Выключить немедленно."},
    25:  {"service": "SMTP", "risk": "medium", "what": "Отправка почты.", "why": "Почтовый сервер отвечает.", "todo": "Нужен только на почтовом сервере."},
    53:  {"service": "DNS", "risk": "medium", "what": "Преобразование имён в адреса.", "why": "Работает DNS-сервер.", "todo": "Наружу открывать только если это твой DNS."},
    80:  {"service": "HTTP", "risk": "medium", "what": "Веб-сайты без шифрования.", "why": "Веб-сервер отвечает.", "todo": "Лучше редирект на HTTPS."},
    443: {"service": "HTTPS", "risk": "good", "what": "Веб с шифрованием — норма для открытого порта.", "why": "Веб-сервер с TLS.", "todo": "Ничего, проверить сертификат."},
    445: {"service": "SMB", "risk": "critical", "what": "Сетевые папки Windows.", "why": "Файловый сервис виден снаружи.", "todo": "Закрыть: через 445 расползался WannaCry."},
    3389:{"service": "RDP", "risk": "critical", "what": "Удалённый рабочий стол Windows.", "why": "Включено удалённое управление.", "todo": "Закрыть снаружи, ходить через VPN."},
    5432:{"service": "PostgreSQL", "risk": "critical", "what": "База данных PostgreSQL.", "why": "Сервер БД слушает снаружи.", "todo": "bind к 127.0.0.1 и фаервол."},
    6379:{"service": "Redis", "risk": "critical", "what": "Хранилище-кеш Redis.", "why": "Часто без пароля вообще.", "todo": "Пароль + привязка к localhost."},
    7547:{"service": "TR-069", "risk": "critical", "what": "Удалённое управление роутером провайдером.", "why": "Служба управления видна снаружи.", "todo": "Отключить в настройках роутера, обновить прошивку."},
    8022:{"service": "Termux sshd", "risk": "medium", "what": "SSH на Android через Termux.", "why": "Запущен sshd в Termux.", "todo": "Выключать вне домашней сети."},
    8080:{"service": "HTTP-alt", "risk": "medium", "what": "Второй веб-сервер: админки, камеры, прокси.", "why": "Веб-интерфейс устройства.", "todo": "Закрыть снаружи, сменить дефолтный пароль."},
    5900:{"service": "VNC", "risk": "critical", "what": "Удалённый экран, часто со слабым паролем.", "why": "VNC-сервер отвечает.", "todo": "Только через VPN-туннель."},
    9929:{"service": "nping-echo", "risk": "medium", "what": "Служба эхо-тестов от команды Nmap.", "why": "Специально открыта на scanme для учебных сканов.", "todo": "На своих устройствах такого быть не должно."},
    31337:{"service": "Elite", "risk": "medium", "what": "Исторический «хакерский» порт; на scanme — тестовая служба.", "why": "Открыт на учебном сервере.", "todo": "На своих устройствах — проверить, что за процесс."},
}
RISK = {
    "critical": {"color": "#ff3b3b", "bg": "#2a0000", "lbl": "КРИТИЧНО"},
    "medium":   {"color": "#ffaa00", "bg": "#3a2500", "lbl": "ВНИМАНИЕ"},
    "good":     {"color": "#00ff7d", "bg": "#002200", "lbl": "ОК"},
}
SCAN_DIR = "scans"
LIVE = "live.txt"
STATE_FILE = "state.json"
os.makedirs(SCAN_DIR, exist_ok=True)

import scanner_core as sc
def read_state():
    try:
        return json.load(open(STATE_FILE, encoding="utf-8"))
    except Exception:
        return {"running": False, "file": "", "target": ""}

def write_state(**kw):
    s = read_state()
    s.update(kw)
    json.dump(s, open(STATE_FILE, "w", encoding="utf-8"))

def db_for(port, svc):
    if port in PORT_DB:
        return PORT_DB[port]
    return {"service": svc, "risk": "medium",
            "what": f"Служба «{svc}». Менее известный порт — смотри версию от nmap.",
            "why": "Отвечает на соединения снаружи.",
            "todo": "Понять, нужна ли эта служба снаружи; если нет — закрыть."}

def parse_nmap(text):
    ports, closed = [], 0
    for line in text.splitlines():
        m = re.match(r'^(\d+)/tcp\s+open\s+(\S+)\s*(.*)$', line)
        if m:
            p, svc, ver = int(m.group(1)), m.group(2), (m.group(3) or "").strip()
            ports.append({"port": p, "service": svc, "version": ver})
        elif re.match(r'^\d+/tcp\s+(closed|filtered)', line):
            closed += 1
    return ports, closed

def make_analysis(ports):
    crit = [p for p in ports if p.get("risk") == "critical"]
    med = [p for p in ports if p.get("risk") == "medium"]
    if not ports and not crit and not med:
        return "Цель молчит или фильтрует пакеты. Это тоже информация: не все IP отвечают на агрессивные сканы.", []
    todo = [p["todo"] for p in (crit + med)[:3]]
    lines = []
    if crit:
        lines.append("Есть критические порты — это главные точки для проверки.")
    if med:
        lines.append("Есть порты со статусом «внимание». Проверь, действительно ли эти службы нужны снаружи.")
    lines.append("Что проверить в первую очередь: " + "; ".join(todo))
    return "\n".join(lines), todo

def scan_job(target):
    write_state(running=True, file="", target=target)
    cmd, _xml = sc.build_cmd(target)
    with open(LIVE, "w", encoding="utf-8") as f:
        f.write("$ " + " ".join(cmd) + "\n")
    out = ""
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in proc.stdout:
            out += line
            with open(LIVE, "a", encoding="utf-8") as f:
                f.write(line)
        proc.wait()
    except FileNotFoundError:
        out = "nmap не установлен: pkg install nmap"
        with open(LIVE, "a", encoding="utf-8") as f:
            f.write(out)
    except Exception:
        out += "\nСканирование прервано."
        with open(LIVE, "a", encoding="utf-8") as f:
            f.write(out)
    ports, closed = parse_nmap(out)
    if not ports and not closed:
        write_state(running=False)
        return
    for p in ports:
        info = db_for(p["port"], p["service"])
        p.update(info)
    if any(p["risk"] == "critical" for p in ports):
        lvl, lbl = "critical", "КРИТИЧЕСКИЙ РИСК"
    elif any(p["risk"] == "medium" for p in ports):
        lvl, lbl = "medium", "ЕСТЬ ЗАМЕЧАНИЯ"
    else:
        lvl, lbl = "good", "GOOD"
    analysis, priority = make_analysis(ports)
    d = {"target": target, "verdict": lbl, "level": lvl, "open_ports": ports,
         "closed_count": closed, "time": datetime.now().strftime("%d.%m.%Y %H:%M"),
         "analysis": analysis, "priority": priority}
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = re.sub(r"[^A-Za-z0-9.\-]", "_", target)
    fn = f"{SCAN_DIR}/{ts}_{safe}.json"
    with open(fn, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=2)
    write_state(running=False, file=fn)

def cli(target):
    if not re.fullmatch(r"[A-Za-z0-9.\-]+(:\d+)?", target):
        print("Некорректный адрес")
        return
    scan_job(target)
    print("Готово. Открой http://localhost:8000 — отчёт с комментариями в архиве.")

def list_scans():
    items = []
    for name in sorted(os.listdir(SCAN_DIR), reverse=True)[:12]:
        if not name.endswith(".json"):
            continue
        try:
            d = json.load(open(f"{SCAN_DIR}/{name}", encoding="utf-8"))
            items.append({"file": name, "target": d.get("target", "?"),
                          "verdict": d.get("verdict", "?"), "time": d.get("time", "")})
        except Exception:
            pass
    return items

JS = """<script>
let was = false;
async function tick() {
  try {
    const s = await (await fetch('/status')).json();
    const el = document.getElementById('live');
    if (s.running && el) {
      const t = await (await fetch('/raw')).text();
      el.textContent = t; el.scrollTop = el.scrollHeight;
    }
    if (was && !s.running && s.file) location.href = '/?id=' + s.file;
    was = s.running;
  } catch (e) {}
}
setInterval(tick, 2000);
</script>"""

class H(BaseHTTPRequestHandler):
    def send_html(self, s):
        self.send_response(200)
        self.send_header("Content-type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(s.encode("utf-8"))

    def page(self, body):
        raw = ""
        summary = ""
        try:
            fn = read_state().get("file") or ""
            if not fn:
                js = sorted(f for f in os.listdir(SCAN_DIR) if f.endswith(".json"))
                if js:
                    fn = SCAN_DIR + "/" + js[-1]
            if fn:
                d = json.load(open(fn, encoding="utf-8"))
                if d.get("analysis"):
                    pr = ""
                    if d.get("priority"):
                        pr = "<ul class='priority'>" + "".join(f"<li>{html.escape(x)}</li>" for x in d["priority"]) + "</ul>"
                    summary = ('<h2>Сводка последнего скана: ' + html.escape(d.get("target", "")) + '</h2>'
                               '<div class="analysis">' + html.escape(d["analysis"]) + '</div>' + pr)
        except Exception:
            summary = ""
        if os.path.exists(LIVE):
            raw = html.escape(open(LIVE, encoding="utf-8").read())
        html_page = f"""<!DOCTYPE html><html><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SNAKE-SCAN</title><style>
body {{ background:#050508; color:#c8ffe0; font-family:monospace; margin:0; padding:24px 16px; }}
.wrap {{ max-width:640px; margin:0 auto; }}
h1 {{ color:#00ff7d; text-shadow:0 0 12px #00ff7d55; margin:0 0 4px; }}
.sub {{ color:#4a8f6a; font-size:12px; margin-bottom:20px; }}
form {{ display:flex; gap:8px; margin-bottom:24px; }}
input[type=text] {{ flex:1; min-width:0; background:#0a0a12; border:1px solid #00ff7d; color:#00ff7d;
  border-radius:8px; padding:12px; font-family:monospace; font-size:15px; }}
button {{ background:#00331f; border:1px solid #00ff7d; color:#00ff7d; border-radius:8px;
  padding:12px 18px; font-family:monospace; font-size:15px; white-space:nowrap; flex-shrink:0; }}
.verdict {{ border:1px solid #00ff7d; border-radius:10px; padding:16px; background:#0a1410; margin-bottom:20px; }}
.err {{ border:1px solid #ff3b3b; color:#ff8b8b; border-radius:10px; padding:14px; background:#140505; margin-bottom:20px; }}
details.card {{ background:#0a0a12; border:1px solid #1d3a2b; border-radius:10px; margin-bottom:12px; overflow:hidden; }}
summary {{ padding:14px; cursor:pointer; display:flex; align-items:center; gap:10px; list-style:none; }}
summary::-webkit-details-marker {{ display:none; }}
.pnum {{ color:#00ff7d; font-weight:bold; font-size:1.1em; }}
.pname {{ color:#9adfc0; }}
.badge {{ margin-left:auto; padding:4px 10px; border-radius:6px; font-size:11px; letter-spacing:1px; flex-shrink:0; }}
.body {{ padding:0 14px 14px; border-top:1px dashed #1d3a2b; }}
.body p {{ font-size:14px; line-height:1.55; margin:8px 0; }}
.hist {{ margin-top:26px; }}
.hist a {{ color:#4adfa8; text-decoration:none; display:block; padding:8px 0;
  border-bottom:1px dashed #1d3a2b; font-size:13px; }}
.foot {{ color:#3a6a50; font-size:11px; margin-top:30px; }}
h2 {{ color:#00ff7d; font-size:1em; }}
pre#live {{ background:#02040a; border:1px solid #1d3a2b; border-radius:10px; padding:12px;
  font-size:12px; line-height:1.45; max-height:340px; overflow-y:auto; white-space:pre-wrap;
  color:#7ee0a8; margin-bottom:8px; }}
.analysis {{ background:#0a1410; border:1px solid #00ff7d; padding:12px; border-radius:8px; margin-top:16px; }}
.priority {{ list-style:none; padding:0; margin-top:8px; }}
.priority li {{ margin:6px 0; }}
</style></head><body><div class="wrap">
<h1>🐍 SNAKE-SCAN</h1><div class="sub">v2.7 · зеркало · архив · сводка на главной</div>
<form method="post"><input type="text" name="target" placeholder="scanme.nmap.org или 192.168.1.1" required>
<button>СКАНИРОВАТЬ</button></form>
{body}
<h2>Терминал nmap — живое зеркало</h2>
<pre id="live">{raw or '— пока тишина —'}</pre>
{summary}
<div class="hist"><h2>Архив сканирований</h2>{''.join(
    f'<a href="/?id={html.escape(s["file"])}">{html.escape(s["time"])} · {html.escape(s["target"])} · {html.escape(s["verdict"])}</a>'
    for s in list_scans()) or '<div class="sub">пока пусто</div>'}</div>
<div class="foot">Образовательный проект. Сканируй только свои устройства и цели с явным разрешением (CTF, scanme.nmap.org).</div>
{JS}
</div></body></html>"""
        self.send_html(html_page)

    def render_scan(self, d):
        r = RISK[d["level"]]
        cards = "".join(
            f'<details class="card" style="border-left:4px solid {RISK[p["risk"]]["color"]}">'
            f'<summary><span class="pnum">{p["port"]}</span><span class="pname">{html.escape(p["service"])}'
            + (f' <small>({html.escape(p["version"])})</small>' if p.get("version") else '')
            + f'</span><span class="badge" style="background:{RISK[p["risk"]]["bg"]};color:{RISK[p["risk"]]["color"]};border:1px solid {RISK[p["risk"]]["color"]}">{RISK[p["risk"]]["lbl"]}</span></summary>'
            f'<div class="body"><p><b>Что это:</b> {html.escape(p["what"])}</p>'
            f'<p><b>Почему так:</b> {html.escape(p["why"])}</p>'
            f'<p><b>Что делать:</b> {html.escape(p["todo"])}</p></div></details>'
            for p in d["open_ports"])
        cards = cards or '<div class="sub">Открытых портов не найдено — так и должно быть 🙂</div>'
        verdict = (f'<div class="verdict">Цель: <b>{html.escape(d["target"])}</b><br>'
                   f'Вердикт: <b style="color:{r["color"]}">{html.escape(d["verdict"])}</b><br>'
                   f'Закрыто / отфильтровано: <b>{d["closed_count"]}</b> · {html.escape(d["time"])}</div>')
        anal = f'<h3>📋 Анализ и рекомендации</h3><div class="analysis">{html.escape(d["analysis"])}</div>'
        if d.get("priority"):
            anal += '<h4>В первую очередь:</h4><ul class="priority">' + ''.join(f'<li>{html.escape(p)}</li>' for p in d["priority"]) + '</ul>'
        else:
            anal += '<h4>В первую очередь:</h4><p>Нет особых рекомендаций.</p>'
        tpl = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'results.html'), encoding='utf-8').read()
        out = (tpl.replace('{{VERDICT}}', verdict).replace('{{CARDS}}', cards).replace('{{ANALYSIS}}', anal))
        out = add_edu(out)
        return self.send_html(out)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/raw":
            txt = open(LIVE, encoding="utf-8").read() if os.path.exists(LIVE) else ""
            self.send_response(200)
            self.send_header("Content-type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(txt.encode("utf-8"))
            return
        if u.path == "/ui.js":
            self.send_response(200)
            self.send_header("Content-type", "text/javascript; charset=utf-8")
            self.end_headers()
            p = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ui.js')
            self.wfile.write(open(p, encoding='utf-8').read().encode('utf-8'))
            return
        if u.path == "/status":
            self.send_response(200)
            self.send_header("Content-type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(read_state(), ensure_ascii=False).encode("utf-8"))
            return
        qs = parse_qs(u.query)
        if "id" in qs:
            path = f'{SCAN_DIR}/{os.path.basename(qs["id"][0])}'
            try:
                with open(path, encoding="utf-8") as f:
                    return self.render_scan(json.load(f))
            except FileNotFoundError:
                return self.page('<div class="err">Такой отчёт не найден.</div>')
        self.page('<div class="sub">Сканируй через форму. Можно также запустить в другой сессии Termux: python snake.py <цель>.</div>')

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        target = parse_qs(body).get("target", [""])[0].strip()
        if not sc.validate_target(target):
        	return self.page('<div class="err">Некорректный адрес: только буквы, цифры, точки и дефисы.</div>')
        if read_state()["running"]:
            return self.page('<div class="err">Скан уже идёт — дождись.</div>')
        threading.Thread(target=scan_job, args=(target,), daemon=True).start()
        self.page(f'<div class="verdict">Сканирую <b>{html.escape(target)}</b>… живой вывод ниже 👇</div>')

if len(sys.argv) > 1:
    cli(sys.argv[1])
else:
    httpd = ThreadingHTTPServer(("", 8000), H)
    print("→ http://localhost:8000")
    print("CLI-режим: python snake.py <цель> (в отдельной сессии Termux)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nСервер остановлен")

from edu import EDU, RANGE_EDU, DEFAULT_EDU

def add_edu(page_html):
    import re
    def one(m):
        pm = re.search(r'class="pnum">(\d+)<', m.group(0))
        p = int(pm.group(1)) if pm else None
        info = EDU.get(p) if p is not None else None
        if not info:
            info = RANGE_EDU if p is not None and 49152 <= p <= 65535 else DEFAULT_EDU
        return m.group(0).replace('</details>', f'<div class="edu">🎓 {info}</div></details>', 1)
    return re.sub(r'<details class="card".*?</details>', one, page_html, flags=re.S)
