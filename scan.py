#!/usr/bin/env python3
#  SNAKE-SCAN :: порт-сканер с анализом уязвимостей и дашбордом
import socket, json, argparse
from datetime import datetime, timezone
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

ART = r"""
        .--.
       |o_o |      S N A K E - S C A N   v1.0
       |:_/ |      port scanner + vuln analyzer
      //   \ \     authorized targets only ;)
      (|     | )
     /'\_   _/`\
     \___)=(___/
"""

PORT_DB = {
    21:    {"service": "FTP",  "risk": "critical", "advice": "FTP передаёт пароли открытым текстом. Заменить на SFTP или закрыть."},
    22:    {"service": "SSH",  "risk": "medium", "advice": "SSH: отключить вход по паролю, использовать ключи."},
    23:    {"service": "Telnet", "risk": "critical", "advice": "Telnet — пароли в открытом виде. Закрыть немедленно, перейти на SSH."},
    25:    {"service": "SMTP", "risk": "medium", "advice": "Проверить, что сервер не open relay, иначе им будут рассылать спам."},
    53:    {"service": "DNS",  "risk": "medium", "advice": "Отключить рекурсию для чужих адресов — иначе DNS-амплификация."},
    80:    {"service": "HTTP", "risk": "low", "advice": "Настроить редирект на HTTPS и заголовки HSTS/CSP."},
    135:   {"service": "RPC (Windows)", "risk": "high", "advice": "RPC не должен быть виден из интернета. Закрыть файрволом."},
    139:   {"service": "NetBIOS", "risk": "high", "advice": "NetBIOS наружу — источник перечисления шар. Закрыть."},
    443:   {"service": "HTTPS", "risk": "low", "advice": "Проверить версию TLS (минимум 1.2) и валидность сертификата."},
    445:   {"service": "SMB", "risk": "critical", "advice": "SMB наружу — через него шли WannaCry и EternalBlue. Закрыть."},
    1433:  {"service": "MS SQL", "risk": "high", "advice": "СУБД видна из интернета: закрыть, доступ только из VPN."},
    3306:  {"service": "MySQL", "risk": "high", "advice": "MySQL наружу — риск брутфорса. Ограничить по IP."},
    3389:  {"service": "RDP", "risk": "critical", "advice": "RDP наружу — магнит для брутфорса. NLA, VPN, ограничение по IP."},
    5432:  {"service": "PostgreSQL", "risk": "high", "advice": "PostgreSQL наружу: закрыть или ограничить по IP."},
    6379:  {"service": "Redis", "risk": "critical", "advice": "Redis без пароля наружу = полный контроль над машиной. requirepass + файрвол."},
    8080:  {"service": "HTTP-alt", "risk": "medium", "advice": "Проверить, что это не админ-панель (Tomcat, Jenkins и т.п.)."},
    9200:  {"service": "Elasticsearch", "risk": "high", "advice": "Частая утечка баз. Закрыть и включить аутентификацию."},
    27017: {"service": "MongoDB", "risk": "critical", "advice": "MongoDB без аутентификации наружу — классическая утечка. Закрыть."},
}
WEIGHTS = {"critical": 100, "high": 50, "medium": 20, "low": 5}
RISK_COLORS = {"critical": "#ff2a6d", "high": "#ffb000",
               "medium": "#f5ff00", "low": "#05ffa1", "good": "#05ffa1"}

OUT = Path(__file__).parent / "docs"


def scan_port(ip, port, timeout=1.0):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) != 0:
                return None
            banner = ""
            try:
                s.settimeout(1.0)
                if port in (80, 8080, 8000):
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s.recv(1024).decode("utf-8", "replace").strip()
            except Exception:
                pass
            return {"port": port, "banner": banner[:300]}
    except Exception:
        return None


def scan(ip, start=1, end=1024, workers=200, timeout=1.0):
    print(f"[*] Scanning {ip} (порты {start}-{end})...")
    found = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for res in pool.map(lambda p: scan_port(ip, p, timeout),
                            range(start, end + 1)):
            if res:
                found.append(res)
                print(f"  [+] {res['port']} OPEN  {res['banner'][:60]}")
    return found


def analyze(target, open_ports):
    if not open_ports:
        return {"level": "good",
                "summary": "Все порты закрыты или отфильтрованы — фильтрация настроена хорошо.",
                "findings": [],
                "recommendations": ["Повторяй скан периодически — конфигурации меняются."]}
    findings = []
    for item in open_ports:
        info = PORT_DB.get(item["port"], {
            "service": "Неизвестный сервис", "risk": "medium",
            "advice": "Выясни, что за сервис, и закрой, если он не нужен снаружи."})
        findings.append({**item, **info})
    score = sum(WEIGHTS[f["risk"]] for f in findings)
    if score >= 100:
        level, summary = "critical", "Найдены критически опасные открытые порты."
    elif score >= 50:
        level, summary = "high", "Есть сервисы с серьёзными рисками, нужна настройка."
    elif score >= 20:
        level, summary = "medium", "В целом нормально, но есть что улучшить."
    else:
        level, summary = "low", "Открыты только безобидные порты — хорошая конфигурация."
    recs = [f"Порт {f['port']} ({f['service']}): {f['advice']}"
            for f in sorted(findings, key=lambda x: -WEIGHTS[x["risk"]])]
    return {"level": level, "summary": summary,
            "findings": findings, "recommendations": recs}


def make_dashboard(data):
    a = data["analysis"]
    color = RISK_COLORS.get(a["level"], "#00ff41")
    rows = ""
    for f in a["findings"]:
        c = RISK_COLORS.get(f["risk"], "#00ff41")
        rows += (f"<tr><td class='glow'>{f['port']}</td><td>{f['service']}</td>"
                 f"<td class='glow' style='color:{c}'>{f['risk'].upper()}</td>"
                 f"<td class='dim'>{f['banner'] or '---'}</td></tr>")
    if not rows:
        rows = "<tr><td colspan='4' class='ok'>[ OK ] OPEN PORTS NOT FOUND</td></tr>"
    recs = "".join(f"<li><span class='glow'>&gt;&gt;</span> {r}</li>"
                   for r in a["recommendations"])
    return f"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SNAKE-SCAN :: {data['target']}</title>
<style>
  @keyframes blink {{ 50% {{ opacity: 0 }} }}
  @keyframes scan  {{ from {{ top: -10% }} to {{ top: 110% }} }}
  body {{ background: #050a05; color: #00ff41;
    font-family: 'Courier New', monospace; margin: 0; padding: 24px;
    text-shadow: 0 0 6px rgba(0,255,65,.45) }}
  body::after {{ content: ""; position: fixed; inset: 0; pointer-events: none;
    background: repeating-linear-gradient(0deg,
      rgba(0,0,0,.22) 0 2px, transparent 2px 4px) }}
  .beam {{ position: fixed; left: 0; right: 0; height: 90px; pointer-events: none;
    background: linear-gradient(transparent, rgba(0,255,65,.06), transparent);
    animation: scan 6s linear infinite }}
  pre {{ font-size: 10px; line-height: 1.2; overflow-x: auto;
    text-shadow: 0 0 8px rgba(0,255,65,.7) }}
  .panel {{ border: 1px solid #00ff41; border-radius: 6px; padding: 16px;
    margin: 18px 0; box-shadow: 0 0 12px rgba(0,255,65,.35),
    inset 0 0 24px rgba(0,255,65,.08) }}
  .verdict b {{ color: {color}; text-transform: uppercase; font-size: 1.3em;
    text-shadow: 0 0 12px {color} }}
  h1::after {{ content: "▊"; animation: blink 1s step-start infinite }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 12px }}
  th, td {{ border: 1px solid rgba(0,255,65,.4); padding: 8px;
    text-align: left; font-size: 14px }}
  th {{ background: rgba(0,255,65,.12); text-transform: uppercase }}
  .dim {{ color: #0f8f2f; text-shadow: none }}
  .ok {{ text-align: center; color: #05ffa1; padding: 16px }}
  .glow {{ text-shadow: 0 0 8px currentColor }}
  li {{ margin: 8px 0; line-height: 1.5 }}
  footer {{ margin-top: 24px; color: #0f8f2f; font-size: 12px;
    text-shadow: none; text-align: center }}
</style></head><body>
<div class="beam"></div>
<pre>{ART}</pre>
<h1>root@snake:~$ scan {data['target']}</h1>
<div class="panel verdict">[ VERDICT ] уровень риска: <b>{a['level']}</b><br><br>{a['summary']}</div>
<div class="panel">[ OPEN PORTS: {data['range'][0]}-{data['range'][1]} ] :: {data['scanned_at']}
<table><tr><th>Порт</th><th>Сервис</th><th>Риск</th><th>Баннер</th></tr>{rows}</table></div>
<div class="panel">[ RECOMMENDATIONS ]<ul>{recs}</ul></div>
<footer>SNAKE-SCAN // portfolio project // scan responsibly</footer>
</body></html>"""


def main():
    parser = argparse.ArgumentParser(description="SNAKE-SCAN: сканер портов с анализом")
    parser.add_argument("target", help="IP или hostname")
    parser.add_argument("-s", "--start", type=int, default=1)
    parser.add_argument("-e", "--end", type=int, default=1024)
    args = parser.parse_args()

    print(ART)
    open_ports = scan(args.target, args.start, args.end)
    analysis = analyze(args.target, open_ports)

    OUT.mkdir(exist_ok=True)
    data = {"target": args.target,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "range": [args.start, args.end],
            "open_ports": open_ports, "analysis": analysis}
    (OUT / "results.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    (OUT / "index.html").write_text(make_dashboard(data), encoding="utf-8")

    print(f"\n[VERDICT] {analysis['level'].upper()} — {analysis['summary']}")
    print(f"[*] Отчёт: {OUT/'index.html'} и {OUT/'results.json'}")


if __name__ == "__main__":
    main()
