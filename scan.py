#!/usr/bin/env python3
# scan.py :: точка входа SNAKE-SCAN v2.0
import json, os, shutil
from datetime import datetime
from pathlib import Path
import socket
from ports_db import DP
from scanner import scan_ports, analyze
from report import page as make_page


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


def main():
    print("SNAKE-SCAN v2.0 :: white-hat edition")
    ip = choose()
    print("[*] Сканирую {}: {} портов…".format(ip, len(DP)))
    found = scan_ports(ip, DP)
    for f in found:
        print("  [+] {} OPEN  {}".format(f["port"], f["banner"][:40]))
    a = analyze(ip, found, len(DP))

    root = Path(__file__).parent
    docs = root / "docs"
    hist = docs / "history"
    hist.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d_%H%M")
    fresh = "scan_{}.html".format(stamp)
    (hist / fresh).write_text(make_page(a, [], "../style.css"), encoding="utf-8")

    meta = docs / "history.json"
    history = []
    if meta.exists():
        try:
            history = json.loads(meta.read_text(encoding="utf-8"))
        except ValueError:
            history = []
    history.append({"file": "history/" + fresh, "target": ip,
                    "ts": a["ts"], "level": a["level"], "count": len(found)})
    history = history[-50:]
    meta.write_text(json.dumps(history, ensure_ascii=False, indent=2), encoding="utf-8")

    (docs / "index.html").write_text(
        make_page(a, [(h["file"], h) for h in reversed(history[:-1])], "style.css"),
        encoding="utf-8")
    (docs / "results.json").write_text(
        json.dumps(a, ensure_ascii=False, indent=2), encoding="utf-8")

    sd = Path("/sdcard/SNAKE-SCAN")
    try:
        sd.mkdir(exist_ok=True)
        (sd / "history").mkdir(exist_ok=True)
        shutil.copy(docs / "style.css", sd / "style.css")
        shutil.copy(docs / "index.html", sd / "index.html")
        shutil.copy(docs / "results.json", sd / "results.json")
        shutil.copy(hist / fresh, sd / "history" / fresh)
        shutil.copy(meta, sd / "history.json")
        where = sd / "index.html"
    except OSError:
        where = docs / "index.html"

    print("\n[ВЕРДИКТ] {} — {}".format(a["level"].upper(), a["summary"]))
    print("[*] Отчёт: {}".format(where))
    print("[*] Открываю в браузере…")
    os.system('termux-open "{}"'.format(where))


if __name__ == "__main__":
    main()
