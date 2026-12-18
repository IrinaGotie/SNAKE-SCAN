import socket
import json
import argparse
from datetime import datetime, timezone
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from analyzer import analyze
from report import make_dashboard

OUT = Path(__file__).parent / "output"


def scan_port(ip, port, timeout=1.0):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) != 0:
                return None
            banner = ""
            try:
                s.settimeout(1.0)
                # для веб-портов сами попросим заголовок сервера
                if port in (80, 8080, 8000):
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s.recv(1024).decode("utf-8", "replace").strip()
            except Exception:
                pass
            return {"port": port, "banner": banner[:300]}
    except Exception:
        return None


def scan(ip, start=1, end=1024, workers=200, timeout=1.0):
    print(f"Сканирую {ip} (порты {start}-{end})...")
    open_ports = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for res in pool.map(lambda p: scan_port(ip, p, timeout),
                            range(start, end + 1)):
            if res:
                open_ports.append(res)
                print(f"  + {res['port']} OPEN  {res['banner'][:60]}")
    return open_ports


def main():
    parser = argparse.ArgumentParser(description="Порт-сканер с анализом уязвимостей")
    parser.add_argument("target", help="IP или hostname")
    parser.add_argument("-s", "--start", type=int, default=1)
    parser.add_argument("-e", "--end", type=int, default=1024)
    args = parser.parse_args()

    open_ports = scan(args.target, args.start, args.end)
    analysis = analyze(args.target, open_ports)

    OUT.mkdir(exist_ok=True)
    data = {
        "target": args.target,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "range": [args.start, args.end],
        "open_ports": open_ports,
        "analysis": analysis,
    }
    (OUT / "results.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    (OUT / "dashboard.html").write_text(
        make_dashboard(data), encoding="utf-8")

    print(f"\nВердикт: {analysis['level'].upper()} — {analysis['summary']}")
    print("Отчёт: output/dashboard.html и output/results.json")


if __name__ == "__main__":
    main()
