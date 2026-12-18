# scanner.py :: логика — стучимся в порты и анализируем
import socket
from concurrent.futures import ThreadPoolExecutor
from collections import OrderedDict
from ports_db import DB, DP, W


def probe(ip, port):
    try:
        for _ in range(2):  # двойная проверка против ложных срабатываний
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


def scan_ports(ip, ports):
    with ThreadPoolExecutor(40) as t:
        found = [r for r in t.map(lambda p: probe(ip, p), ports) if r]
    return sorted(found, key=lambda x: x["port"])


def analyze(ip, found, checked):
    closed = [p for p in DP if p not in {f["port"] for f in found}]
    now = datetime_now()
    if len(found) >= len(DP) * 0.6 and all(not f["banner"] for f in found):
        return dict(level="trap", target=ip, ts=now,
            summary=("Отвечает почти каждый порт, баннеров нет. Два объяснения: "
                     "1) honeypot — ловушка ИБ, сеть-приманка: все действия там фиксируются; "
                     "2) ложное срабатывание — роутер формально принимает любые соединения."),
            f=[], closed=[], recs=[
                "Не взаимодействуй с портами дальше: на honeypot всё логируется.",
                "Проверь проброс портов в настройках роутера.",
                "Перепроверь с другим таймаутом."])
    if not found:
        return dict(level="good", target=ip, ts=now,
            summary="Все важные порты закрыты. Так и должно быть.",
            f=[], closed=closed,
            recs=["Повторяй скан периодически — конфигурация сети меняется."])
    data = [dict(port=f["port"], banner=f["banner"],
                 n=DB[f["port"]][0], r=DB[f["port"]][1],
                 w=DB[f["port"]][2], a=DB[f["port"]][3]) for f in found]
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
    recs.append("Проверено портов: {}. Пустой баннер не всегда безопасен — сервис может просто не отвечать.".format(checked))
    return dict(level=lvl, target=ip, ts=now, summary=summ,
                f=data, closed=closed, recs=recs)


def datetime_now():
    from datetime import datetime
    return datetime.now().strftime("%d.%m.%Y %H:%M")
