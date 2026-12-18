# report.py :: собираем HTML-отчёт
from ports_db import DB, RC, COMMON


def rows_of(a):
    out = []
    for x in a["f"]:
        color = RC[x["r"]]
        out.append("<tr><td>{}</td><td><b>{}</b></td><td class='dim'>{}</td>"
                   "<td style='color:{}'>{}</td><td class='dim'>{}</td></tr>".format(
                       x["port"], x["n"], x["w"], color, x["r"].upper(), x["a"]))
    if not out:
        out.append("<tr><td colspan='5' class='ok'>[ OK ] ОТКРЫТЫХ ПОРТОВ НЕ НАЙДЕНО</td></tr>")
    return "".join(out)


def archive_lines(history):
    out = []
    for name, h in history:
        color = RC.get(h["level"], "#00ff41")
        out.append("<li><a href='{}'>{} — {} — <b style='color:{}'>{}</b> ({} откр.)</a></li>".format(
            name, h["ts"], h["target"], color, h["level"].upper(), h["count"]))
    return "".join(out)


def page(a, history, css):
    color = RC.get(a["level"], "#00ff41")
    chips = "".join("<span class='chip'>{} ✗ {}</span>".format(p, DB[p][0])
                    for p in a["closed"])
    recs = "".join("<li>{}</li>".format(r) for r in a["recs"]) or "<li>Всё в порядке.</li>"
    ref = "".join("<tr><td>{}</td><td class='dim'>{}</td></tr>".format(p, w)
                  for p, w in COMMON)
    if history:
        archive = archive_lines(history)
    else:
        archive = "<li class='dim'>Пока пусто — этот отчёт станет первым в истории.</li>"
    return """<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SNAKE-SCAN :: {target}</title>
<link rel="stylesheet" href="{css}">
</head><body>
<h1>SNAKE-SCAN v2.0</h1>
<div class="panel" style="border-color:{color}">[ ВЕРДИКТ :: {target} ] :: {ts}<br>
уровень: <b style="color:{color}">{level}</b><br><br>{summary}</div>
<div class="panel">[ ОТКРЫТЫЕ ПОРТЫ ]<table>
<tr><th>Порт</th><th>Сервис</th><th>Что это</th><th>Риск</th><th>Что сделать</th></tr>
{rows}</table></div>
<div class="panel">[ ЗАКРЫТО И ПРОВЕРЕНО: {nclosed} ]<div>{chips}</div></div>
<div class="panel">[ РЕКОМЕНДАЦИИ ПО ЗАЩИТЕ ]<ol>{recs}</ol></div>
<div class="panel">[ СПРАВКА: ЧАСТЫЕ ПОРТЫ ]<table>
<tr><th>Порт</th><th>Зачем</th></tr>{ref}</table></div>
<div class="panel">[ АРХИВ СКАНОВ ]<ul>{archive}</ul></div>
<p class="note">Открытый порт — на нём живёт сервис и принимает соединения. Закрытый —
отклоняет их. Анализ ориентировочный. Сканируй только свои устройства: чужие сети трогать
нельзя ни при каких обстоятельствах.</p></body></html>""".format(
        target=a["target"], css=css, color=color, ts=a["ts"],
        level=a["level"].upper(), summary=a["summary"],
        rows=rows_of(a), nclosed=len(a["closed"]),
        chips=chips, recs=recs, ref=ref, archive=archive)
