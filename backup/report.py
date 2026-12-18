RISK_COLORS = {"critical": "#e53935", "high": "#fb8c00",
               "medium": "#fdd835", "low": "#43a047", "good": "#2e7d32"}


def make_dashboard(data):
    a = data["analysis"]
    color = RISK_COLORS.get(a["level"], "#777")

    rows = ""
    for f in a["findings"]:
        c = RISK_COLORS.get(f["risk"], "#777")
        rows += f"""<tr>
          <td>{f['port']}</td><td>{f['service']}</td>
          <td style="color:{c};font-weight:bold">{f['risk']}</td>
          <td>{f['banner'] or '—'}</td></tr>"""
    if not rows:
        rows = '<tr><td colspan="4" style="text-align:center;color:#2e7d32">Открытых портов не найдено</td></tr>'

    recs = "".join(f"<li>{r}</li>" for r in a["recommendations"])

    return f"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8">
<title>Отчёт: {data['target']}</title>
<style>
 body {{ font-family: sans-serif; max-width: 900px; margin: 30px auto; background:#111; color:#eee }}
 h1 {{ font-size: 1.4em }}
 .verdict {{ padding: 16px; border-radius: 8px; background: {color}22;
            border-left: 5px solid {color}; }}
 .verdict b {{ color: {color}; text-transform: uppercase }}
 table {{ border-collapse: collapse; width: 100%; margin: 20px 0 }}
 td, th {{ border: 1px solid #333; padding: 8px; text-align: left }}
 th {{ background: #222 }}
 li {{ margin: 8px 0 }}
</style></head><body>
<h1>Отчёт сканера: {data['target']}</h1>
<p>Диапазон {data['range'][0]}–{data['range'][1]}, время: {data['scanned_at']}</p>
<div class="verdict">Уровень риска: <b>{a['level']}</b><br>{a['summary']}</div>
<table><tr><th>Порт</th><th>Сервис</th><th>Риск</th><th>Баннер</th></tr>{rows}</table>
<h3>Рекомендации</h3><ul>{recs}</ul>
</body></html>"""
