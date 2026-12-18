PORT_DB = {
    21:    {"service": "FTP",  "risk": "high",     "advice": "FTP передаёт пароли открытым текстом. Заменить на SFTP (порт 22) или закрыть."},
    22:    {"service": "SSH",  "risk": "medium",   "advice": "SSH: отключить вход по паролю, использовать ключи; при открытости в интернет — ограничить по IP или ставить на нестандартный порт."},
    23:    {"service": "Telnet", "risk": "critical", "advice": "Telnet — пароли открытым текстом, закрыть немедленно, перейти на SSH."},
    25:    {"service": "SMTP", "risk": "medium",   "advice": "SMTP наружу: проверить, что сервер не open relay, иначе его будут использовать для рассылки спама."},
    53:    {"service": "DNS",  "risk": "medium",   "advice": "DNS наружу: отключить рекурсию для чужих адресов, иначе сервер участвует в DNS-амплификации."},
    80:    {"service": "HTTP", "risk": "low",      "advice": "HTTP: настроить редирект на HTTPS и добавить заголовки HSTS/CSP."},
    135:   {"service": "RPC (Windows)", "risk": "high", "advice": "RPC открыт наружу — не должен быть виден из интернета, закрыть файрволом."},
    139:   {"service": "NetBIOS", "risk": "high",  "advice": "NetBIOS наружу — источник перечисления шар и атак. Закрыть."},
    443:   {"service": "HTTPS", "risk": "low",     "advice": "HTTPS открыт — это норма. Проверить версию TLS (минимум 1.2) и валидность сертификата."},
    445:   {"service": "SMB",  "risk": "critical", "advice": "SMB наружу — через него шли WannaCry и EternalBlue. Закрыть файрволом немедленно."},
    1433:  {"service": "MS SQL", "risk": "high",   "advice": "СУБД видна из интернета: закрыть, оставить доступ только из внутренней сети/VPN."},
    3306:  {"service": "MySQL", "risk": "high",    "advice": "MySQL наружу — риск перебора паролей. Ограничить bind-address и файрволом."},
    3389:  {"service": "RDP",  "risk": "critical", "advice": "RDP наружу — главный магнит для брутфорса. Включить NLA, ограничить по IP, лучше закрыть за VPN."},
    5432:  {"service": "PostgreSQL", "risk": "high", "advice": "PostgreSQL наружу: закрыть или ограничить доступ по IP, обязательна сильная аутентификация."},
    6379:  {"service": "Redis", "risk": "critical", "advice": "Redis без пароля наружу = полный контроль над машиной. Требуется пароль (requirepass) и закрытие файрволом."},
    8080:  {"service": "HTTP-alt", "risk": "medium", "advice": "Альтернативный веб-порт: проверить, что это не админ-панель (Tomcat, Jenkins и т.п.)."},
    9200:  {"service": "Elasticsearch", "risk": "high", "advice": "Elasticsearch наружу — частая утечка баз данных. Закрыть и включить аутентификацию."},
    27017: {"service": "MongoDB", "risk": "critical", "advice": "MongoDB наружу без аутентификации — классическая утечка данных. Закрыть немедленно."},
}

WEIGHTS = {"critical": 100, "high": 50, "medium": 20, "low": 5}
WEB_OK = {80, 443}


def analyze(target, open_ports):
    if not open_ports:
        return {
            "level": "good",
            "summary": "Все порты закрыты или отфильтрованы — фильтрация настроена хорошо.",
            "findings": [],
            "recommendations": ["Внешняя поверхность атаки минимальна. Периодически повторяй скан — конфигурации меняются."],
        }

    findings = []
    for item in open_ports:
        info = PORT_DB.get(item["port"], {
            "service": "Неизвестный сервис",
            "risk": "medium",
            "advice": "Нестандартный порт: выясни, что за сервис, и закрой, если он не нужен снаружи.",
        })
        findings.append({**item, **info})

    score = sum(WEIGHTS[f["risk"]] for f in findings)
    if score >= 100:
        level = "critical"
        summary = "Найдены критически опасные открытые порты — сервисы, через которые обычно взламывают."
    elif score >= 50:
        level = "high"
        summary = "Есть открытые сервисы с серьёзными рисками, требуется настройка."
    elif score >= 20:
        level = "medium"
        summary = "Ситуация в целом нормальная, но есть моменты для улучшения."
    else:
        level = "low"
        summary = "Открыты только безобидные порты — типичная безопасная конфигурация сайта."

    recs = []
    for f in sorted(findings, key=lambda x: -WEIGHTS[x["risk"]]):
        recs.append(f"Порт {f['port']} ({f['service']}): {f['advice']}")

    return {"level": level, "summary": summary,
            "findings": findings, "recommendations": recs}
