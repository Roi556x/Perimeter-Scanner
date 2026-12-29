"""
Расчёт оценки безопасности.
"""


def calculate_score(scan):
    vulns = scan.vulnerabilities.filter(is_false_positive=False)

    counts = {
        'critical': vulns.filter(severity='critical').count(),
        'high': vulns.filter(severity='high').count(),
        'medium': vulns.filter(severity='medium').count(),
        'low': vulns.filter(severity='low').count(),
    }

    # Очки за уязвимости (из 50)
    vuln_penalty = (
        counts['critical'] * 15 +
        counts['high'] * 8 +
        counts['medium'] * 3 +
        counts['low'] * 1
    )
    vuln_score = max(0, 50 - vuln_penalty)

    # Очки за открытые порты (из 25)
    results = scan.results.all()
    open_port_count = 0
    for r in results:
        if r.scanner_name == 'nmap':
            open_port_count = r.raw_output.count(' open ')
            break
    port_score = max(0, 25 - open_port_count * 2)

    # Очки за экспозицию (из 25)
    exposure_penalty = 0
    for v in vulns:
        if 'ssl' in v.title.lower() or 'certificate' in v.title.lower():
            exposure_penalty += 5
        if 'header' in v.title.lower():
            exposure_penalty += 2
        if 'server' in v.title.lower() and 'version' in v.title.lower():
            exposure_penalty += 3
    exposure_score = max(0, 25 - exposure_penalty)

    total = vuln_score + port_score + exposure_score

    # Оценка
    if total >= 90:
        grade = 'A'
    elif total >= 75:
        grade = 'B'
    elif total >= 55:
        grade = 'C'
    elif total >= 35:
        grade = 'D'
    else:
        grade = 'F'

       # Рекомендации
    recommendations = []

    if counts['critical'] > 0:
        recommendations.append(
            f"Обнаружено {counts['critical']} критических уязвимостей — устраните немедленно."
        )
    if counts['high'] > 0:
        recommendations.append(
            f"Обнаружено {counts['high']} уязвимостей высокой критичности — запланируйте исправление."
        )
    if open_port_count > 10:
        recommendations.append(
            f"Открыто {open_port_count} портов — закройте неиспользуемые."
        )
    if exposure_penalty > 10:
        recommendations.append(
            "Настройте заголовки безопасности и SSL."
        )
    if counts['medium'] > 5:
        recommendations.append(
            f"Много уязвимостей среднего уровня ({counts['medium']}) — проведите ревью."
        )
    if total >= 90:
        recommendations.append(
            "Отличное состояние! Продолжайте регулярное сканирование."
        )
    if not recommendations:
        recommendations.append("Проведите более глубокое сканирование для полной картины.")

    return {
        'total_score': total,
        'grade': grade,
        'breakdown': {
            'vulnerabilities': vuln_score,
            'open_ports': port_score,
            'exposure': exposure_score,
        },
        'counts': counts,
        'recommendations': recommendations,
    }
