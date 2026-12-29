"""Генерация PDF и CSV отчётов с поддержкой кириллицы."""

import csv
import io
import os
import sys
import zipfile
import urllib.request
from datetime import datetime

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

# ═══════════════════════════════════════════════════════════════════
#  Шрифты с кириллицей — автоматическое скачивание
# ═══════════════════════════════════════════════════════════════════

_FONT_REGISTERED = False
FONT_NAME = 'DejaVuSans'
FONT_NAME_BOLD = 'DejaVuSans-Bold'

# Папка fonts/ в корне проекта
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FONTS_DIR = os.path.join(BASE_DIR, 'fonts')

DEJAVU_URL = 'https://github.com/dejavu-fonts/dejavu-fonts/releases/download/version_2_37/dejavu-fonts-ttf-2.37.zip'
DEJAVU_ZIP_SUBDIR = 'dejavu-fonts-ttf-2.37/ttf'


def _download_fonts():
    """Скачивает DejaVu Sans если шрифтов нет."""
    regular = os.path.join(FONTS_DIR, 'DejaVuSans.ttf')
    bold = os.path.join(FONTS_DIR, 'DejaVuSans-Bold.ttf')

    if os.path.exists(regular) and os.path.exists(bold):
        return regular, bold

    os.makedirs(FONTS_DIR, exist_ok=True)

    print('[fonts] DejaVu Sans не найден — скачиваю...')

    zip_path = os.path.join(FONTS_DIR, '_dejavu.zip')
    try:
        urllib.request.urlretrieve(DEJAVU_URL, zip_path)
        print('[fonts] Архив загружен, распаковка...')

        with zipfile.ZipFile(zip_path, 'r') as zf:
            for name in zf.namelist():
                basename = os.path.basename(name)
                if basename in ('DejaVuSans.ttf', 'DejaVuSans-Bold.ttf'):
                    target_path = os.path.join(FONTS_DIR, basename)
                    with zf.open(name) as src, open(target_path, 'wb') as dst:
                        dst.write(src.read())
                    print(f'[fonts] ✓ {basename}')

        print('[fonts] Готово!')
        return regular, bold

    except Exception as e:
        print(f'[fonts] Ошибка загрузки: {e}')
        return None, None

    finally:
        if os.path.exists(zip_path):
            os.remove(zip_path)


def _find_system_fonts():
    """Ищет DejaVu в системных папках."""
    dirs = []

    if sys.platform == 'win32':
        windir = os.environ.get('WINDIR', 'C:\\Windows')
        dirs.append(os.path.join(windir, 'Fonts'))
    else:
        dirs.extend([
            '/usr/share/fonts/truetype/dejavu',
            '/usr/share/fonts/TTF',
            '/usr/share/fonts',
            os.path.expanduser('~/.local/share/fonts'),
        ])

    for d in dirs:
        r = os.path.join(d, 'DejaVuSans.ttf')
        b = os.path.join(d, 'DejaVuSans-Bold.ttf')
        if os.path.exists(r):
            return r, b if os.path.exists(b) else r

    return None, None


def _register_fonts():
    """Регистрирует кириллический шрифт. Скачает если нужно."""
    global _FONT_REGISTERED
    if _FONT_REGISTERED:
        return

    regular, bold = None, None

    # 1. Проверить fonts/ в проекте
    r = os.path.join(FONTS_DIR, 'DejaVuSans.ttf')
    b = os.path.join(FONTS_DIR, 'DejaVuSans-Bold.ttf')
    if os.path.exists(r):
        regular, bold = r, (b if os.path.exists(b) else r)

    # 2. Системные шрифты
    if not regular:
        regular, bold = _find_system_fonts()

    # 3. Скачать автоматически
    if not regular:
        regular, bold = _download_fonts()

    # 4. Регистрация
    if regular and os.path.exists(regular):
        pdfmetrics.registerFont(TTFont(FONT_NAME, regular))
        bold_path = bold if (bold and os.path.exists(bold)) else regular
        pdfmetrics.registerFont(TTFont(FONT_NAME_BOLD, bold_path))
        print(f'[fonts] Зарегистрирован: {regular}')
    else:
        print('[fonts] ⚠ Шрифт не найден — кириллица может отображаться некорректно')

    _FONT_REGISTERED = True


# ═══════════════════════════════════════════════════════════════════
#  Стили
# ═══════════════════════════════════════════════════════════════════

SEVERITY_COLORS = {
    "critical": colors.HexColor("#ef4444"),
    "high": colors.HexColor("#f97316"),
    "medium": colors.HexColor("#eab308"),
    "low": colors.HexColor("#3b82f6"),
    "info": colors.HexColor("#94a3b8"),
}

SEVERITY_LABELS = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}


def _make_styles():
    """Стили с кириллическим шрифтом."""
    return {
        'title': ParagraphStyle(
            'Title', fontName=FONT_NAME_BOLD, fontSize=20,
            spaceAfter=14, alignment=TA_CENTER,
            textColor=colors.HexColor("#1e293b"),
        ),
        'subtitle': ParagraphStyle(
            'Subtitle', fontName=FONT_NAME, fontSize=10,
            textColor=colors.HexColor("#64748b"), spaceAfter=20,
            alignment=TA_CENTER,
        ),
        'heading': ParagraphStyle(
            'Heading', fontName=FONT_NAME_BOLD, fontSize=13,
            spaceAfter=8, spaceBefore=14,
            textColor=colors.HexColor("#0f172a"),
        ),
        'normal': ParagraphStyle(
            'Normal', fontName=FONT_NAME, fontSize=9,
            leading=13, textColor=colors.HexColor("#334155"),
        ),
        'small': ParagraphStyle(
            'Small', fontName=FONT_NAME, fontSize=8,
            leading=11, textColor=colors.HexColor("#64748b"),
        ),
        'cell': ParagraphStyle(
            'Cell', fontName=FONT_NAME, fontSize=8,
            leading=10, textColor=colors.HexColor("#334155"),
        ),
        'cell_bold': ParagraphStyle(
            'CellBold', fontName=FONT_NAME_BOLD, fontSize=8,
            leading=10, textColor=colors.HexColor("#0f172a"),
        ),
        'footer': ParagraphStyle(
            'Footer', fontName=FONT_NAME, fontSize=7,
            textColor=colors.HexColor("#94a3b8"), alignment=TA_CENTER,
        ),
    }


# ═══════════════════════════════════════════════════════════════════
#  Таблицы — общий стиль
# ═══════════════════════════════════════════════════════════════════

HEADER_BG = colors.HexColor("#1e293b")
HEADER_FG = colors.white
ROW_ALT = colors.HexColor("#f8fafc")
GRID_COLOR = colors.HexColor("#e2e8f0")

BASE_TABLE_STYLE = [
    ('BACKGROUND', (0, 0), (-1, 0), HEADER_BG),
    ('TEXTCOLOR', (0, 0), (-1, 0), HEADER_FG),
    ('FONTNAME', (0, 0), (-1, 0), FONT_NAME_BOLD),
    ('FONTSIZE', (0, 0), (-1, 0), 9),
    ('FONTNAME', (0, 1), (-1, -1), FONT_NAME),
    ('FONTSIZE', (0, 1), (-1, -1), 8),
    ('GRID', (0, 0), (-1, -1), 0.5, GRID_COLOR),
    ('TOPPADDING', (0, 0), (-1, -1), 5),
    ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
    ('LEFTPADDING', (0, 0), (-1, -1), 6),
    ('RIGHTPADDING', (0, 0), (-1, -1), 6),
    ('VALIGN', (0, 0), (-1, -1), 'TOP'),
]


def _add_alt_rows(style_cmds, row_count):
    for i in range(1, row_count):
        if i % 2 == 0:
            style_cmds.append(('BACKGROUND', (0, i), (-1, i), ROW_ALT))


# ═══════════════════════════════════════════════════════════════════
#  PDF
# ═══════════════════════════════════════════════════════════════════

def generate_pdf(scan) -> bytes:
    _register_fonts()
    styles = _make_styles()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        topMargin=20 * mm, bottomMargin=15 * mm,
        leftMargin=15 * mm, rightMargin=15 * mm,
    )
    elements = []

    # ── Заголовок ──
    elements.append(Paragraph("PERIMETER SCANNER", styles['title']))
    elements.append(Paragraph("Отчёт о сканировании безопасности", styles['subtitle']))

    duration = ''
    if scan.started_at and scan.completed_at:
        delta = (scan.completed_at - scan.started_at).total_seconds()
        if delta >= 60:
            duration = f"{int(delta // 60)}м {int(delta % 60)}с"
        else:
            duration = f"{delta:.0f}с"

    meta_text = (
        f"Скан #{scan.id} &nbsp;|&nbsp; "
        f"Цель: <b>{scan.target.address}</b> &nbsp;|&nbsp; "
        f"Профиль: {scan.get_profile_display()} &nbsp;|&nbsp; "
        f"Дата: {scan.created_at.strftime('%d.%m.%Y %H:%M')}"
    )
    if duration:
        meta_text += f" &nbsp;|&nbsp; Время: {duration}"

    elements.append(Paragraph(meta_text, styles['small']))
    elements.append(Spacer(1, 12))

    # ── Сводка ──
    elements.append(Paragraph("Сводка", styles['heading']))

    summary = scan.summary or {}
    sev = summary.get("severity_counts", {})

    summary_data = [
        ["Параметр", "Значение"],
        ["Уровень риска", scan.risk_level or "—"],
        ["Всего уязвимостей", str(summary.get("total_vulnerabilities", 0))],
        ["Critical", str(sev.get("critical", 0))],
        ["High", str(sev.get("high", 0))],
        ["Medium", str(sev.get("medium", 0))],
        ["Low", str(sev.get("low", 0))],
        ["Info", str(sev.get("info", 0))],
        ["Открытых портов", str(summary.get("total_open_ports", 0))],
    ]
    if duration:
        summary_data.append(["Длительность", duration])

    t = Table(summary_data, colWidths=[180, 340])
    style_cmds = list(BASE_TABLE_STYLE)
    _add_alt_rows(style_cmds, len(summary_data))

    risk_colors = {
        'CRITICAL': SEVERITY_COLORS['critical'],
        'HIGH': SEVERITY_COLORS['high'],
        'MEDIUM': SEVERITY_COLORS['medium'],
        'LOW': SEVERITY_COLORS['low'],
        'SAFE': colors.HexColor("#22c55e"),
    }
    rc = risk_colors.get(scan.risk_level)
    if rc:
        style_cmds.append(('TEXTCOLOR', (1, 1), (1, 1), rc))
        style_cmds.append(('FONTNAME', (1, 1), (1, 1), FONT_NAME_BOLD))

    t.setStyle(TableStyle(style_cmds))
    elements.append(t)
    elements.append(Spacer(1, 10))

    # ── Уязвимости ──
    vulns = scan.vulnerabilities.filter(is_false_positive=False).order_by("-severity_score")
    if vulns.exists():
        elements.append(Paragraph(
            f"Уязвимости ({vulns.count()})", styles['heading']
        ))

        vuln_data = [["#", "Критичность", "Название", "Цель", "Порт", "Сканер"]]
        for i, v in enumerate(vulns[:100], 1):
            vuln_data.append([
                str(i),
                SEVERITY_LABELS.get(v.severity, v.severity),
                Paragraph(v.title[:80], styles['cell']),
                Paragraph(v.target[:30], styles['cell']),
                str(v.port or "—"),
                v.scanner or "—",
            ])

        vt = Table(vuln_data, colWidths=[25, 65, 210, 100, 40, 55])
        vs = list(BASE_TABLE_STYLE)
        _add_alt_rows(vs, len(vuln_data))

        for i, v in enumerate(vulns[:100], 1):
            color = SEVERITY_COLORS.get(v.severity, colors.grey)
            vs.append(('TEXTCOLOR', (1, i), (1, i), color))
            vs.append(('FONTNAME', (1, i), (1, i), FONT_NAME_BOLD))

        vt.setStyle(TableStyle(vs))
        elements.append(vt)
        elements.append(Spacer(1, 12))

        # ── Детали Critical / High ──
        crit_high = vulns.filter(severity__in=["critical", "high"])
        if crit_high.exists():
            elements.append(Paragraph(
                "Детали критических уязвимостей", styles['heading']
            ))

            for v in crit_high[:20]:
                sev_color = SEVERITY_COLORS.get(v.severity, colors.grey)
                title_style = ParagraphStyle(
                    f'VTitle_{v.id}', parent=styles['normal'],
                    fontName=FONT_NAME_BOLD, fontSize=10,
                    textColor=sev_color, spaceAfter=2,
                )
                elements.append(Paragraph(
                    f"[{v.severity.upper()}] {v.title}", title_style
                ))

                if v.description:
                    elements.append(Paragraph(
                        v.description[:500], styles['normal']
                    ))

                if v.evidence:
                    ev_style = ParagraphStyle(
                        f'Ev_{v.id}', parent=styles['small'],
                        fontName=FONT_NAME, fontSize=7,
                        textColor=colors.HexColor("#475569"),
                        leftIndent=10, backColor=colors.HexColor("#f1f5f9"),
                        borderPadding=4, spaceAfter=2,
                    )
                    elements.append(Paragraph(
                        f"Доказательство: {v.evidence[:300]}", ev_style
                    ))

                if v.recommendation:
                    rec_style = ParagraphStyle(
                        f'Rec_{v.id}', parent=styles['small'],
                        textColor=colors.HexColor("#16a34a"),
                    )
                    elements.append(Paragraph(
                        f"Рекомендация: {v.recommendation[:300]}", rec_style
                    ))

                elements.append(Spacer(1, 8))

    else:
        elements.append(Paragraph("Уязвимости", styles['heading']))
        elements.append(Paragraph("Уязвимости не обнаружены.", styles['normal']))

    # ── Шаги сканирования ──
    results = scan.results.all().order_by('id')
    if results.exists():
        elements.append(Paragraph("Шаги сканирования", styles['heading']))

        step_data = [["Сканер", "Статус", "Время"]]
        for r in results:
            if r.return_code == 0:
                status = "OK"
            elif r.return_code == -2:
                status = "Пропущен"
            else:
                status = "Ошибка"
            dur = f"{r.duration.total_seconds():.1f}с" if r.duration else "—"
            step_data.append([r.scanner_name, status, dur])

        st = Table(step_data, colWidths=[180, 180, 100])
        ss = list(BASE_TABLE_STYLE)
        _add_alt_rows(ss, len(step_data))

        for i, r in enumerate(results, 1):
            if r.return_code == 0:
                ss.append(('TEXTCOLOR', (1, i), (1, i), colors.HexColor("#16a34a")))
            elif r.return_code == -2:
                ss.append(('TEXTCOLOR', (1, i), (1, i), colors.HexColor("#94a3b8")))
            else:
                ss.append(('TEXTCOLOR', (1, i), (1, i), colors.HexColor("#ef4444")))

        st.setStyle(TableStyle(ss))
        elements.append(st)

    # ── Подвал ──
    elements.append(Spacer(1, 25))
    elements.append(Paragraph(
        f"Отчёт сгенерирован {datetime.now().strftime('%d.%m.%Y %H:%M')} — Perimeter Scanner v1.0",
        styles['footer'],
    ))

    doc.build(elements)
    return buf.getvalue()


# ═══════════════════════════════════════════════════════════════════
#  CSV
# ═══════════════════════════════════════════════════════════════════

def generate_csv(scan) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "ID", "Severity", "Title", "Target", "Port",
        "Scanner", "Description", "Recommendation",
    ])

    for v in scan.vulnerabilities.filter(is_false_positive=False).order_by("-severity_score"):
        writer.writerow([
            v.id, v.severity, v.title, v.target, v.port or "",
            v.scanner, v.description[:200], v.recommendation[:200],
        ])

    return buf.getvalue()