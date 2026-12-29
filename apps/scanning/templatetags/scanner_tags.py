from django import template
from django.utils import timezone
from django.utils.safestring import mark_safe

register = template.Library()


@register.filter
def time_ago(value):
    """Человекопонятное время: '5 мин назад', '2 часа назад'."""
    if not value:
        return '—'

    now = timezone.now()
    diff = now - value

    seconds = int(diff.total_seconds())
    if seconds < 60:
        return f'{seconds} сек назад'

    minutes = seconds // 60
    if minutes < 60:
        return f'{minutes} мин назад'

    hours = minutes // 60
    if hours < 24:
        return f'{hours} ч назад'

    days = hours // 24
    if days < 30:
        return f'{days} дн назад'

    months = days // 30
    return f'{months} мес назад'


@register.filter
def severity_badge(severity):
    """Бейдж критичности с едиными цветами."""
    styles = {
        'critical': ('background:rgba(239,68,68,.15); color:#ef4444;', 'CRITICAL'),
        'high':     ('background:rgba(249,115,22,.15); color:#f97316;', 'HIGH'),
        'medium':   ('background:rgba(234,179,8,.15);  color:#eab308;', 'MEDIUM'),
        'low':      ('background:rgba(59,130,246,.15);  color:#3b82f6;', 'LOW'),
        'info':     ('background:rgba(100,116,139,.15); color:#94a3b8;', 'INFO'),
    }
    style, label = styles.get(severity, ('background:rgba(100,116,139,.15); color:#94a3b8;', severity))
    return mark_safe(f'<span class="badge" style="{style}">{label}</span>')


@register.filter
def risk_color(risk_level):
    """CSS-класс для уровня риска."""
    mapping = {
        'CRITICAL': 'risk-critical',
        'HIGH': 'risk-high',
        'MEDIUM': 'risk-medium',
        'LOW': 'risk-low',
        'SAFE': 'risk-safe',
    }
    return mapping.get(risk_level, 'text-secondary')
