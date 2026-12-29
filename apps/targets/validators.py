"""Валидация целей сканирования."""

import re
import ipaddress


def validate_target(address: str) -> dict:
    """
    Валидировать и нормализовать цель.
    Возвращает: {'valid': bool, 'normalized': str, 'type': str, 'error': str}
    """
    address = address.strip().lower()

    if not address:
        return {'valid': False, 'normalized': '', 'type': '', 'error': 'Пустой адрес'}

    # Убрать протокол для проверки
    clean = re.sub(r'^https?://', '', address).rstrip('/')

    # IP адрес
    try:
        ip = ipaddress.ip_address(clean)
        return {
            'valid': True,
            'normalized': str(ip),
            'type': 'ip',
            'error': '',
        }
    except ValueError:
        pass

    # Подсеть
    try:
        net = ipaddress.ip_network(clean, strict=False)
        if net.prefixlen < 16:
            return {'valid': False, 'normalized': '', 'type': '', 'error': 'Подсеть слишком большая (минимум /16)'}
        return {
            'valid': True,
            'normalized': str(net),
            'type': 'network',
            'error': '',
        }
    except ValueError:
        pass

    # Домен
    domain_pattern = re.compile(
        r'^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    )
    if domain_pattern.match(clean):
        return {
            'valid': True,
            'normalized': clean,
            'type': 'domain',
            'error': '',
        }

    # URL
    url_pattern = re.compile(
        r'^https?://([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}'
    )
    if url_pattern.match(address):
        return {
            'valid': True,
            'normalized': address,
            'type': 'url',
            'error': '',
        }

    return {'valid': False, 'normalized': '', 'type': '', 'error': 'Неверный формат адреса'}
