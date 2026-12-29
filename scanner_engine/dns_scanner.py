from .base import BaseScanner


class DnsScanner(BaseScanner):
    name = 'dns'
    binary = None  # Используем dnspython

    def run(self):
        vulns = []
        raw_parts = []

        try:
            import dns.resolver

            record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']

            for rtype in record_types:
                try:
                    answers = dns.resolver.resolve(self.target, rtype)
                    records = [str(r) for r in answers]
                    raw_parts.append(f'{rtype}: {", ".join(records)}')

                    # Проверить SPF/DMARC в TXT записях
                    if rtype == 'TXT':
                        txt_joined = ' '.join(records).lower()
                        if 'v=spf1' not in txt_joined:
                            vulns.append({
                                'severity': 'medium',
                                'title': 'Отсутствует SPF запись',
                                'description': 'SPF запись не найдена. Домен уязвим к email spoofing.',
                                'target': self.target,
                                'port': None,
                                'evidence': f'TXT записи: {records}',
                                'recommendation': 'Добавьте SPF запись в DNS',
                                'references': ['https://www.openspf.org/'],
                            })

                except dns.resolver.NoAnswer:
                    raw_parts.append(f'{rtype}: нет записей')
                except dns.resolver.NXDOMAIN:
                    raw_parts.append(f'{rtype}: домен не существует')
                    break
                except Exception as e:
                    raw_parts.append(f'{rtype}: ошибка — {e}')

            # Проверить DMARC
            try:
                dmarc = dns.resolver.resolve(f'_dmarc.{self.target}', 'TXT')
                raw_parts.append(f'DMARC: {[str(r) for r in dmarc]}')
            except Exception:
                vulns.append({
                    'severity': 'medium',
                    'title': 'Отсутствует DMARC запись',
                    'description': 'DMARC не настроен для домена.',
                    'target': self.target,
                    'port': None,
                    'evidence': f'_dmarc.{self.target} — запись не найдена',
                    'recommendation': 'Настройте DMARC для защиты от email spoofing',
                    'references': ['https://dmarc.org/'],
                })

        except ImportError:
            raw_parts.append('dnspython не установлен')
        except Exception as e:
            raw_parts.append(f'Ошибка DNS: {str(e)}')

        return {
            'raw_output': '\n'.join(raw_parts),
            'vulnerabilities': vulns,
        }
