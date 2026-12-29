from datetime import datetime, timezone
from .base import BaseScanner


class WhoisScanner(BaseScanner):
    name = 'whois'
    binary = None

    def run(self):
        vulns = []
        raw = ''

        try:
            import whois
            w = whois.whois(self.target)
            raw = str(w)

            if w.expiration_date:
                exp = w.expiration_date
                if isinstance(exp, list):
                    exp = exp[0]
                if isinstance(exp, datetime):
                    # Приводим обе даты к naive UTC
                    if exp.tzinfo is not None:
                        exp_naive = exp.replace(tzinfo=None)
                    else:
                        exp_naive = exp
                    now_naive = datetime.utcnow()
                    days_left = (exp_naive - now_naive).days

                    if days_left < 30:
                        vulns.append({
                            'severity': 'high',
                            'title': f'Домен истекает через {days_left} дней',
                            'description': f'Срок регистрации домена истекает {exp_naive.strftime("%Y-%m-%d")}',
                            'target': self.target,
                            'port': None,
                            'evidence': f'Expiration: {exp}',
                            'recommendation': 'Продлите регистрацию домена',
                            'references': [],
                        })
                    elif days_left < 90:
                        vulns.append({
                            'severity': 'medium',
                            'title': f'Домен истекает через {days_left} дней',
                            'description': f'Срок регистрации домена истекает {exp_naive.strftime("%Y-%m-%d")}',
                            'target': self.target,
                            'port': None,
                            'evidence': f'Expiration: {exp}',
                            'recommendation': 'Рекомендуется продлить регистрацию домена заранее',
                            'references': [],
                        })

        except Exception as e:
            raw = f'Ошибка WHOIS: {str(e)}'

        return {
            'raw_output': raw,
            'vulnerabilities': vulns,
        }