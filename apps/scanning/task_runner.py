"""
Менеджер фоновых задач — замена Celery.
Запускает сканы в отдельных потоках.
"""

import threading
import traceback
from concurrent.futures import ThreadPoolExecutor

_executor = ThreadPoolExecutor(max_workers=3, thread_name_prefix="scan")
_active_tasks = {}
_cancelled = set()  # scan_id которые нужно остановить
_lock = threading.Lock()


def submit_scan(scan_id, scan_function):
    """Запустить скан в фоне."""
    # Убрать из отменённых если перезапускают
    with _lock:
        _cancelled.discard(scan_id)

    def _wrapper():
        try:
            scan_function(scan_id)
        except Exception as e:
            print(f"[!] Ошибка скана #{scan_id}: {e}")
            traceback.print_exc()
            _mark_failed(scan_id, str(e))
        finally:
            with _lock:
                _active_tasks.pop(scan_id, None)
                _cancelled.discard(scan_id)

    future = _executor.submit(_wrapper)
    with _lock:
        _active_tasks[scan_id] = future
    return future


def cancel_scan(scan_id):
    """Отменить скан."""
    with _lock:
        _cancelled.add(scan_id)
        future = _active_tasks.get(scan_id)
    if future and not future.done():
        future.cancel()
    return True


def is_cancelled(scan_id):
    """Проверить, отменён ли скан."""
    with _lock:
        return scan_id in _cancelled


def get_active_count():
    """Количество активных сканов."""
    with _lock:
        return len([f for f in _active_tasks.values() if not f.done()])


def is_scan_running(scan_id):
    """Запущен ли конкретный скан."""
    with _lock:
        future = _active_tasks.get(scan_id)
    return future is not None and not future.done()


def _mark_failed(scan_id, error_message):
    """Пометить скан как неудачный."""
    try:
        from apps.scanning.models import Scan
        scan = Scan.objects.get(id=scan_id)
        if scan.status not in ('completed', 'failed'):
            scan.status = 'failed'
            scan.current_step = error_message[:200]
            scan.save(update_fields=['status', 'current_step'])
    except Exception:
        pass


def shutdown():
    """Остановить пул при выходе."""
    _executor.shutdown(wait=False, cancel_futures=True)