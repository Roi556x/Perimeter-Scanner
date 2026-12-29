from .task_runner import get_active_count


def global_stats(request):
    return {
        'active_scans_count': get_active_count(),
    }
