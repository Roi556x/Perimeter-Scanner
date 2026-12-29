from django.urls import path
from . import views

urlpatterns = [
    # Dashboard
    path('', views.DashboardView.as_view(), name='dashboard'),

    # Сканы
    path('scans/', views.ScanListView.as_view(), name='scan_list'),
    path('scan/new/', views.ScanCreateView.as_view(), name='scan_create'),
    path('scan/<int:scan_id>/', views.ScanDetailView.as_view(), name='scan_detail'),
    path('scan/<int:scan_id>/score/', views.ScanScoreView.as_view(), name='scan_score'),
    path('api/scan/<int:scan_id>/progress/', views.ScanProgressAPI.as_view(), name='scan_progress'),
    path('scan/<int:scan_id>/cancel/', views.ScanCancelView.as_view(), name='scan_cancel'),

    path('api/ai-analyze/<int:scan_id>/', views.api_ai_analyze, name='api_ai_analyze'),

    # Цели
    path('targets/', views.TargetListView.as_view(), name='target_list'),
    path('target/<int:target_id>/delete/', views.TargetDeleteView.as_view(), name='target_delete'),
    path('targets/import/', views.TargetImportView.as_view(), name='target_import'),

    # Уязвимости
    path('vulnerabilities/', views.VulnerabilityListView.as_view(), name='vulnerability_list'),
    path('vulnerability/<int:vuln_id>/', views.VulnerabilityDetailView.as_view(), name='vulnerability_detail'),
    path('vulnerability/<int:vuln_id>/toggle-fp/', views.ToggleFalsePositiveView.as_view(), name='toggle_fp'),

    # Настройки и профили
    path('settings/', views.SettingsView.as_view(), name='settings'),
    path('profile/create/', views.ProfileCreateView.as_view(), name='profile_create'),
    path('profile/<int:profile_id>/edit/', views.ProfileEditView.as_view(), name='profile_edit'),
    path('profile/<int:profile_id>/delete/', views.ProfileDeleteView.as_view(), name='profile_delete'),
]