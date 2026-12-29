from django.urls import path
from . import views

urlpatterns = [
    path('scan/<int:scan_id>/pdf/', views.ReportPDFView.as_view(), name='report_pdf'),
    path('scan/<int:scan_id>/csv/', views.ReportCSVView.as_view(), name='report_csv'),
]
