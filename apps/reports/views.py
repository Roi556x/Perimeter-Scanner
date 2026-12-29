from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from django.views import View

from apps.scanning.models import Scan
from .generators import generate_pdf, generate_csv


class ReportPDFView(View):
    def get(self, request, scan_id):
        scan = get_object_or_404(Scan.objects.select_related('target'), id=scan_id)
        try:
            pdf_bytes = generate_pdf(scan)
            response = HttpResponse(pdf_bytes, content_type='application/pdf')
            response['Content-Disposition'] = f'attachment; filename="scan_{scan.id}_report.pdf"'
            return response
        except ImportError:
            return HttpResponse('reportlab не установлен. pip install reportlab', status=500)


class ReportCSVView(View):
    def get(self, request, scan_id):
        scan = get_object_or_404(Scan, id=scan_id)
        csv_text = generate_csv(scan)

        response = HttpResponse(content_type='text/csv; charset=utf-8')
        response['Content-Disposition'] = f'attachment; filename="scan_{scan.id}_report.csv"'
        response.write('\ufeff')  # BOM для Excel
        response.write(csv_text)
        return response
