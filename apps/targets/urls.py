from django.urls import path
from . import views

urlpatterns = [
    path("", views.TargetListView.as_view(), name="target_list"),
    path("add/", views.TargetCreateView.as_view(), name="target_create"),
    path("<int:target_id>/delete/", views.TargetDeleteView.as_view(), name="target_delete"),
    path("import/", views.TargetImportView.as_view(), name="target_import"),
    path("export/", views.TargetExportView.as_view(), name="target_export"),
]
