import csv
import io
from django.shortcuts import render, redirect, get_object_or_404
from django.views import View
from django.http import HttpResponse

from apps.scanning.models import Target, TargetGroup
from .validators import validate_target


class TargetListView(View):
    def get(self, request):
        targets = Target.objects.select_related("group").all()
        groups = TargetGroup.objects.all()
        return render(request, "target_list.html", {
            "targets": targets,
            "groups": groups,
        })


class TargetCreateView(View):
    def post(self, request):
        address = request.POST.get("address", "").strip()
        name = request.POST.get("name", "").strip()
        group_id = request.POST.get("group_id")

        if not address:
            return redirect("target_list")

        result = validate_target(address)
        if not result["valid"]:
            targets = Target.objects.all()
            groups = TargetGroup.objects.all()
            return render(request, "target_list.html", {
                "targets": targets,
                "groups": groups,
                "error": result["error"],
            })

        group = None
        if group_id:
            try:
                group = TargetGroup.objects.get(id=group_id)
            except TargetGroup.DoesNotExist:
                pass

        Target.objects.get_or_create(
            address=result["normalized"],
            defaults={
                "name": name or result["normalized"],
                "target_type": result["type"],
                "group": group,
            },
        )
        return redirect("target_list")


class TargetDeleteView(View):
    def post(self, request, target_id):
        target = get_object_or_404(Target, id=target_id)
        target.delete()
        return redirect("target_list")


class TargetImportView(View):
    def get(self, request):
        return render(request, "target_import.html")

    def post(self, request):
        text = request.POST.get("targets_text", "")
        uploaded = request.FILES.get("targets_file")

        lines = []
        if uploaded:
            content = uploaded.read().decode("utf-8", errors="ignore")
            lines = content.strip().splitlines()
        elif text:
            lines = text.strip().splitlines()

        created = []
        skipped = []
        errors = []

        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            result = validate_target(line)
            if not result["valid"]:
                errors.append({"address": line, "error": result["error"]})
                continue

            _, was_created = Target.objects.get_or_create(
                address=result["normalized"],
                defaults={"name": result["normalized"], "target_type": result["type"]},
            )
            if was_created:
                created.append(result["normalized"])
            else:
                skipped.append(result["normalized"])

        return render(request, "target_import.html", {
            "created": created,
            "skipped": skipped,
            "errors": errors,
        })


class TargetExportView(View):
    def get(self, request):
        response = HttpResponse(content_type="text/csv")
        response["Content-Disposition"] = 'attachment; filename="targets.csv"'

        writer = csv.writer(response)
        writer.writerow(["name", "address", "type", "group", "description"])

        for t in Target.objects.select_related("group").all():
            writer.writerow([
                t.name,
                t.address,
                t.target_type,
                t.group.name if t.group else "",
                t.description,
            ])

        return response
