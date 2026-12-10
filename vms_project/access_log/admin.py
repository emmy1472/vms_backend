from django.contrib import admin

from .models import AccessLog


@admin.register(AccessLog)
class AccessLogAdmin(admin.ModelAdmin):
    list_display = ["person_name", "person_type", "status", "time_in", "time_out", "device", "scanned_by"]
    list_filter = ["person_type", "status"]
    search_fields = ["person_name"]
