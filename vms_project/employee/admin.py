from django.contrib import admin

from .models import EmployeeProfile


@admin.register(EmployeeProfile)
class EmployeeProfileAdmin(admin.ModelAdmin):
    list_display = ["full_name", "staff_id", "department", "position", "user", "date_registered"]
    search_fields = ["full_name", "staff_id", "user__username"]
