from django.contrib import admin

from .models import Device


@admin.register(Device)
class DeviceAdmin(admin.ModelAdmin):
    list_display = ["device_name", "serial_number", "owner_employee", "owner_guest", "is_verified", "date_registered"]
    search_fields = ["device_name", "serial_number"]
