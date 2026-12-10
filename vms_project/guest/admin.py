from django.contrib import admin

from .models import Guest


@admin.register(Guest)
class GuestAdmin(admin.ModelAdmin):
    list_display = ["full_name", "token", "visit_date", "invited_by", "is_verified", "cancelled"]
    list_filter = ["visit_date", "is_verified", "cancelled"]
    search_fields = ["full_name", "token", "email", "phone"]
