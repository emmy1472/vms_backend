from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin

from .models import User


@admin.register(User)
class UserAdmin(BaseUserAdmin):
    fieldsets = BaseUserAdmin.fieldsets + (("VMS", {"fields": ("role", "must_change_password", "is_demo")}),)
    add_fieldsets = BaseUserAdmin.add_fieldsets + (("VMS", {"fields": ("email", "role")}),)
    list_display = ["username", "email", "role", "is_active", "must_change_password", "is_demo"]
    list_filter = ["role", "is_active", "is_demo"]
    search_fields = ["username", "email"]
