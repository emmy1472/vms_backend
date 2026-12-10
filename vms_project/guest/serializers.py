from django.utils import timezone
from rest_framework import serializers

from .models import Guest


class GuestSerializer(serializers.ModelSerializer):
    host_name = serializers.CharField(source="invited_by.full_name", read_only=True)
    host_department = serializers.CharField(source="invited_by.department", read_only=True)
    status = serializers.SerializerMethodField()
    pass_path = serializers.SerializerMethodField()

    class Meta:
        model = Guest
        fields = ["id", "full_name", "email", "phone", "company", "purpose", "visit_date", "token",
                  "is_verified", "cancelled", "created_at", "host_name", "host_department", "status", "pass_path"]
        read_only_fields = ["token", "is_verified", "cancelled", "created_at"]

    def get_status(self, g):
        """upcoming | today | checked_in | visited | expired | cancelled"""
        if g.cancelled:
            return "cancelled"
        on_site = getattr(g, "_on_site", None)
        if on_site:
            return "on_site"
        today = timezone.localdate()
        if g.visit_date > today:
            return "upcoming"
        if g.visit_date == today:
            return "checked_in" if g.is_verified else "today"
        return "visited" if g.is_verified else "expired"

    def get_pass_path(self, g):
        return f"/pass/{g.token}"

    def validate_visit_date(self, value):
        today = timezone.localdate()
        if value < today:
            raise serializers.ValidationError("The visit date can't be in the past.")
        if (value - today).days > 90:
            raise serializers.ValidationError("Invitations can be made up to 90 days ahead.")
        return value

    def validate(self, attrs):
        if not self.instance and not (attrs.get("email") or attrs.get("phone")):
            raise serializers.ValidationError({"email": "Give the guest's email or phone so they can get their pass."})
        return attrs


class PublicPassSerializer(serializers.ModelSerializer):
    """What anyone holding the pass link can see: no contact details."""

    host_name = serializers.CharField(source="invited_by.full_name")
    host_department = serializers.CharField(source="invited_by.department")
    problem = serializers.SerializerMethodField()
    qr_payload = serializers.SerializerMethodField()

    class Meta:
        model = Guest
        fields = ["full_name", "company", "purpose", "visit_date", "token", "host_name", "host_department",
                  "is_verified", "cancelled", "problem", "qr_payload"]

    def get_problem(self, g):
        return g.pass_problem()

    def get_qr_payload(self, g):
        return f"VMS:G:{g.token}"
