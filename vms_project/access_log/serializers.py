from rest_framework import serializers

from .models import AccessLog


class AccessLogSerializer(serializers.ModelSerializer):
    device_name = serializers.CharField(source="device.device_name", default=None, read_only=True)
    device_serial = serializers.CharField(source="device.serial_number", default=None, read_only=True)
    scanned_by_name = serializers.SerializerMethodField()
    duration_minutes = serializers.SerializerMethodField()

    class Meta:
        model = AccessLog
        fields = ["id", "person_type", "person_id", "person_name", "status", "time_in", "time_out",
                  "duration_minutes", "device_name", "device_serial", "scanned_by_name"]

    def get_scanned_by_name(self, obj):
        return obj.scanned_by.display_name if obj.scanned_by else None

    def get_duration_minutes(self, obj):
        if obj.time_out:
            return round((obj.time_out - obj.time_in).total_seconds() / 60)
        return None
