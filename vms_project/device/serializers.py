from rest_framework import serializers

from employee.models import EmployeeProfile

from .models import Device


class DeviceSerializer(serializers.ModelSerializer):
    owner_name = serializers.CharField(read_only=True)
    owner_type = serializers.SerializerMethodField()
    qr_payload = serializers.SerializerMethodField()
    owner_employee = serializers.PrimaryKeyRelatedField(queryset=EmployeeProfile.objects.all(), required=False, allow_null=True)

    class Meta:
        model = Device
        fields = ["id", "device_name", "serial_number", "is_verified", "date_registered", "owner_employee",
                  "owner_guest", "owner_name", "owner_type", "qr_payload"]
        read_only_fields = ["is_verified", "date_registered"]

    def get_owner_type(self, d):
        return "employee" if d.owner_employee_id else "guest"

    def get_qr_payload(self, d):
        return f"VMS:D:{d.serial_number}"

    def validate_serial_number(self, value):
        value = value.strip().upper()
        qs = Device.objects.filter(serial_number__iexact=value)
        if self.instance:
            qs = qs.exclude(pk=self.instance.pk)
        if qs.exists():
            raise serializers.ValidationError("A device with this serial number is already registered.")
        return value

    def validate(self, attrs):
        emp, guest = attrs.get("owner_employee"), attrs.get("owner_guest")
        if not self.instance and bool(emp) == bool(guest):
            raise serializers.ValidationError({"owner_employee": "Link the device to one employee or one guest."})
        return attrs
