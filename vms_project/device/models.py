from django.conf import settings
from django.db import models

from employee.models import EmployeeProfile
from guest.models import Guest


class Device(models.Model):
    """A laptop or other equipment registered to an employee or guest; its QR code encodes the serial number."""

    owner_employee = models.ForeignKey(EmployeeProfile, on_delete=models.CASCADE, null=True, blank=True, related_name="devices")
    owner_guest = models.ForeignKey(Guest, on_delete=models.CASCADE, null=True, blank=True, related_name="devices")
    device_name = models.CharField(max_length=100)
    serial_number = models.CharField(max_length=100, unique=True)
    is_verified = models.BooleanField(default=False)
    registered_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    date_registered = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-date_registered"]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(owner_employee__isnull=False, owner_guest__isnull=True)
                | models.Q(owner_employee__isnull=True, owner_guest__isnull=False),
                name="device_has_exactly_one_owner",
            )
        ]

    def __str__(self):
        return f"{self.device_name} ({self.serial_number})"

    @property
    def owner_name(self) -> str:
        return str(self.owner_employee or self.owner_guest)
