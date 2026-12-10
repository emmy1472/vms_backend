from django.conf import settings
from django.contrib.contenttypes.fields import GenericForeignKey
from django.contrib.contenttypes.models import ContentType
from django.db import models
from django.utils import timezone

from device.models import Device


class AccessLog(models.Model):
    """One visit through the gate: opened on check-in, closed (time_out set) on check-out."""

    class PersonType(models.TextChoices):
        EMPLOYEE = "employee", "Employee"
        GUEST = "guest", "Guest"

    class Status(models.TextChoices):
        IN = "in", "On site"
        OUT = "out", "Left"

    person_type = models.CharField(max_length=10, choices=PersonType.choices)
    content_type = models.ForeignKey(ContentType, on_delete=models.CASCADE)
    person_id = models.PositiveBigIntegerField()
    person = GenericForeignKey("content_type", "person_id")
    person_name = models.CharField(max_length=100)  # kept so logs stay readable if the person is deleted
    device = models.ForeignKey(Device, null=True, blank=True, on_delete=models.SET_NULL)
    scanned_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="+")
    time_in = models.DateTimeField(default=timezone.now)
    time_out = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=3, choices=Status.choices, default=Status.IN)

    class Meta:
        ordering = ["-time_in"]
        indexes = [models.Index(fields=["content_type", "person_id", "status"]), models.Index(fields=["time_in"])]

    def __str__(self):
        return f"{self.person_name} {self.status} {self.time_in:%Y-%m-%d %H:%M}"
