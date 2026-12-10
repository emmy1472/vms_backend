from django.db import models

from vms_app.models import User


class EmployeeProfile(models.Model):
    """Staff details for an employee account. The staff ID is what their ID-card QR code encodes."""

    user = models.OneToOneField(User, on_delete=models.CASCADE)
    full_name = models.CharField(max_length=100)
    department = models.CharField(max_length=100)
    position = models.CharField(max_length=100)
    staff_id = models.CharField(max_length=50, unique=True)
    phone = models.CharField(max_length=20, blank=True)
    profile_picture = models.URLField(blank=True)
    date_registered = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["full_name"]

    def __str__(self):
        return self.full_name or self.user.username

    def card(self) -> dict:
        return {
            "id": self.id,
            "full_name": self.full_name,
            "department": self.department,
            "position": self.position,
            "staff_id": self.staff_id,
            "profile_picture": self.profile_picture or None,
        }
