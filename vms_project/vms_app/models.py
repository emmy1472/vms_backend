from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):
    """A person who can sign in: an admin, an employee (host) or a security officer."""

    class Role(models.TextChoices):
        ADMIN = "admin", "Admin"
        EMPLOYEE = "employee", "Employee"
        SECURITY = "security", "Security"

    role = models.CharField(max_length=10, choices=Role.choices, default=Role.EMPLOYEE)
    email = models.EmailField(blank=True)
    must_change_password = models.BooleanField(default=True)

    # Password reset: a 6-digit code that expires and locks after a few wrong tries.
    reset_otp = models.CharField(max_length=6, blank=True)
    reset_otp_expires = models.DateTimeField(null=True, blank=True)
    reset_otp_attempts = models.PositiveSmallIntegerField(default=0)

    # Shared demo accounts can't change their password or be removed.
    is_demo = models.BooleanField(default=False)

    @property
    def display_name(self) -> str:
        profile = getattr(self, "employeeprofile", None)
        return (profile.full_name if profile else "") or self.get_full_name() or self.username
