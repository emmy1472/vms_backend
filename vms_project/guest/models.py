import secrets
import string
from datetime import datetime, time

from django.db import models
from django.utils import timezone

from employee.models import EmployeeProfile

TOKEN_ALPHABET = string.ascii_uppercase.replace("O", "").replace("I", "") + "23456789"  # no 0/O/1/I confusion


def generate_token(length: int = 8) -> str:
    return "".join(secrets.choice(TOKEN_ALPHABET) for _ in range(length))


class Guest(models.Model):
    """A visitor invited by an employee. Their pass (token + QR) is valid only on the visit date."""

    full_name = models.CharField(max_length=100)
    email = models.EmailField(blank=True)
    phone = models.CharField(max_length=20, blank=True)
    company = models.CharField(max_length=100, blank=True)
    purpose = models.CharField(max_length=255)
    invited_by = models.ForeignKey(EmployeeProfile, on_delete=models.CASCADE, related_name="guests")
    token = models.CharField(max_length=10, unique=True, editable=False, default=generate_token)
    visit_date = models.DateField()
    is_verified = models.BooleanField(default=False, help_text="Set on first check-in at the gate")
    cancelled = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-visit_date", "-created_at"]

    def __str__(self):
        return self.full_name

    @property
    def valid_from(self) -> datetime:
        return timezone.make_aware(datetime.combine(self.visit_date, time.min))

    @property
    def valid_until(self) -> datetime:
        return timezone.make_aware(datetime.combine(self.visit_date, time.max))

    def pass_problem(self, now: datetime | None = None) -> str | None:
        """Why this pass can't be used right now, or None if it's valid."""
        now = now or timezone.now()
        if self.cancelled:
            return "This invitation was cancelled."
        if now < self.valid_from:
            return f"This pass is for {self.visit_date:%a %d %b %Y}. It isn't valid yet."
        if now > self.valid_until:
            return f"This pass expired at the end of {self.visit_date:%a %d %b %Y}."
        return None
