import hmac
import secrets
import string
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.management import call_command
from django.db.models import Count
from django.db.models.functions import TruncDate
from django.utils import timezone
from rest_framework import mixins, serializers, status, viewsets
from rest_framework.decorators import action, api_view, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView
from rest_framework_simplejwt.views import TokenObtainPairView

from access_log.models import AccessLog
from device.models import Device
from employee.models import EmployeeProfile
from guest.models import Guest
from message.models import Message
from utils.notify import send_email

from .models import User
from .permissions import IsAdmin
from .serializers import (ChangePasswordSerializer, LoginSerializer, ResetPasswordSerializer, StaffSerializer,
                          user_summary)

OTP_TTL = timedelta(minutes=10)
OTP_MAX_ATTEMPTS = 5


def temporary_password() -> str:
    """Readable but strong: e.g. Kite-7342-Moss."""
    words = ["Kite", "Moss", "Reef", "Pine", "Dune", "Fern", "Opal", "Tide", "Lark", "Sage", "Wren", "Cove"]
    return f"{secrets.choice(words)}-{''.join(secrets.choice(string.digits) for _ in range(4))}-{secrets.choice(words)}"


class LoginView(TokenObtainPairView):
    """Sign in with username and password. Returns JWT tokens and the user's role."""

    serializer_class = LoginSerializer
    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "auth"


@api_view(["GET"])
def me(request):
    return Response(user_summary(request.user))


@api_view(["POST"])
def change_password(request):
    if request.user.is_demo:
        return Response({"detail": "Demo accounts can't change their password."}, status=403)
    s = ChangePasswordSerializer(data=request.data, context={"request": request})
    s.is_valid(raise_exception=True)
    request.user.set_password(s.validated_data["new_password"])
    request.user.must_change_password = False
    request.user.save(update_fields=["password", "must_change_password"])
    return Response({"detail": "Password changed.", "user": user_summary(request.user)})


@api_view(["POST"])
@permission_classes([AllowAny])
@throttle_classes([ScopedRateThrottle])
def forgot_password(request):
    """Email a 6-digit reset code. The response is the same whether or not the email exists."""
    email = str(request.data.get("email", "")).strip()
    user = User.objects.filter(email__iexact=email, is_active=True, is_demo=False).first() if email else None
    if user:
        user.reset_otp = "".join(secrets.choice(string.digits) for _ in range(6))
        user.reset_otp_expires = timezone.now() + OTP_TTL
        user.reset_otp_attempts = 0
        user.save(update_fields=["reset_otp", "reset_otp_expires", "reset_otp_attempts"])
        send_email(user.email, "Your password reset code", "reset_email.html", {"otp": user.reset_otp})
    return Response({"detail": "If that email belongs to an account, a reset code is on its way."})


forgot_password.cls.throttle_scope = "otp"


@api_view(["POST"])
@permission_classes([AllowAny])
@throttle_classes([ScopedRateThrottle])
def reset_password(request):
    s = ResetPasswordSerializer(data=request.data)
    s.is_valid(raise_exception=True)
    invalid = Response({"detail": "That code is invalid or has expired."}, status=400)
    user = User.objects.filter(email__iexact=s.validated_data["email"], is_active=True).first()
    if not user or not user.reset_otp or not user.reset_otp_expires or user.reset_otp_expires < timezone.now():
        return invalid
    if user.reset_otp_attempts >= OTP_MAX_ATTEMPTS:
        return Response({"detail": "Too many attempts. Request a new code."}, status=429)
    if not hmac.compare_digest(user.reset_otp, s.validated_data["otp"]):
        user.reset_otp_attempts += 1
        user.save(update_fields=["reset_otp_attempts"])
        return invalid
    try:
        validate_password(s.validated_data["new_password"], user=user)
    except DjangoValidationError as e:
        return Response({"new_password": e.messages}, status=400)
    user.set_password(s.validated_data["new_password"])
    user.reset_otp, user.reset_otp_expires, user.reset_otp_attempts = "", None, 0
    user.must_change_password = False
    user.save()
    return Response({"detail": "Password reset. You can sign in now."})


reset_password.cls.throttle_scope = "otp"


class StaffViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, mixins.CreateModelMixin,
                   mixins.UpdateModelMixin, viewsets.GenericViewSet):
    """Admin: create and manage admin, employee and security accounts."""

    serializer_class = StaffSerializer
    permission_classes = [IsAdmin]

    def get_queryset(self):
        qs = User.objects.select_related("employeeprofile").order_by("role", "first_name", "username")
        role = self.request.query_params.get("role")
        return qs.filter(role=role) if role else qs

    def create(self, request, *args, **kwargs):
        s = self.get_serializer(data=request.data)
        s.is_valid(raise_exception=True)
        password = temporary_password()
        user = s.save(password=password)
        emailed = send_email(user.email, f"Your {settings.APP_NAME} account", "welcome_email.html", {
            "name": user.display_name, "username": user.username, "password": password,
            "login_url": f"{settings.FRONTEND_URL}/login"})
        # The temporary password is returned once so the admin can hand it over if email isn't set up.
        return Response({**self.get_serializer(user).data, "temporary_password": password, "emailed": emailed},
                        status=status.HTTP_201_CREATED)

    def perform_update(self, serializer):
        if serializer.instance.is_demo:
            raise serializers.ValidationError({"detail": "Demo accounts can't be edited."})
        if "role" in serializer.validated_data and serializer.validated_data["role"] != serializer.instance.role:
            raise serializers.ValidationError({"role": "An account's role can't be changed. Create a new account instead."})
        serializer.save()

    def _guard(self, user):
        if user.is_demo:
            return Response({"detail": "Demo accounts can't be changed."}, status=403)
        if user == self.request.user:
            return Response({"detail": "You can't do that to your own account."}, status=403)
        return None

    @action(detail=True, methods=["post"])
    def deactivate(self, request, pk=None):
        user = self.get_object()
        if blocked := self._guard(user):
            return blocked
        user.is_active = False
        user.save(update_fields=["is_active"])
        return Response(self.get_serializer(user).data)

    @action(detail=True, methods=["post"])
    def activate(self, request, pk=None):
        user = self.get_object()
        user.is_active = True
        user.save(update_fields=["is_active"])
        return Response(self.get_serializer(user).data)

    @action(detail=True, methods=["post"], url_path="reset-password")
    def reset_password(self, request, pk=None):
        user = self.get_object()
        if blocked := self._guard(user):
            return blocked
        password = temporary_password()
        user.set_password(password)
        user.must_change_password = True
        user.save(update_fields=["password", "must_change_password"])
        return Response({"temporary_password": password})


class AdminOverviewView(APIView):
    """Admin dashboard: totals, today's activity and the last 14 days of gate traffic."""

    permission_classes = [IsAdmin]

    def get(self, request):
        today = timezone.localdate()
        start = today - timedelta(days=13)
        daily = (AccessLog.objects.filter(time_in__date__gte=start)
                 .annotate(day=TruncDate("time_in", tzinfo=timezone.get_current_timezone()))
                 .values("day", "person_type").annotate(n=Count("id")))
        series = {start + timedelta(days=i): {"employee": 0, "guest": 0} for i in range(14)}
        for row in daily:
            if row["day"] in series:
                series[row["day"]][row["person_type"]] = row["n"]
        return Response({
            "totals": {
                "employees": EmployeeProfile.objects.count(),
                "security": User.objects.filter(role="security", is_active=True).count(),
                "guests": Guest.objects.count(),
                "devices": Device.objects.count(),
                "messages": Message.objects.count(),
            },
            "today": {
                "expected_guests": Guest.objects.filter(visit_date=today, cancelled=False).count(),
                "checked_in_guests": Guest.objects.filter(visit_date=today, is_verified=True).count(),
                "on_site": AccessLog.objects.filter(status="in").count(),
                "scans": AccessLog.objects.filter(time_in__date=today).count()
                + AccessLog.objects.filter(time_out__date=today).count(),
            },
            "daily": [{"date": d.isoformat(), **v} for d, v in series.items()],
            "departments": list(EmployeeProfile.objects.values("department").annotate(n=Count("id")).order_by("-n")),
        })


@api_view(["GET"])
@permission_classes([AllowAny])
def health(request):
    return Response({"status": "ok", "demo": settings.DEMO_MODE})


@api_view(["GET", "POST"])
@permission_classes([AllowAny])
def reset_demo(request):
    """Apply migrations and restore the demo data. Called daily by Vercel Cron with the CRON_SECRET."""
    expected = settings.CRON_SECRET
    given = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not expected or not hmac.compare_digest(given, expected):
        return Response({"detail": "Not allowed."}, status=403)
    call_command("migrate", interactive=False, verbosity=0)
    if settings.DEMO_MODE:
        call_command("seed_demo", reset=True, verbosity=0)
    return Response({"status": "ok", "users": User.objects.count(), "guests": Guest.objects.count()})
