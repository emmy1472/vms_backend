from django.contrib.contenttypes.models import ContentType
from django.utils import timezone
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from access_log.models import AccessLog
from access_log.serializers import AccessLogSerializer
from vms_app.permissions import IsAdminOrSecurity, IsEmployee

from .models import EmployeeProfile


def _profile(request) -> EmployeeProfile:
    return EmployeeProfile.objects.select_related("user").get(user=request.user)


@api_view(["GET"])
@permission_classes([IsEmployee])
def dashboard(request):
    """The signed-in employee's ID card, today's status and their numbers."""
    p = _profile(request)
    today = timezone.localdate()
    logs = AccessLog.objects.filter(content_type=ContentType.objects.get_for_model(p), person_id=p.id)
    open_log = logs.filter(status="in").first()
    guests = p.guests.all()
    return Response({
        "profile": {**p.card(), "email": p.user.email, "phone": p.phone, "qr_payload": f"VMS:E:{p.staff_id}"},
        "on_site": bool(open_log),
        "on_site_since": open_log.time_in if open_log else None,
        "stats": {
            "guests_total": guests.count(),
            "guests_upcoming": guests.filter(visit_date__gte=today, cancelled=False).count(),
            "guests_today": guests.filter(visit_date=today, cancelled=False).count(),
            "devices": p.devices.count(),
            "days_on_site_30d": logs.filter(time_in__date__gte=today - timezone.timedelta(days=29))
            .dates("time_in", "day").count(),
        },
        "recent_visits": AccessLogSerializer(logs[:5], many=True).data,
    })


@api_view(["GET"])
@permission_classes([IsEmployee])
def attendance(request):
    p = _profile(request)
    logs = AccessLog.objects.filter(content_type=ContentType.objects.get_for_model(p), person_id=p.id)[:200]
    return Response(AccessLogSerializer(logs, many=True).data)


@api_view(["GET"])
@permission_classes([IsAdminOrSecurity])
def directory(request):
    """Active employees, for picking a device owner."""
    rows = EmployeeProfile.objects.filter(user__is_active=True).values("id", "full_name", "staff_id", "department")
    return Response(list(rows))
