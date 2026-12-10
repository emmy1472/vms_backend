"""The gate: security looks up a scanned code, then checks the person in or out."""

from django.contrib.contenttypes.models import ContentType
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from django.utils.dateparse import parse_date
from rest_framework import viewsets
from rest_framework.decorators import api_view, permission_classes
from rest_framework.pagination import LimitOffsetPagination
from rest_framework.response import Response

from device.models import Device
from device.serializers import DeviceSerializer
from employee.models import EmployeeProfile
from guest.models import Guest
from guest.serializers import GuestSerializer
from guest.views import mark_on_site
from vms_app.permissions import IsAdminOrSecurity, IsSecurity

from .models import AccessLog
from .serializers import AccessLogSerializer


def resolve(code: str):
    """
    Turn a scanned QR payload or a typed code into (kind, object).
    QR codes carry a prefix (VMS:G:<token>, VMS:E:<staff id>, VMS:D:<serial>); typed codes don't,
    so we try guest token, then staff ID, then device serial.
    """
    code = (code or "").strip()
    if code.upper().startswith("VMS:") and code.count(":") >= 2:
        _, kind, value = code.split(":", 2)
        kind, value = kind.upper(), value.strip()
        lookups = {"G": ("guest", Guest, "token__iexact"), "E": ("employee", EmployeeProfile, "staff_id__iexact"),
                   "D": ("device", Device, "serial_number__iexact")}
        if kind not in lookups:
            return None, None
        name, model, field = lookups[kind]
        return name, model.objects.filter(**{field: value}).first()
    if not code:
        return None, None
    for name, model, field in (("guest", Guest, "token__iexact"), ("employee", EmployeeProfile, "staff_id__iexact"),
                               ("device", Device, "serial_number__iexact")):
        if obj := model.objects.filter(**{field: code}).first():
            return name, obj
    return None, None


def open_log(person) -> AccessLog | None:
    ct = ContentType.objects.get_for_model(person)
    return AccessLog.objects.filter(content_type=ct, person_id=person.id, status="in").first()


def describe(kind, obj) -> dict:
    """Everything the officer needs to decide: who it is, whether they're inside, and any problem."""
    if kind == "guest":
        log = open_log(obj)
        problem = None if log else obj.pass_problem()  # a guest already inside can always leave
        mark_on_site([obj])
        return {"kind": "guest", "guest": GuestSerializer(obj).data, "on_site": bool(log),
                "since": log.time_in if log else None, "problem": problem,
                "devices": DeviceSerializer(obj.devices.all(), many=True).data,
                "next_action": "out" if log else ("in" if not problem else None)}
    if kind == "employee":
        log = open_log(obj)
        problem = None if obj.user.is_active else "This staff account is deactivated."
        if log:
            problem = None
        return {"kind": "employee", "employee": {**obj.card(), "email": obj.user.email}, "on_site": bool(log),
                "since": log.time_in if log else None, "problem": problem,
                "devices": DeviceSerializer(obj.devices.all(), many=True).data,
                "next_action": "out" if log else ("in" if not problem else None)}
    return {"kind": "device", "device": DeviceSerializer(obj).data, "problem": None,
            "next_action": None if obj.is_verified else "verify"}


@api_view(["POST"])
@permission_classes([IsSecurity])
def lookup(request):
    kind, obj = resolve(request.data.get("code"))
    if not obj:
        return Response({"detail": "No guest pass, staff ID or device matches that code."}, status=404)
    return Response(describe(kind, obj))


@api_view(["POST"])
@permission_classes([IsSecurity])
def check(request):
    """Body: {code, action: "in" | "out" | "verify", device_serial?}."""
    kind, obj = resolve(request.data.get("code"))
    action_ = request.data.get("action")
    if not obj:
        return Response({"detail": "No guest pass, staff ID or device matches that code."}, status=404)

    if kind == "device":
        if action_ != "verify":
            return Response({"detail": "Devices can only be verified."}, status=400)
        obj.is_verified = True
        obj.save(update_fields=["is_verified"])
        return Response({"result": "verified", **describe(kind, obj)})

    if action_ not in ("in", "out"):
        return Response({"detail": "action must be 'in' or 'out'."}, status=400)

    with transaction.atomic():
        current = open_log(obj)
        if action_ == "in":
            if current:
                return Response({"detail": "Already checked in.", **describe(kind, obj)}, status=409)
            if (problem := describe(kind, obj)["problem"]):
                return Response({"detail": problem}, status=400)
            device = None
            if serial := str(request.data.get("device_serial") or "").strip():
                owner = {"owner_guest": obj} if kind == "guest" else {"owner_employee": obj}
                device = Device.objects.filter(serial_number__iexact=serial, **owner).first()
                if not device:
                    return Response({"detail": "That device isn't registered to this person."}, status=400)
                if not device.is_verified:
                    device.is_verified = True
                    device.save(update_fields=["is_verified"])
            AccessLog.objects.create(person_type=kind, person=obj, person_name=obj.full_name, device=device,
                                     scanned_by=request.user)
            if kind == "guest" and not obj.is_verified:
                obj.is_verified = True
                obj.save(update_fields=["is_verified"])
            result = "checked_in"
        else:
            if not current:
                return Response({"detail": "Not checked in, so can't check out.", **describe(kind, obj)}, status=409)
            current.time_out = timezone.now()
            current.status = "out"
            current.save(update_fields=["time_out", "status"])
            result = "checked_out"
    return Response({"result": result, **describe(kind, obj)})


@api_view(["GET"])
@permission_classes([IsAdminOrSecurity])
def gate_today(request):
    """Expected guests today plus everyone currently inside."""
    today = timezone.localdate()
    expected = mark_on_site(Guest.objects.select_related("invited_by").filter(visit_date=today, cancelled=False))
    inside = AccessLog.objects.filter(status="in").select_related("device", "scanned_by")
    return Response({
        "date": today,
        "expected": GuestSerializer(expected, many=True).data,
        "on_site": AccessLogSerializer(inside, many=True).data,
        "counts": {
            "expected": len(expected),
            "arrived": sum(1 for g in expected if g.is_verified),
            "on_site": inside.count(),
            "scans_today": AccessLog.objects.filter(Q(time_in__date=today) | Q(time_out__date=today)).count(),
        },
    })


class LogPagination(LimitOffsetPagination):
    default_limit = 50
    max_limit = 500


class AccessLogViewSet(viewsets.ReadOnlyModelViewSet):
    """All gate activity. Filters: ?person_type=, ?status=in|out, ?date=YYYY-MM-DD, ?q=name."""

    serializer_class = AccessLogSerializer
    permission_classes = [IsAdminOrSecurity]
    pagination_class = LogPagination

    def get_queryset(self):
        qs = AccessLog.objects.select_related("device", "scanned_by")
        p = self.request.query_params
        if p.get("person_type") in ("employee", "guest"):
            qs = qs.filter(person_type=p["person_type"])
        if p.get("status") in ("in", "out"):
            qs = qs.filter(status=p["status"])
        if d := parse_date(p.get("date", "") or ""):
            qs = qs.filter(time_in__date=d)
        if q := p.get("q", "").strip():
            qs = qs.filter(person_name__icontains=q)
        return qs
