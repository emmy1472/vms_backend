from django.contrib.contenttypes.models import ContentType
from django.db.models import Q
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action, api_view, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.throttling import AnonRateThrottle

from access_log.models import AccessLog
from employee.models import EmployeeProfile
from utils.notify import notify_guest

from .models import Guest
from .serializers import GuestSerializer, PublicPassSerializer


def mark_on_site(guests):
    """Flag guests who are currently inside (an open access log) so their status reads 'on_site'."""
    guests = list(guests)
    ct = ContentType.objects.get_for_model(Guest)
    inside = set(AccessLog.objects.filter(content_type=ct, status="in", person_id__in=[g.id for g in guests])
                 .values_list("person_id", flat=True))
    for g in guests:
        g._on_site = g.id in inside
    return guests


class GuestViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, mixins.CreateModelMixin, viewsets.GenericViewSet):
    """
    Employees invite guests and see their own invitations.
    Admins and security see everyone's. Filters: ?scope=today|upcoming|past, ?q=search.
    """

    serializer_class = GuestSerializer

    def get_queryset(self):
        user = self.request.user
        qs = Guest.objects.select_related("invited_by")
        if user.role == "employee":
            qs = qs.filter(invited_by__user=user)
        elif user.role not in ("admin", "security"):
            return qs.none()
        today = timezone.localdate()
        scope = self.request.query_params.get("scope")
        if scope == "today":
            qs = qs.filter(visit_date=today, cancelled=False).order_by("full_name")
        elif scope == "upcoming":
            qs = qs.filter(visit_date__gte=today, cancelled=False).order_by("visit_date", "full_name")
        elif scope == "past":
            qs = qs.filter(visit_date__lt=today)
        if q := self.request.query_params.get("q", "").strip():
            qs = qs.filter(Q(full_name__icontains=q) | Q(company__icontains=q) | Q(token__iexact=q)
                           | Q(invited_by__full_name__icontains=q))
        return qs

    def list(self, request, *args, **kwargs):
        guests = mark_on_site(self.get_queryset()[:300])
        return Response(self.get_serializer(guests, many=True).data)

    def create(self, request, *args, **kwargs):
        if request.user.role != "employee":
            return Response({"detail": "Only employees can invite guests."}, status=403)
        s = self.get_serializer(data=request.data)
        s.is_valid(raise_exception=True)
        guest = s.save(invited_by=EmployeeProfile.objects.get(user=request.user))
        delivery = notify_guest(guest)
        return Response({**self.get_serializer(guest).data, "delivery": delivery}, status=status.HTTP_201_CREATED)

    @action(detail=True, methods=["post"])
    def cancel(self, request, pk=None):
        guest = self.get_object()
        if request.user.role not in ("employee", "admin"):
            return Response({"detail": "Not allowed."}, status=403)
        if guest.is_verified:
            return Response({"detail": "This guest has already arrived."}, status=400)
        guest.cancelled = True
        guest.save(update_fields=["cancelled"])
        return Response(self.get_serializer(guest).data)

    @action(detail=True, methods=["post"])
    def resend(self, request, pk=None):
        guest = self.get_object()
        if guest.cancelled or guest.visit_date < timezone.localdate():
            return Response({"detail": "This pass is no longer valid."}, status=400)
        return Response({"delivery": notify_guest(guest)})


class PassThrottle(AnonRateThrottle):
    rate = "60/min"


@api_view(["GET"])
@permission_classes([AllowAny])
@throttle_classes([PassThrottle])
def public_pass(request, token):
    """The guest's own pass page. Anyone with the link can view it, so no contact details are included."""
    guest = get_object_or_404(Guest.objects.select_related("invited_by"), token=token.upper())
    return Response(PublicPassSerializer(guest).data)
