from rest_framework import mixins, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response

from employee.models import EmployeeProfile
from vms_app.permissions import IsAdminOrSecurity

from .models import Device
from .serializers import DeviceSerializer


class DeviceViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, mixins.CreateModelMixin,
                    mixins.DestroyModelMixin, viewsets.GenericViewSet):
    """
    Employees register and see their own devices (verified later at the gate).
    Security and admins see all devices, register them for anyone, and verify them.
    """

    serializer_class = DeviceSerializer

    def get_queryset(self):
        user = self.request.user
        qs = Device.objects.select_related("owner_employee", "owner_guest")
        if user.role == "employee":
            return qs.filter(owner_employee__user=user)
        if user.role in ("admin", "security"):
            q = self.request.query_params.get("q", "").strip()
            return qs.filter(serial_number__icontains=q) | qs.filter(device_name__icontains=q) if q else qs
        return qs.none()

    def perform_create(self, serializer):
        user = self.request.user
        if user.role == "employee":
            serializer.save(owner_employee=EmployeeProfile.objects.get(user=user), owner_guest=None, registered_by=user)
        else:
            serializer.save(registered_by=user, is_verified=user.role == "security")

    def perform_destroy(self, instance):
        if self.request.user.role == "security":
            raise PermissionDenied("Security can't remove devices.")
        instance.delete()

    @action(detail=True, methods=["post"], permission_classes=[IsAdminOrSecurity])
    def verify(self, request, pk=None):
        device = self.get_object()
        device.is_verified = True
        device.save(update_fields=["is_verified"])
        return Response(self.get_serializer(device).data)
