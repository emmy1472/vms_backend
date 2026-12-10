from rest_framework import viewsets

from vms_app.permissions import IsAdminOrReadOnly

from .models import Message
from .serializers import MessageSerializer


class MessageViewSet(viewsets.ModelViewSet):
    """Announcements: admins post, everyone signed in reads."""

    queryset = Message.objects.select_related("sender", "sender__employeeprofile")
    serializer_class = MessageSerializer
    permission_classes = [IsAdminOrReadOnly]
    http_method_names = ["get", "post", "delete", "head", "options"]

    def perform_create(self, serializer):
        serializer.save(sender=self.request.user)
