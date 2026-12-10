from rest_framework.permissions import BasePermission


def _role(request) -> str | None:
    return getattr(request.user, "role", None) if request.user and request.user.is_authenticated else None


class IsAdmin(BasePermission):
    def has_permission(self, request, view):
        return _role(request) == "admin"


class IsEmployee(BasePermission):
    def has_permission(self, request, view):
        return _role(request) == "employee"


class IsSecurity(BasePermission):
    def has_permission(self, request, view):
        return _role(request) == "security"


class IsAdminOrSecurity(BasePermission):
    def has_permission(self, request, view):
        return _role(request) in ("admin", "security")


class IsAdminOrReadOnly(BasePermission):
    """Admins can write; any signed-in user can read."""

    def has_permission(self, request, view):
        role = _role(request)
        return role == "admin" or (role is not None and request.method in ("GET", "HEAD", "OPTIONS"))
