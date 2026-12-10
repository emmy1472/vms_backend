from django.urls import include, path
from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register("access-logs", views.AccessLogViewSet, basename="access-log")

urlpatterns = [
    path("", include(router.urls)),
    path("gate/lookup/", views.lookup, name="gate-lookup"),
    path("gate/check/", views.check, name="gate-check"),
    path("gate/today/", views.gate_today, name="gate-today"),
]
