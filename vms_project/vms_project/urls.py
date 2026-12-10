from django.contrib import admin
from django.urls import include, path
from django.views.generic import RedirectView
from drf_spectacular.views import SpectacularAPIView, SpectacularRedocView, SpectacularSwaggerView

urlpatterns = [
    path("", RedirectView.as_view(url="/api/docs/", permanent=False)),
    path("ams_netco/", admin.site.urls),
    path("api/", include("vms_app.urls")),
    path("api/", include("employee.urls")),
    path("api/", include("guest.urls")),
    path("api/", include("device.urls")),
    path("api/", include("access_log.urls")),
    path("api/", include("message.urls")),
    path("api/schema/", SpectacularAPIView.as_view(), name="schema"),
    path("api/docs/", SpectacularSwaggerView.as_view(url_name="schema"), name="swagger-ui"),
    path("api/docs/redoc/", SpectacularRedocView.as_view(url_name="schema"), name="redoc"),
]
