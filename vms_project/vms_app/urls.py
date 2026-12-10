from django.urls import include, path
from rest_framework.routers import DefaultRouter
from rest_framework_simplejwt.views import TokenRefreshView

from . import views

router = DefaultRouter()
router.register("admin/staff", views.StaffViewSet, basename="staff")

urlpatterns = [
    path("health/", views.health, name="health"),
    path("auth/login/", views.LoginView.as_view(), name="login"),
    path("auth/refresh/", TokenRefreshView.as_view(), name="token-refresh"),
    path("auth/me/", views.me, name="me"),
    path("auth/change-password/", views.change_password, name="change-password"),
    path("auth/forgot-password/", views.forgot_password, name="forgot-password"),
    path("auth/reset-password/", views.reset_password, name="reset-password"),
    path("admin/overview/", views.AdminOverviewView.as_view(), name="admin-overview"),
    path("cron/reset-demo/", views.reset_demo, name="reset-demo"),
    path("", include(router.urls)),
]
