from django.urls import include, path
from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register("guests", views.GuestViewSet, basename="guest")

urlpatterns = [
    path("", include(router.urls)),
    path("passes/<str:token>/", views.public_pass, name="public-pass"),
]
