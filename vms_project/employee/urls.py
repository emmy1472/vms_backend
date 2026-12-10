from django.urls import path

from . import views

urlpatterns = [
    path("employee/dashboard/", views.dashboard, name="employee-dashboard"),
    path("employee/attendance/", views.attendance, name="employee-attendance"),
    path("employees/directory/", views.directory, name="employee-directory"),
]
