"""Vercel entrypoint: the Django WSGI app."""
import os

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "vms_project.settings")

from django.core.wsgi import get_wsgi_application  # noqa: E402

app = get_wsgi_application()
