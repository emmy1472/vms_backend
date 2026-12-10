import os

import dj_database_url

from .base import *  # noqa: F401,F403
from .base import env_list

DEBUG = False
SECRET_KEY = os.environ["SECRET_KEY"]
ALLOWED_HOSTS = env_list("ALLOWED_HOSTS", ".vercel.app")

# Postgres (Supabase session pooler). Tables live in their own "vms" schema, which
# Supabase's public REST API does not expose. See vms_app/apps.py for search_path.
DATABASES = {"default": dj_database_url.parse(os.environ["DATABASE_URL"].strip(), conn_max_age=0, ssl_require=True)}
# The password can be given on its own (DB_PASSWORD) so symbols in it never need URL-encoding.
if os.getenv("DB_PASSWORD"):
    DATABASES["default"]["PASSWORD"] = os.environ["DB_PASSWORD"]
DATABASES["default"]["NAME"] = DATABASES["default"].get("NAME") or "postgres"
DB_SCHEMA = os.getenv("DB_SCHEMA", "vms")

SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_CONTENT_TYPE_NOSNIFF = True

if os.getenv("SENDGRID_API_KEY"):
    EMAIL_BACKEND = "django.core.mail.backends.smtp.EmailBackend"
    EMAIL_HOST = "smtp.sendgrid.net"
    EMAIL_PORT = 587
    EMAIL_USE_TLS = True
    EMAIL_HOST_USER = "apikey"
    EMAIL_HOST_PASSWORD = os.environ["SENDGRID_API_KEY"]
