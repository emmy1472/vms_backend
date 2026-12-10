from django.apps import AppConfig
from django.conf import settings
from django.db.backends.signals import connection_created


def _use_schema(sender, connection, **kwargs):
    """Keep VMS tables in their own Postgres schema (not exposed by Supabase's REST API)."""
    schema = getattr(settings, "DB_SCHEMA", None)
    if schema and connection.vendor == "postgresql":
        with connection.cursor() as cursor:
            cursor.execute(f'CREATE SCHEMA IF NOT EXISTS "{schema}"; SET search_path TO "{schema}"')


class VmsAppConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "vms_app"

    def ready(self):
        connection_created.connect(_use_schema, dispatch_uid="vms_schema")
