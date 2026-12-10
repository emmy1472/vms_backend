from datetime import timedelta

from django.core import mail
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from access_log.models import AccessLog
from device.models import Device
from employee.models import EmployeeProfile
from guest.models import Guest
from vms_app.models import User

PW = "S3cure-pass-99"


def make(role, username, demo=False, **profile):
    u = User.objects.create_user(username=username, password=PW, role=role, email=f"{username}@x.test",
                                 must_change_password=False, is_demo=demo)
    if role == "employee":
        EmployeeProfile.objects.create(user=u, full_name=profile.get("name", username.title()), department="Ops",
                                       position="Engineer", staff_id=profile.get("staff_id", f"NT-{u.id:05d}"))
    return u


def client_for(user):
    c = APIClient()
    c.force_authenticate(user)
    return c


class AuthTests(TestCase):
    def test_login_returns_role_and_no_otp(self):
        make("security", "gate")
        r = APIClient().post("/api/auth/login/", {"username": "gate", "password": PW}, format="json")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data["user"]["role"], "security")
        self.assertNotIn("reset_otp", str(r.data))

    def test_demo_account_cannot_change_password(self):
        u = make("admin", "boss", demo=True)
        r = client_for(u).post("/api/auth/change-password/", {"current_password": PW, "new_password": "An0ther-pass!"})
        self.assertEqual(r.status_code, 403)

    def test_change_password_clears_flag(self):
        u = make("employee", "emp")
        u.must_change_password = True
        u.save()
        r = client_for(u).post("/api/auth/change-password/", {"current_password": PW, "new_password": "An0ther-pass!"})
        self.assertEqual(r.status_code, 200)
        u.refresh_from_db()
        self.assertFalse(u.must_change_password)

    @override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
    def test_password_reset_with_code(self):
        u = make("employee", "emp")
        c = APIClient()
        self.assertEqual(c.post("/api/auth/forgot-password/", {"email": "nobody@x.test"}).status_code, 200)
        self.assertEqual(len(mail.outbox), 0)
        c.post("/api/auth/forgot-password/", {"email": u.email})
        u.refresh_from_db()
        self.assertEqual(len(u.reset_otp), 6)
        bad = c.post("/api/auth/reset-password/", {"email": u.email, "otp": "000000" if u.reset_otp != "000000" else "111111", "new_password": "Fresh-pass-42"})
        self.assertEqual(bad.status_code, 400)
        ok = c.post("/api/auth/reset-password/", {"email": u.email, "otp": u.reset_otp, "new_password": "Fresh-pass-42"})
        self.assertEqual(ok.status_code, 200)
        self.assertTrue(APIClient().post("/api/auth/login/", {"username": "emp", "password": "Fresh-pass-42"}).status_code == 200)

    def test_expired_code_rejected(self):
        u = make("employee", "emp")
        u.reset_otp, u.reset_otp_expires = "123456", timezone.now() - timedelta(minutes=1)
        u.save()
        r = APIClient().post("/api/auth/reset-password/", {"email": u.email, "otp": "123456", "new_password": "Fresh-pass-42"})
        self.assertEqual(r.status_code, 400)


class StaffTests(TestCase):
    def test_only_admin_creates_staff(self):
        emp = make("employee", "emp")
        r = client_for(emp).post("/api/admin/staff/", {"username": "x", "role": "admin"})
        self.assertEqual(r.status_code, 403)

    def test_admin_creates_employee_with_temporary_password(self):
        admin = make("admin", "boss")
        r = client_for(admin).post("/api/admin/staff/", {
            "username": "new.hire", "email": "n@x.test", "role": "employee", "full_name": "New Hire",
            "department": "IT", "position": "Analyst", "staff_id": "NT-20001"}, format="json")
        self.assertEqual(r.status_code, 201, r.data)
        user = User.objects.get(username="new.hire")
        self.assertTrue(user.must_change_password)
        self.assertTrue(user.check_password(r.data["temporary_password"]))
        self.assertEqual(user.employeeprofile.staff_id, "NT-20001")

    def test_employee_needs_profile_fields(self):
        admin = make("admin", "boss")
        r = client_for(admin).post("/api/admin/staff/", {"username": "n", "role": "employee"}, format="json")
        self.assertEqual(r.status_code, 400)
        self.assertIn("staff_id", r.data)

    def test_demo_accounts_protected(self):
        admin = make("admin", "boss")
        demo = make("security", "demo.security", demo=True)
        self.assertEqual(client_for(admin).post(f"/api/admin/staff/{demo.id}/deactivate/").status_code, 403)


class GateTests(TestCase):
    def setUp(self):
        self.host = make("employee", "host", name="Ada Host", staff_id="NT-1")
        self.guard = make("security", "gate")
        self.emp_client = client_for(self.host)
        self.gate = client_for(self.guard)

    def invite(self, days=0):
        r = self.emp_client.post("/api/guests/", {"full_name": "Visiting Vic", "email": "vic@x.test",
                                                  "purpose": "Meeting",
                                                  "visit_date": (timezone.localdate() + timedelta(days=days)).isoformat()})
        self.assertEqual(r.status_code, 201, r.data)
        return r.data

    def test_invite_and_public_pass(self):
        g = self.invite()
        self.assertEqual(len(g["token"]), 8)
        r = APIClient().get(f"/api/passes/{g['token']}/")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data["host_name"], "Ada Host")
        self.assertNotIn("email", r.data)
        self.assertIsNone(r.data["problem"])

    def test_invite_needs_contact_and_future_date(self):
        r = self.emp_client.post("/api/guests/", {"full_name": "X", "purpose": "Y", "visit_date": timezone.localdate().isoformat()})
        self.assertEqual(r.status_code, 400)
        r = self.emp_client.post("/api/guests/", {"full_name": "X", "purpose": "Y", "email": "x@x.test",
                                                  "visit_date": (timezone.localdate() - timedelta(days=1)).isoformat()})
        self.assertEqual(r.status_code, 400)

    def test_guest_check_in_then_out_closes_same_log(self):
        g = self.invite()
        look = self.gate.post("/api/gate/lookup/", {"code": f"VMS:G:{g['token']}"})
        self.assertEqual(look.data["next_action"], "in")
        r = self.gate.post("/api/gate/check/", {"code": g["token"].lower(), "action": "in"})
        self.assertEqual(r.data["result"], "checked_in")
        self.assertTrue(Guest.objects.get(token=g["token"]).is_verified)
        self.assertEqual(self.gate.post("/api/gate/check/", {"code": g["token"], "action": "in"}).status_code, 409)
        r = self.gate.post("/api/gate/check/", {"code": g["token"], "action": "out"})
        self.assertEqual(r.data["result"], "checked_out")
        self.assertEqual(AccessLog.objects.count(), 1)
        log = AccessLog.objects.get()
        self.assertEqual(log.status, "out")
        self.assertIsNotNone(log.time_out)

    def test_pass_for_another_day_refused(self):
        g = self.invite(days=2)
        r = self.gate.post("/api/gate/check/", {"code": g["token"], "action": "in"})
        self.assertEqual(r.status_code, 400)
        self.assertIn("isn't valid yet", r.data["detail"])

    def test_cancelled_pass_refused(self):
        g = self.invite()
        self.emp_client.post(f"/api/guests/{g['id']}/cancel/")
        self.assertEqual(self.gate.post("/api/gate/check/", {"code": g["token"], "action": "in"}).status_code, 400)

    def test_employee_scan_with_device(self):
        profile = self.host.employeeprofile
        Device.objects.create(owner_employee=profile, device_name="Laptop", serial_number="SN-1")
        r = self.gate.post("/api/gate/check/", {"code": "VMS:E:NT-1", "action": "in", "device_serial": "sn-1"})
        self.assertEqual(r.status_code, 200, r.data)
        self.assertTrue(Device.objects.get().is_verified)
        self.assertEqual(AccessLog.objects.get().device.serial_number, "SN-1")
        bad = self.gate.post("/api/gate/check/", {"code": "NT-1", "action": "out"})
        self.assertEqual(bad.data["result"], "checked_out")

    def test_unknown_code_and_role_guard(self):
        self.assertEqual(self.gate.post("/api/gate/lookup/", {"code": "NOPE"}).status_code, 404)
        self.assertEqual(self.emp_client.post("/api/gate/lookup/", {"code": "NT-1"}).status_code, 403)

    def test_employee_sees_only_own_guests(self):
        self.invite()
        other = make("employee", "other", staff_id="NT-2")
        self.assertEqual(len(client_for(other).get("/api/guests/").data), 0)
        self.assertEqual(len(self.gate.get("/api/guests/?scope=today").data), 1)

    def test_dashboards(self):
        self.invite()
        self.assertEqual(self.emp_client.get("/api/employee/dashboard/").data["stats"]["guests_today"], 1)
        self.assertEqual(self.gate.get("/api/gate/today/").data["counts"]["expected"], 1)
        admin = make("admin", "boss")
        r = client_for(admin).get("/api/admin/overview/")
        self.assertEqual(len(r.data["daily"]), 14)


class SeedTests(TestCase):
    def test_seed_demo_builds_data(self):
        from django.core.management import call_command
        call_command("seed_demo", verbosity=0)
        self.assertTrue(User.objects.filter(username="demo.security", is_demo=True).exists())
        self.assertGreater(AccessLog.objects.count(), 20)
        call_command("seed_demo", reset=True, verbosity=0)
        self.assertEqual(User.objects.filter(is_demo=True).count(), 3)
