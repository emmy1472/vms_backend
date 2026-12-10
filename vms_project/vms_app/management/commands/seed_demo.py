"""Fill the database with a realistic week at the gate, plus one shared demo login per role."""

import random
import secrets
from datetime import datetime, time, timedelta

from django.contrib.contenttypes.models import ContentType
from django.core.management.base import BaseCommand
from django.db import transaction
from django.utils import timezone

from access_log.models import AccessLog
from device.models import Device
from employee.models import EmployeeProfile
from guest.models import Guest
from message.models import Message
from vms_app.models import User

DEMO_PASSWORD = "netco-demo"  # public on purpose: shown on the sign-in page; demo accounts can't change it

DEMO_ACCOUNTS = [
    # username, role, first, last
    ("demo.admin", "admin", "Halima", "Bello"),
    ("demo.employee", "employee", "Chinedu", "Okafor"),
    ("demo.security", "security", "Musa", "Abdullahi"),
]

EMPLOYEES = [
    # full name, department, position, staff id
    ("Chinedu Okafor", "Grid Operations", "Senior Control Engineer", "NT-10482"),
    ("Aisha Lawal", "Human Resources", "HR Business Partner", "NT-10217"),
    ("Tunde Adeyemi", "Information Technology", "Network Administrator", "NT-10655"),
    ("Ngozi Eze", "Finance", "Financial Analyst", "NT-10391"),
    ("Ibrahim Sani", "Health, Safety & Environment", "HSE Officer", "NT-10744"),
    ("Funmilayo Ogunleye", "Procurement", "Procurement Lead", "NT-10128"),
    ("Emeka Nwosu", "Grid Operations", "Protection Engineer", "NT-10903"),
    ("Zainab Yusuf", "Legal", "Legal Counsel", "NT-10566"),
]

SECURITY = [("Musa", "Abdullahi"), ("Grace", "Udoh")]

GUESTS = [
    ("Kelechi Obi", "Siemens Energy", "Transformer inspection"), ("Sarah Mensah", "Deloitte", "Quarterly audit"),
    ("Yemi Alade", "Lagos State Ministry of Power", "Grid expansion meeting"), ("David Etim", "Huawei Nigeria", "SCADA network upgrade"),
    ("Bisi Akande", "", "Job interview"), ("Olumide Bankole", "KPMG", "Tax review"),
    ("Fatima Garba", "NERC", "Compliance visit"), ("Peter Okon", "ABB", "Switchgear maintenance"),
    ("Amaka Igwe", "", "Job interview"), ("Segun Afolabi", "Access Bank", "Treasury meeting"),
    ("Hauwa Musa", "Red Cross", "First-aid training"), ("Chukwuma Ibe", "GE Vernova", "Turbine parts delivery"),
    ("Rukayat Bello", "PwC", "Risk workshop"), ("Femi Johnson", "MTN Business", "Fibre link survey"),
    ("Lami Danjuma", "", "Internship orientation"), ("Victor Udo", "Schneider Electric", "Relay testing"),
    ("Joy Nnamdi", "Ernst & Young", "Payroll audit"), ("Abdul Kareem", "Julius Berger", "Site access road works"),
    ("Esther Akpan", "", "Family visit"), ("Gbenga Oyelaran", "Oracle", "ERP demo"),
    ("Nkechi Uzor", "World Bank", "Project monitoring"), ("Babajide Ola", "Dangote Cement", "Power supply agreement"),
    ("Hadiza Aliyu", "", "Job interview"), ("Ifeanyi Chukwu", "Cisco", "Firewall installation"),
]

LAPTOPS = ["Dell Latitude 5440", "HP EliteBook 840", "Lenovo ThinkPad T14", "MacBook Pro 14", "Surface Laptop 5"]


def at(day, hour, minute):
    return timezone.make_aware(datetime.combine(day, time(hour, minute)))


class Command(BaseCommand):
    help = "Create demo accounts and a week of realistic gate activity."

    def add_arguments(self, parser):
        parser.add_argument("--reset", action="store_true", help="Delete existing VMS data first (keeps superusers).")

    @transaction.atomic
    def handle(self, *args, reset=False, **opts):
        rnd = random.Random(7)
        now = timezone.now()
        today = timezone.localdate()
        if reset:
            for model in (AccessLog, Device, Guest, Message, EmployeeProfile):
                model.objects.all().delete()
            User.objects.filter(is_superuser=False).delete()
        elif User.objects.filter(is_demo=True).exists():
            self.stdout.write("Demo data already present; use --reset to rebuild.")
            return

        def make_user(username, role, first, last, demo=False):
            u = User(username=username, role=role, first_name=first, last_name=last, is_demo=demo,
                     email=f"{username.replace('.', '_')}@vms-demo.test", must_change_password=False)
            u.set_password(DEMO_PASSWORD if demo else secrets.token_urlsafe(16))
            u.save()
            return u

        admin = make_user(*DEMO_ACCOUNTS[0], demo=True)
        demo_emp = make_user(*DEMO_ACCOUNTS[1], demo=True)
        guard = make_user(*DEMO_ACCOUNTS[2], demo=True)
        guards = [guard, make_user("grace.udoh", "security", *SECURITY[1])]

        employees = []
        for i, (name, dept, pos, sid) in enumerate(EMPLOYEES):
            first, last = name.split(" ", 1)
            user = demo_emp if i == 0 else make_user(f"{first}.{last}".lower(), "employee", first, last)
            employees.append(EmployeeProfile.objects.create(user=user, full_name=name, department=dept, position=pos,
                                                            staff_id=sid, phone=f"+23480{rnd.randint(10000000, 99999999)}"))

        devices = []
        for i, emp in enumerate(employees[:6]):
            devices.append(Device.objects.create(owner_employee=emp, device_name=LAPTOPS[i % len(LAPTOPS)],
                                                 serial_number=f"SN-{emp.staff_id[3:]}-{rnd.randint(100, 999)}",
                                                 is_verified=i != 2, registered_by=guard))

        emp_ct = ContentType.objects.get_for_model(EmployeeProfile)
        guest_ct = ContentType.objects.get_for_model(Guest)
        logs = []

        # Staff attendance for the last 14 days (weekdays), most staff on most days.
        for back in range(13, -1, -1):
            day = today - timedelta(days=back)
            if day.weekday() >= 5:
                continue
            for emp in employees:
                if rnd.random() < 0.15:
                    continue
                t_in = at(day, 7, 30) + timedelta(minutes=rnd.randint(0, 95))
                t_out = at(day, 16, 30) + timedelta(minutes=rnd.randint(0, 120))
                if day == today:
                    if t_in > now:
                        continue
                    t_out = None if t_out > now or rnd.random() < 0.9 else t_out
                dev = next((d for d in devices if d.owner_employee_id == emp.id and d.is_verified), None)
                logs.append(AccessLog(person_type="employee", content_type=emp_ct, person_id=emp.id,
                                      person_name=emp.full_name, device=dev if rnd.random() < 0.6 else None,
                                      scanned_by=rnd.choice(guards), time_in=t_in, time_out=t_out,
                                      status="out" if t_out else "in"))

        # Guests: past visits, today's expected list (some arrived), and upcoming invitations.
        offsets = [-12, -11, -9, -8, -7, -5, -4, -3, -2, -1, -1, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4, 6, 8, 11]
        for i, ((name, company, purpose), off) in enumerate(zip(GUESTS, offsets)):
            day = today + timedelta(days=off)
            host = employees[0] if i % 3 == 0 else employees[1 + i % 7]  # the demo employee hosts a third of them
            g = Guest.objects.create(full_name=name, company=company, purpose=purpose, invited_by=host, visit_date=day,
                                     email=f"{name.split()[0].lower()}@guest-demo.test", phone="")
            Guest.objects.filter(pk=g.pk).update(created_at=at(day - timedelta(days=rnd.randint(1, 5)), 10, 0))
            visited = off < 0 and rnd.random() < 0.85
            arrived_today = off == 0 and i % 2 == 0  # some of today's guests are in, the rest still expected
            if visited or arrived_today:
                t_in = at(day, 9, 0) + timedelta(minutes=rnd.randint(0, 300))
                if day == today and t_in > now:
                    continue  # not arrived yet at seeding time
                t_out = t_in + timedelta(minutes=rnd.randint(40, 180))
                if day == today and (t_out > now or i % 2 == 0):
                    t_out = None
                g.is_verified = True
                g.save(update_fields=["is_verified"])
                logs.append(AccessLog(person_type="guest", content_type=guest_ct, person_id=g.id, person_name=name,
                                      scanned_by=rnd.choice(guards), time_in=t_in, time_out=t_out,
                                      status="out" if t_out else "in"))
                if i % 4 == 1:
                    Device.objects.create(owner_guest=g, device_name=rnd.choice(LAPTOPS), registered_by=guard,
                                          serial_number=f"GV-{g.token}", is_verified=True)
            elif off < 0 and i == 3:
                g.cancelled = True
                g.save(update_fields=["cancelled"])

        AccessLog.objects.bulk_create(logs)

        for days_ago, subject, body in [
            (6, "Fire drill on Thursday", "There will be a full evacuation drill on Thursday at 11:00. Assemble at Point B by the car park."),
            (2, "New visitor policy", "All guests must now be invited through VMS at least a day ahead. Walk-in guests will be held at reception until their host confirms."),
            (0, "Gate 2 closed for maintenance", "Gate 2 is closed today until 18:00. Please use the main gate and allow a few extra minutes."),
        ]:
            m = Message.objects.create(sender=admin, subject=subject, content=body)
            Message.objects.filter(pk=m.pk).update(created_at=now - timedelta(days=days_ago, hours=rnd.randint(1, 5)))

        self.stdout.write(self.style.SUCCESS(
            f"Seeded {User.objects.count()} users, {Guest.objects.count()} guests, {len(logs)} gate logs. "
            f"Demo logins: demo.admin / demo.employee / demo.security, password '{DEMO_PASSWORD}'."))
