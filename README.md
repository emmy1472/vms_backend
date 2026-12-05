# Visitor Management System: Backend API

**A QR-code based visitor, employee and device access-control system for organisations.** Employees invite guests, guests receive a time-limited QR pass by email or SMS, and security staff scan passes at the gate to log every entry and exit.

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![Django](https://img.shields.io/badge/Django-5.2-092E20?logo=django&logoColor=white)
![DRF](https://img.shields.io/badge/Django%20REST%20Framework-A30000)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?logo=postgresql&logoColor=white)
![OpenAPI](https://img.shields.io/badge/OpenAPI-Swagger-85EA2D?logo=swagger&logoColor=black)

> Originally built with **Team techPeeps** ([team repo](https://github.com/ElectroNath/vms)). This repository contains my backend implementation and the later production work: settings split, SendGrid email, Cloudinary media, Gunicorn and WhiteNoise.

## Features

- **Role-based access** for Admin, Employee and Security, each with scoped endpoints
- **Guest invitations:** employees invite visitors, and the system generates a unique token and QR code that expires after 24 hours
- **Notifications:** passes are delivered by email (SendGrid) and SMS (Twilio)
- **QR scanning at the gate:** security scans guest, employee ID or device QR codes, and the token is validated in real time
- **Access logs:** time-in and time-out records for guests and employees, with the scanning officer recorded
- **Device registration:** laptops and equipment are linked to an owner and verified on entry and exit
- **Employee onboarding:** staff IDs, QR ID cards and a forced password change on first login
- **Internal messaging** between staff and admins
- **Auto-generated API docs** with drf-spectacular (Swagger UI and ReDoc)

## Tech stack

Django 5 · Django REST Framework · SimpleJWT · PostgreSQL (with `dj-database-url`) · qrcode · Cloudinary · SendGrid · Twilio · drf-spectacular · Gunicorn · WhiteNoise

## Key endpoints

| Area | Endpoints |
|---|---|
| Guests | `/api/guests/` (CRUD) · `POST /api/guests/scan-qr/` · `/api/admin/guests/` · `/api/security/guests/` |
| Employees | `/api/employees/` · `/api/employee-profiles/me/` · `POST /api/employee-profiles/change_password/` · `POST /api/employee-profiles/scan-qr/` |
| Devices | `/api/devices/` · `/api/security/devices/` · `POST /api/devices/scan-qr/` |
| Access logs | `/api/access-logs/` · `POST /api/security/scan/` · `POST /api/security/validate-token/` |
| Messages | `/api/messages/` · `/api/admin/messages/` |
| Docs | `/api/docs/swagger/` · `/api/docs/redoc/` · `/api/schema/` |

## Getting started

```bash
git clone https://github.com/emmy1472/vms_backend.git
cd vms_backend/vms_project

python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

Create a `.env` file in `vms_project/`:

```env
SECRET_KEY=change-me
DATABASE_URL=postgres://user:password@localhost:5432/vms   # optional, SQLite is used by default
SENDGRID_API_KEY=
TWILIO_ACCOUNT_SID=
TWILIO_AUTH_TOKEN=
CLOUDINARY_URL=
```

```bash
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Then open http://localhost:8000/api/docs/swagger/ to explore the API.

## Project structure

```
vms_project/
├── guest/         # Guest invitations, QR passes, token expiry
├── employee/      # Employee profiles, ID QR codes, password policy
├── device/        # Device registration and verification
├── access_log/    # Entry/exit logs and security scanning
├── message/       # Internal messaging
├── vms_app/       # Users, roles and authentication
├── utils/         # SendGrid email and Twilio SMS helpers
└── vms_project/   # Settings (base / dev / prod), URLs, WSGI
```
