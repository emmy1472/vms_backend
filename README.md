# NETCO Visitor Management System

**Guests are invited ahead of time, get a QR pass, and are scanned in and out at the gate, so security always knows who is on site.**

[![CI](https://github.com/emmy1472/vms_backend/actions/workflows/ci.yml/badge.svg)](https://github.com/emmy1472/vms_backend/actions/workflows/ci.yml)
![Django](https://img.shields.io/badge/Django-5.2-092E20?logo=django&logoColor=white)
![React](https://img.shields.io/badge/React-19-149ECA?logo=react&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?logo=postgresql&logoColor=white)

**Live demo:** https://netco-vms.vercel.app · **API docs:** https://netco-vms-api.vercel.app/api/docs/

On the sign-in page, pick **Admin**, **Employee** or **Security** to explore with a shared demo account. Demo data resets every day.

> Originally built for NETCO with **Team techPeeps** ([team repo](https://github.com/ElectroNath/vms)). This repository holds my backend, plus the later work to finish and deploy it: a rewritten API, a new React frontend, tests and CI.

![Admin overview](docs/overview.jpg)

## How it works

| Role | What they do |
|---|---|
| **Employee** | Invites a guest for a date. The guest gets a pass link with a QR code and an 8-character access code (by email or SMS when configured). Registers their own laptops, sees their attendance, and shows a QR staff ID at the gate. |
| **Security** | Scans passes, staff IDs and device tags with the device camera, or types a code. The gate screen says clearly whether to admit, then checks the person in or out. Sees today's expected guests and everyone inside. |
| **Admin** | Creates staff accounts (with one-time temporary passwords), sees live and 14-day gate activity, browses guests, devices and access logs, and posts announcements to all staff. |

A guest pass is valid **only on the visit date**, can be cancelled by the host, and can't be used to enter twice without leaving. Check-out closes the same access-log entry, so every visit has a time in, a time out and a duration.

## What changed from the original

- **Gate logic fixed:** check-out used to create a second log instead of closing the visit; scanning with a device crashed (a serial number was written to a foreign key). One `gate/lookup` and `gate/check` flow now handles guests, staff and devices.
- **Pass expiry fixed:** the 24-hour expiry was computed once at server start, so passes could be born expired. Passes now follow the visit date.
- **Security:** any signed-in user could create accounts; every account shared the same default password; the reset code leaked in the login token and response and never expired. Now staff creation is admin-only, temporary passwords are random, reset codes expire after 10 minutes, lock after 5 tries, and responses don't reveal whether an email exists. Login and reset endpoints are rate-limited.
- **Production settings** were chosen from the current *git branch*, so a deploy without git ran with `DEBUG=True` on SQLite. Settings now come from `DJANGO_ENV`.
- **No hard dependency on Cloudinary, SendGrid or Twilio:** QR codes are rendered in the browser; email and SMS send only when keys are set and never block an invite.
- **New frontend** (React 19 + TypeScript) replacing the unfinished one, which called endpoints that didn't exist.
- **19 API tests** and GitHub Actions CI for the API and the web app.

## Tech

**API:** Django 5.2 · Django REST Framework · SimpleJWT · PostgreSQL · drf-spectacular (OpenAPI) · WhiteNoise · qrcode
**Web:** React 19 · TypeScript · Vite · React Router 7 · qr-scanner (camera) · qrcode.react
**Hosting:** Vercel (API as a Python function, web app as static) · Supabase Postgres · Vercel Cron for the daily demo reset

## API

Interactive docs at `/api/docs/`. The main routes:

| Area | Routes |
|---|---|
| Auth | `POST auth/login/` · `auth/refresh/` · `auth/me/` · `auth/change-password/` · `auth/forgot-password/` · `auth/reset-password/` |
| Admin | `admin/overview/` · `admin/staff/` (+ `deactivate/`, `activate/`, `reset-password/`) |
| Guests | `guests/` (`?scope=today\|upcoming\|past`, `?q=`) · `guests/{id}/cancel/` · `guests/{id}/resend/` · public `passes/{token}/` |
| Gate | `gate/lookup/` · `gate/check/` · `gate/today/` · `access-logs/` |
| Devices | `devices/` · `devices/{id}/verify/` |
| Employee | `employee/dashboard/` · `employee/attendance/` · `employees/directory/` |
| Announcements | `messages/` |

QR codes carry a typed payload (`VMS:G:<guest code>`, `VMS:E:<staff id>`, `VMS:D:<serial>`); typed codes without a prefix also work.

## Run it locally

```bash
# API (SQLite, emails printed to the console)
cd vms_project
python -m venv .venv && .venv/Scripts/activate      # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python manage.py migrate
python manage.py seed_demo                          # demo accounts + a week of gate activity
python manage.py runserver

# Web app (proxies /api to :8000)
cd frontend
npm install
npm run dev                                         # http://localhost:5173
```

Run the tests with `python manage.py test tests`. Production environment variables are listed in [`vms_project/.env.example`](vms_project/.env.example).

## Layout

```
vms_project/      Django API (Vercel project root)
  vms_app/        users, roles, auth, admin overview, demo seed command
  employee/       staff profiles, dashboard, attendance
  guest/          invitations and public passes
  device/         device registration and verification
  access_log/     gate lookup, check-in/out, logs
  message/        announcements
  utils/          optional email and SMS
  tests/          API tests
frontend/         React web app (Vercel project root)
```
