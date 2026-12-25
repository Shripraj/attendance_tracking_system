<<<<<<< HEAD
# QR attendance

## Setup
1. MySQL: `CREATE DATABASE attendance CHARACTER SET utf8mb4; CREATE USER 'attendance'@'localhost' IDENTIFIED BY 'password'; GRANT ALL ON attendance.* TO 'attendance'@'localhost';`
2. `python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt`
3. `cp .env.example .env` and edit it. BASE_URL must be an address phones can reach.
4. `flask db upgrade`, then `flask seed` (demo only).
5. `flask run --host 0.0.0.0 --port 8000`

Demo logins (password `Demo@12345`): `admin`, `hod`, `faculty`, `CSEA01`-`CSEA30`, `CSEB01`-`CSEB30`, `CSEC01`-`CSEC30`. Never seed production.

## Tests
`pytest` uses temporary SQLite. For MySQL: `TEST_DATABASE_URL=mysql+pymysql://... pytest`. **This drops all tables; use a throwaway database.**

## Deploy
`gunicorn -w 4 --threads 8 -b 127.0.0.1:8000 app:app` behind Nginx with TLS, with `HTTPS=1`.
Each worker can open 40 DB connections (160 for 4 workers), so raise MySQL `max_connections` to 200.
Set REDIS_URL so rate limits are shared across workers. The in-browser camera scanner needs HTTPS; the phone's camera app works over HTTP.

## Import
Columns: `usn,name,division_id,password` (ids are listed on the Divisions page). One bad row rejects the whole file.

## Limits
- A student can forward a fresh QR link to someone outside the room. Rotation narrows the window (up to 10s to open, then 2 min to confirm) but does not prevent this. Wi-Fi or location checks are not implemented.
- One `user` table holds students, faculty and admins, separated by `role`.
- No record editing or password reset screens; add and delete only.
- Absent lists are based on current division membership.
=======
# attendance_tracking_system
>>>>>>> 74108cf3cf3f5b771981a6334a65a4d5e48c5b67
