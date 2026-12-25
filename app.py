import base64, hashlib, hmac, io, os, re, time, datetime as dt
from functools import wraps
from zoneinfo import ZoneInfo
import pandas as pd, qrcode
from dotenv import load_dotenv
from flask import Flask, abort, flash, jsonify, redirect, render_template, request, send_file, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager, UserMixin, current_user, login_required, login_user, logout_user
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()
app = Flask(__name__)
url = os.getenv("DATABASE_URL", "sqlite:///attendance.db")
app.config.update(
    SECRET_KEY=os.environ["SECRET_KEY"], SQLALCHEMY_DATABASE_URI=url,
    SQLALCHEMY_ENGINE_OPTIONS={} if url.startswith("sqlite") else
        {"pool_size": 20, "max_overflow": 20, "pool_pre_ping": True, "pool_recycle": 280},
    SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("HTTPS") == "1", MAX_CONTENT_LENGTH=2 * 1024 * 1024)
db = SQLAlchemy(app); Migrate(app, db); CSRFProtect(app)
login = LoginManager(app); login.login_view = "signin"
limiter = Limiter(get_remote_address, app=app, storage_uri=os.getenv("REDIS_URL", "memory://"))
TZ = ZoneInfo(os.getenv("TZ_NAME", "Asia/Kolkata"))
now = lambda: dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
local = lambda t: t.replace(tzinfo=dt.timezone.utc).astimezone(TZ)
app.jinja_env.filters["local"] = lambda t: local(t).strftime("%d %b %Y, %H:%M")

C, I, S = db.Column, db.Integer, db.String
def FK(t, **kw): return C(I, db.ForeignKey(t + ".id"), index=True, **kw)
class Base(db.Model):
    __abstract__ = True
    id = C(I, primary_key=True)
    created_at = C(db.DateTime, default=now, nullable=False)
class Department(Base):
    name = C(S(80), unique=True, nullable=False)
    label = property(lambda s: s.name)
class Division(Base):
    department_id = FK("department", nullable=False); semester = C(I, nullable=False)
    name = C(S(20), nullable=False); department = db.relationship(Department)
    __table_args__ = (db.UniqueConstraint("department_id", "semester", "name"),)
    label = property(lambda s: f"{s.department.name} sem {s.semester} {s.name}")
class Subject(Base):
    code = C(S(20), unique=True, nullable=False); name = C(S(80), nullable=False)
    label = property(lambda s: f"{s.code} {s.name}")
class Classroom(Base):
    name = C(S(40), unique=True, nullable=False)
    label = property(lambda s: s.name)
class User(UserMixin, Base):  # students, faculty and admins, separated by role
    username = C(S(80), unique=True, nullable=False); name = C(S(80), nullable=False)
    role = C(S(10), nullable=False, index=True); password_hash = C(S(255), nullable=False)
    division_id = FK("division"); division = db.relationship(Division)
    label = property(lambda s: f"{s.username} {s.name}")
class Assignment(Base):
    faculty_id = FK("user", nullable=False); subject_id = FK("subject", nullable=False)
    division_id = FK("division", nullable=False)
    faculty = db.relationship(User); subject = db.relationship(Subject); division = db.relationship(Division)
    __table_args__ = (db.UniqueConstraint("faculty_id", "subject_id", "division_id"),)
    label = property(lambda s: f"{s.subject.name}, {s.division.label} ({s.faculty.name})")
class Timetable(Base):
    assignment_id = FK("assignment", nullable=False); classroom_id = FK("classroom", nullable=False)
    day = C(S(10), nullable=False); start = C(S(5), nullable=False)
    assignment = db.relationship(Assignment); classroom = db.relationship(Classroom)
    label = property(lambda s: f"{s.day} {s.start}, {s.assignment.label}, {s.classroom.name}")
class Lecture(Base):
    __tablename__ = "attendance_session"
    assignment_id = FK("assignment", nullable=False); classroom_id = FK("classroom", nullable=False)
    ends_at = C(db.DateTime, nullable=False); closed_at = C(db.DateTime)
    assignment = db.relationship(Assignment); classroom = db.relationship(Classroom)
    active = property(lambda s: not s.closed_at and now() < s.ends_at)
class Attendance(Base):
    student_id = FK("user", nullable=False); session_id = FK("attendance_session", nullable=False)
    student = db.relationship(User)
    __table_args__ = (db.UniqueConstraint("student_id", "session_id"),)
class Audit(Base):
    user_id = FK("user"); action = C(S(200), nullable=False)

DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]
app.jinja_env.globals["DAYS"] = DAYS
def audit(action): db.session.add(Audit(user_id=current_user.get_id(), action=action[:200]))
@login.user_loader
def load_user(i): return db.session.get(User, int(i))
def role(*roles):
    def deco(f):
        @wraps(f)
        @login_required
        def inner(*a, **k):
            if current_user.role not in roles: abort(403)
            return f(*a, **k)
        return inner
    return deco

# Rotating token: an HMAC of session id + short time window, so no QR secret is stored.
ROTATE = 5  # seconds each QR code is shown
def sign(sid, w): return hmac.new(app.secret_key.encode(), f"qr:{sid}:{w}".encode(), hashlib.sha256).hexdigest()[:32]
def make_token(sid, w=None):
    w = int(time.time() // ROTATE) if w is None else w
    return f"{sid}.{w}.{sign(sid, w)}"
def read_token(t):
    try:
        sid, w, sig = t.split("."); sid, w = int(sid), int(w)
    except ValueError: return None
    if not hmac.compare_digest(sig.encode(), sign(sid, w).encode()) or int(time.time() // ROTATE) - w not in (0, 1): return None
    return sid

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10/minute", methods=["POST"], key_func=lambda: f"{get_remote_address()}:{request.form.get('username','').lower()}")
def signin():
    if request.method == "POST":
        u = User.query.filter_by(username=request.form.get("username", "").strip()).first()
        if u and check_password_hash(u.password_hash, request.form.get("password", "")):
            claim = session.get("claim"); session.clear(); login_user(u)
            if claim: session["claim"] = claim
            audit("login"); db.session.commit()
            return redirect(url_for("scan") if claim and u.role == "student" else url_for("home"))
        flash("Wrong username or password.", "danger")
    return render_template("page.html", view="login")
@app.post("/logout")
def signout():
    logout_user(); session.clear(); return redirect(url_for("signin"))

def stats(student):
    rows = []
    for subject in Subject.query.join(Assignment).filter(Assignment.division_id == student.division_id).distinct():
        q = Lecture.query.join(Assignment).filter(Assignment.division_id == student.division_id, Assignment.subject_id == subject.id)
        total = q.count()
        hit = q.join(Attendance, Attendance.session_id == Lecture.id).filter(Attendance.student_id == student.id).count()
        rows.append((subject.name, hit, total, round(100 * hit / total, 1) if total else 0))
    return rows

def records(a):
    """One row per (lecture, student); absent means no attendance record."""
    q = Lecture.query.join(Assignment)
    if current_user.role == "faculty": q = q.filter(Assignment.faculty_id == current_user.id)
    for key, col in (("division", Assignment.division_id), ("subject", Assignment.subject_id), ("session", Lecture.id)):
        if a.get(key, type=int): q = q.filter(col == a.get(key, type=int))
    out = []
    for s in q.order_by(Lecture.created_at.desc()):
        day = local(s.created_at).date().isoformat()
        if (a.get("from") and day < a["from"]) or (a.get("to") and day > a["to"]): continue
        present = {r.student_id: r.created_at for r in Attendance.query.filter_by(session_id=s.id)}
        for u in User.query.filter_by(role="student", division_id=s.assignment.division_id).order_by(User.username):
            status = "Present" if u.id in present else "Absent"
            if a.get("usn") and a["usn"].strip().lower() != u.username.lower(): continue
            if a.get("status") and a["status"] != status: continue
            out.append({"USN": u.username, "Student Name": u.name, "Division": s.assignment.division.label,
                "Subject": s.assignment.subject.name, "Date": day,
                "Time": local(present.get(u.id, s.created_at)).strftime("%H:%M:%S"), "Status": status})
    return out

@app.get("/")
@login_required
def home():
    u, ctx = current_user, {}
    if u.role == "student":
        ctx["stats"] = stats(u)
        ctx["timetable"] = sorted(Timetable.query.join(Assignment).filter(Assignment.division_id == u.division_id),
            key=lambda t: (DAYS.index(t.day) if t.day in DAYS else 9, t.start))
        ctx["history"] = Lecture.query.join(Attendance, Attendance.session_id == Lecture.id).filter(Attendance.student_id == u.id).order_by(Lecture.id.desc()).all()
    else:
        mine = Assignment.query.filter_by(**({"faculty_id": u.id} if u.role == "faculty" else {})).all()
        ids = [a.id for a in mine]
        ctx.update(assignments=mine, rooms=Classroom.query.all(),
            timetable=Timetable.query.filter(Timetable.assignment_id.in_(ids)).all(),
            lectures=Lecture.query.filter(Lecture.assignment_id.in_(ids)).order_by(Lecture.id.desc()).limit(30).all())
    if u.role == "admin":
        rows = records(request.args); by = {}
        for r in rows:
            for k in (("Division", r["Division"]), ("Subject", r["Subject"])):
                by.setdefault(k, [0, 0]); by[k][0] += r["Status"] == "Present"; by[k][1] += 1
        present = sum(r["Status"] == "Present" for r in rows)
        ctx.update(by=by, counts={"Students": User.query.filter_by(role="student").count(),
            "Faculty": User.query.filter_by(role="faculty").count(), "Divisions": Division.query.count(),
            "Sessions": Lecture.query.count(), "Present": present, "Absent": len(rows) - present})
    ctx["timetable"] = sorted(ctx["timetable"], key=lambda t: (DAYS.index(t.day) if t.day in DAYS else 9, t.start))
    return render_template("page.html", view="home", **ctx)

@app.post("/sessions")
@role("faculty")
def start():
    a = db.session.get(Assignment, request.form.get("assignment", type=int) or 0)
    room = db.session.get(Classroom, request.form.get("classroom", type=int) or 0)
    if not a or a.faculty_id != current_user.id or not room: abort(403)
    busy = Lecture.query.filter(Lecture.closed_at.is_(None), Lecture.ends_at > now(),
        db.or_(Lecture.classroom_id == room.id, Lecture.assignment_id == a.id)).first()
    if busy:
        flash("That room or class already has an open session.", "danger"); return redirect(url_for("home"))
    s = Lecture(assignment=a, classroom=room, ends_at=now() + dt.timedelta(minutes=10))
    db.session.add(s); audit(f"start session: assignment {a.id}"); db.session.commit()
    return redirect(url_for("board", sid=s.id))

def owned(sid):
    s = db.get_or_404(Lecture, sid)
    if current_user.role != "admin" and s.assignment.faculty_id != current_user.id: abort(403)
    return s
@app.get("/sessions/<int:sid>")
@role("faculty", "admin")
def board(sid): return render_template("page.html", view="board", s=owned(sid))
@app.get("/sessions/<int:sid>/display")
@role("faculty", "admin")
def display(sid): return render_template("page.html", view="display", s=owned(sid))
@app.post("/timetable")
@role("faculty")
def timetable():
    f = request.form
    if f.get("delete"):
        t = db.get_or_404(Timetable, f.get("delete", type=int))
        if t.assignment.faculty_id != current_user.id: abort(403)
        db.session.delete(t)
    else:
        a = db.session.get(Assignment, f.get("assignment", type=int) or 0)
        room = db.session.get(Classroom, f.get("classroom", type=int) or 0)
        if not a or a.faculty_id != current_user.id or not room: abort(403)
        day, begin = f.get("day"), f.get("start", "")
        try: begin = dt.datetime.strptime(begin, "%H:%M").strftime("%H:%M")
        except ValueError: abort(400)
        if day not in DAYS: abort(400)
        clash = Timetable.query.join(Assignment).filter(Timetable.day == day, Timetable.start == begin, db.or_(
            Timetable.classroom_id == room.id, Assignment.faculty_id == current_user.id,
            Assignment.division_id == a.division_id)).first()
        if clash:
            flash(f"Not added. It clashes with {clash.label}.", "danger"); return redirect(url_for("home"))
        db.session.add(Timetable(assignment=a, classroom=room, day=day, start=begin))
    audit("edit timetable"); db.session.commit(); flash("Timetable saved.", "success")
    return redirect(url_for("home"))

@app.get("/api/sessions/<int:sid>")
@role("faculty", "admin")
def live(sid):
    s = owned(sid)
    students = User.query.filter_by(role="student", division_id=s.assignment.division_id).order_by(User.username).all()
    here = {r.student_id for r in Attendance.query.filter_by(session_id=sid)}
    qr = None
    if s.active:
        link = os.getenv("BASE_URL", request.host_url).rstrip("/") + url_for("scan", t=make_token(sid))
        buf = io.BytesIO(); qrcode.make(link, box_size=12).save(buf)
        qr = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()
    return jsonify(active=s.active, qr=qr, left=ROTATE - time.time() % ROTATE, total=len(students), count=len(here),
        students=[{"usn": u.username, "name": u.name, "present": u.id in here} for u in students])
@app.post("/sessions/<int:sid>/close")
@role("faculty", "admin")
def close(sid):
    s = owned(sid); s.closed_at = s.closed_at or now(); audit(f"close session {sid}"); db.session.commit()
    return redirect(url_for("board", sid=sid))

@app.route("/scan", methods=["GET", "POST"])
@limiter.limit("20/minute", key_func=lambda: current_user.get_id() or get_remote_address())
def scan():
    # A valid scan is held for 2 minutes so the student has time to sign in.
    if request.args.get("t"):
        sid = read_token(request.args["t"])
        if not sid:
            session.pop("claim", None); flash("QR code invalid or expired. Scan the board again.", "danger")
            return redirect(url_for("home"))
        session["claim"] = [sid, time.time() + 120]
    if not current_user.is_authenticated: return redirect(url_for("signin"))
    if current_user.role != "student": abort(403)
    claim = session.get("claim")
    s = db.session.get(Lecture, claim[0]) if claim and claim[1] > time.time() else None
    error = ("Scan the QR code on the board." if not s else "This session is closed." if not s.active else
             "This class is for another division." if s.assignment.division_id != current_user.division_id else None)
    if error:
        flash(error, "danger"); session.pop("claim", None); return redirect(url_for("home"))
    if request.method == "GET": return render_template("page.html", view="confirm", s=s)
    try:
        db.session.add(Attendance(student_id=current_user.id, session_id=s.id))
        audit(f"attendance session {s.id}"); db.session.commit()
        flash(f"Attendance marked for {s.assignment.subject.name}.", "success")
    except IntegrityError:
        db.session.rollback(); flash("Your attendance was already marked.", "warning")
    session.pop("claim", None)
    return redirect(url_for("home"))

# entity: (model, form fields); a field ending in _id becomes a dropdown
MANAGE = {"departments": (Department, "name"), "divisions": (Division, "department_id semester name"),
    "subjects": (Subject, "code name"), "classrooms": (Classroom, "name"),
    "students": (User, "username name division_id password"), "faculty": (User, "username name password"),
    "assignments": (Assignment, "faculty_id subject_id division_id"),
    "hod": (User, "username name password")}
REFS = {"department_id": Department, "division_id": Division, "subject_id": Subject,
        "classroom_id": Classroom, "assignment_id": Assignment, "faculty_id": User}
ROLES = {"students": "student", "faculty": "faculty", "hod": "hod"}

def new_user(data, kind):
    if len(data["password"]) < 8: raise ValueError("Password needs at least 8 characters.")
    data["password_hash"] = generate_password_hash(data.pop("password")); data["role"] = ROLES[kind]
    return User(**data)

@app.route("/manage/<kind>", methods=["GET", "POST"])
@role("admin")
def manage(kind):
    if kind not in MANAGE: abort(404)
    model, fields = MANAGE[kind]; fields = fields.split()
    base = model.query.filter_by(role=ROLES[kind]) if kind in ROLES else model.query
    if request.method == "POST":
        try:
            if request.form.get("delete"):
                row = base.filter_by(id=int(request.form["delete"])).first_or_404(); db.session.delete(row)
            else:
                data = {f: request.form.get(f, "").strip() for f in fields}
                if not all(data.values()): raise ValueError("Fill in every field.")
                for f in fields:
                    if f in REFS or f == "semester": data[f] = int(data[f])
                    if f in REFS:
                        ref = db.session.get(REFS[f], data[f])
                        if not ref or (f == "faculty_id" and ref.role != "faculty"): raise ValueError(f"Invalid {f}.")
                db.session.add(new_user(data, kind) if kind in ROLES else model(**data))
            audit(f"manage {kind}"); db.session.commit(); flash("Saved.", "success")
        except ValueError as e:
            db.session.rollback(); flash(str(e), "danger")
        except (IntegrityError, AssertionError):
            db.session.rollback(); flash("Not saved: it is a duplicate, or other records still use it.", "danger")
        return redirect(url_for("manage", kind=kind))
    options = {f: (User.query.filter_by(role="faculty") if f == "faculty_id" else REFS[f].query).all() for f in fields if f in REFS}
    return render_template("page.html", view="manage", kind=kind, fields=fields, options=options, rows=base.all())

@app.post("/import")
@role("admin")
def import_students():
    try:
        f = request.files["file"]
        df = (pd.read_csv if f.filename.lower().endswith(".csv") else pd.read_excel)(f, dtype=str).fillna("")
        df.columns = [c.strip().lower() for c in df.columns]
        if df.empty or not {"usn", "name", "division_id", "password"} <= set(df.columns): raise ValueError("Need columns usn, name, division_id, password.")
        for n, r in enumerate(df.to_dict("records"), 2):
            d = {"username": r["usn"].strip(), "name": r["name"].strip(), "password": r["password"], "division_id": int(r["division_id"])}
            if not d["username"] or not d["name"] or not db.session.get(Division, d["division_id"]): raise ValueError(f"Row {n} is invalid.")
            db.session.add(new_user(d, "students"))
        audit(f"import {len(df)} students"); db.session.commit(); flash(f"Imported {len(df)} students.", "success")
    except IntegrityError:
        db.session.rollback(); flash("Nothing imported: a USN already exists or is repeated.", "danger")
    except SQLAlchemyError:
        raise
    except Exception as e:
        db.session.rollback(); flash(f"Nothing imported. {e}", "danger")
    return redirect(url_for("manage", kind="students"))

@app.get("/export")
@role("admin", "faculty")
def export():
    cols = ["USN", "Student Name", "Division", "Subject", "Date", "Time", "Status"]
    df = pd.DataFrame(records(request.args), columns=cols)
    df = df.map(lambda v: "'" + v if str(v).startswith(("=", "+", "-", "@")) else v)  # formula injection
    buf = io.BytesIO(); df.to_excel(buf, index=False); buf.seek(0)
    return send_file(buf, as_attachment=True, download_name="attendance.xlsx")

@app.errorhandler(SQLAlchemyError)
def db_down(e):
    db.session.rollback(); app.logger.exception(e)
    return "Database unavailable. Please try again.", 503

@app.cli.command("seed")
def seed():
    """Demo data for an empty database."""
    db.create_all()
    if User.query.first(): return print("Database already has data.")
    pw = generate_password_hash("Demo@12345")
    cse = Department(name="CSE")
    fac = User(username="faculty", name="Demo Faculty", role="faculty", password_hash=pw)
    db.session.add_all([cse, fac, User(username="hod", name="HOD CSE", role="hod", password_hash=pw), User(username="admin", name="Admin", role="admin", password_hash=pw)])
    for n, (d, code, sub) in enumerate([("A", "PY", "Python"), ("B", "DB", "DBMS"), ("C", "ML", "Machine Learning")]):
        div = Division(department=cse, semester=5, name=d)
        a = Assignment(faculty=fac, subject=Subject(code=code, name=sub), division=div)
        db.session.add_all([Timetable(assignment=a, classroom=Classroom(name=f"Room 10{n+1}"), day="Monday", start="10:00")])
        db.session.add_all(User(username=f"CSE{d}{i:02}", name=f"Student {d}{i:02}", role="student", division=div, password_hash=pw) for i in range(1, 31))
    db.session.commit(); print("Seeded. Password for all demo users: Demo@12345")
