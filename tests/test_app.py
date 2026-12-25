import io, os, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
os.environ["SECRET_KEY"] = "test"
os.environ["DATABASE_URL"] = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{tempfile.mkdtemp()}/t.db"
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from app import *
app.config.update(WTF_CSRF_ENABLED=False); limiter.enabled = False

def client(name):
    c = app.test_client(); c.post("/login", data={"username": name, "password": "Demo@12345"}); return c

def test_flow():
    with app.app_context(): db.drop_all()
    app.test_cli_runner().invoke(args=["seed"])
    f = client("faculty")
    for i in (1, 2, 3): f.post("/sessions", data={"assignment": i, "classroom": i})
    def submit(job):
        c, sid = job; c.get(f"/scan?t={make_token(sid)}"); return c.post("/scan").status_code
    jobs = [(client(f"CSE{d}{i:02}"), n) for n, d in enumerate("ABC", 1) for i in range(1, 31)]
    dupes = [(client(f"CSEA{i:02}"), 1) for i in range(1, 11)]
    with ThreadPoolExecutor(100) as ex: assert set(ex.map(submit, jobs + dupes)) == {302}
    with app.app_context(): assert Attendance.query.count() == 90
    submit((client("CSEB01"), 1))                       # wrong division
    assert read_token(make_token(1, int(time.time() // ROTATE) - 3)) is None
    assert read_token("1.2.bad") is None
    f.post("/sessions/2/close"); submit((client("CSEA01"), 2))
    with app.app_context(): assert Attendance.query.count() == 90
    assert client("CSEA01").get("/api/sessions/1").status_code == 403
    assert client("nobody").get("/").status_code == 302
    a = client("admin")
    assert a.get("/").status_code == 200 and f.get("/").status_code == 200
    assert client("CSEA01").get("/").status_code == 200
    for k in MANAGE: assert a.get(f"/manage/{k}").status_code == 200
    assert f.get("/sessions/1").status_code == 200 and f.get("/api/sessions/1").json["count"] == 30
    assert b'id="qr"' not in f.get("/sessions/1").data
    assert b'id="qr"' in f.get("/sessions/1/display").data
    assert a.get("/export").data[:2] == b"PK"
    bad = b"usn,name,division_id,password\nX1,A,1,Demo@12345\nX2,B,999,Demo@12345\n"
    a.post("/import", data={"file": (io.BytesIO(bad), "s.csv")})
    with app.app_context(): assert not User.query.filter_by(username="X1").first()

def test_timetable():
    f = client("faculty")
    slot = {"assignment": 1, "classroom": 1, "day": "Friday", "start": "09:00"}
    f.post("/timetable", data=slot); f.post("/timetable", data=slot)
    with app.app_context():
        rows = Timetable.query.filter_by(day="Friday").all(); assert len(rows) == 1; tid = rows[0].id
    assert client("CSEA01").post("/timetable", data=slot).status_code == 403
    assert "<td>Friday<td>09:00" in client("CSEA01").get("/").text
    assert "<td>Friday<td>09:00" not in client("CSEB01").get("/").text
    assert f.get("/sessions/1/display").status_code == 200
    f.post("/timetable", data={"delete": tid})
    with app.app_context(): assert not db.session.get(Timetable, tid)

def test_schedule_visibility():
    client("faculty").post("/timetable", data={"assignment": 1, "classroom": 1, "day": "Saturday", "start": "11:00"})
    for name in ("faculty", "hod", "admin", "CSEA01"):
        page = client(name).get("/").text
        assert "Class schedule" in page and "Saturday" in page
        assert ('name="delete"' in page) == (name == "faculty")
    for name in ("hod", "admin", "CSEA01"):
        assert client(name).post("/timetable", data={"delete": 1}).status_code == 403
    assert client("admin").get("/manage/timetable").status_code == 404
    assert client("hod").get("/export").status_code == 403
