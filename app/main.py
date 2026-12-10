import json
import time
import html
from datetime import datetime, timezone
from threading import Lock

from fastapi import FastAPI, HTTPException, Body, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from urllib.parse import parse_qs
from app.auth import verify_password, create_session, get_session_user

from app.db import connect, init_db
from app.agent import investigate_alert


app = FastAPI(
    title="CEHpoint SOC Triage Console",
    version="0.2.0"
)


# ==========================================
# AUTHENTICATION
# ==========================================

PUBLIC_PATHS = {"/health", "/login"}

# In-memory login rate limiter for this single-container prototype.
# Five failed attempts from one client IP trigger a 15-minute cooldown.
LOGIN_MAX_FAILED_ATTEMPTS = 5
LOGIN_RATE_LIMIT_WINDOW_SECONDS = 15 * 60
_login_attempts = {}
_login_attempts_lock = Lock()


def get_login_client_ip(request: Request) -> str:
    """Use the direct peer address; do not trust client-supplied X-Forwarded-For."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def get_login_retry_after(client_ip: str) -> int:
    """Return remaining cooldown seconds, or zero when login is allowed."""
    now = time.monotonic()
    with _login_attempts_lock:
        attempts = _login_attempts.get(client_ip, [])
        attempts = [
            attempt_time for attempt_time in attempts
            if now - attempt_time < LOGIN_RATE_LIMIT_WINDOW_SECONDS
        ]

        if attempts:
            _login_attempts[client_ip] = attempts
        else:
            _login_attempts.pop(client_ip, None)

        if len(attempts) < LOGIN_MAX_FAILED_ATTEMPTS:
            return 0

        remaining = LOGIN_RATE_LIMIT_WINDOW_SECONDS - (now - attempts[0])
        return max(1, int(remaining) + 1)


def record_failed_login(client_ip: str) -> int:
    """Record a failed attempt and return cooldown seconds if threshold reached."""
    now = time.monotonic()
    with _login_attempts_lock:
        attempts = _login_attempts.get(client_ip, [])
        attempts = [
            attempt_time for attempt_time in attempts
            if now - attempt_time < LOGIN_RATE_LIMIT_WINDOW_SECONDS
        ]
        attempts.append(now)
        _login_attempts[client_ip] = attempts

        if len(attempts) < LOGIN_MAX_FAILED_ATTEMPTS:
            return 0

        return LOGIN_RATE_LIMIT_WINDOW_SECONDS


def clear_failed_logins(client_ip: str) -> None:
    """Reset the failed-attempt counter after a successful login."""
    with _login_attempts_lock:
        _login_attempts.pop(client_ip, None)


def login_rate_limited_response(retry_after: int):
    return HTMLResponse(
        "<h2>Too many login attempts</h2>"
        "<p>Login is temporarily blocked. Please try again later.</p>"
        '<p><a href="/login">Return to login</a></p>',
        status_code=429,
        headers={"Retry-After": str(retry_after)}
    )

@app.middleware("http")
async def require_analyst_session(request: Request, call_next):
    path = request.url.path

    # ==========================================
    # CSRF PROTECTION
    # ==========================================

    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        from fastapi.responses import JSONResponse

        origin = request.headers.get("origin")
        expected_origin = f"{request.url.scheme}://{request.url.netloc}"
        fetch_site = request.headers.get("sec-fetch-site")

        # Require a matching Origin on browser state-changing requests.
        if not origin:
            return JSONResponse(
                status_code=403,
                content={"detail": "Origin header required."}
            )

        if origin.rstrip("/") != expected_origin.rstrip("/"):
            return JSONResponse(
                status_code=403,
                content={"detail": "Cross-origin request rejected."}
            )

        if fetch_site == "cross-site":
            return JSONResponse(
                status_code=403,
                content={"detail": "Cross-site request rejected."}
            )

    # ==========================================
    # ANALYST AUTHENTICATION
    # ==========================================

    if path not in PUBLIC_PATHS:
        user = get_session_user(request.cookies.get("cehpoint_session"))

        if not user:
            if path.startswith("/api/") or path in {
                "/docs", "/redoc", "/openapi.json"
            }:
                from fastapi.responses import JSONResponse
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Authentication required."}
                )

            return RedirectResponse(url="/login", status_code=303)

        request.state.user = user

    response = await call_next(request)
    return response


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if get_session_user(request.cookies.get("cehpoint_session")):
        return RedirectResponse(url="/", status_code=303)

    return HTMLResponse("""
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>CEHpoint | Analyst Login</title>
      <style>

:root {
  color-scheme: dark;
  --bg: #080d18;
  --surface: #101827;
  --surface-2: #151f31;
  --surface-3: #1b2940;
  --border: rgba(148,163,184,.16);
  --text: #e8eef8;
  --muted: #91a0b8;
  --blue: #5b8cff;
  --cyan: #38d6d0;
  --green: #35c995;
  --amber: #f5b84b;
  --red: #ff6b75;
  --shadow: 0 18px 50px rgba(0,0,0,.22);
}
* { box-sizing: border-box; }
html { min-height: 100%; background: var(--bg); }
body {
  font-family: 'DM Sans', Inter, system-ui, -apple-system, Segoe UI, sans-serif;
  background:
    radial-gradient(ellipse at 12% -10%, rgba(48,95,180,.18), transparent 38%),
    radial-gradient(ellipse at 90% 0%, rgba(34,184,180,.09), transparent 30%),
    var(--bg);
  color: var(--text); margin: 0; padding: 30px;
  line-height: 1.55; min-height: 100vh;
}
main { width: min(1440px, 100%); margin: 0 auto; }
h1,h2,h3,h4 { font-family: 'Space Grotesk','DM Sans',sans-serif; color: #f4f7fc; letter-spacing: -.025em; }
h1 { font-size: clamp(1.55rem, 2.4vw, 2rem); line-height: 1.25; margin: 0 0 10px; }
h2 { font-size: 1.35rem; margin: 0 0 16px; }
h3 { font-size: 1rem; }
p { color: #c2cde0; }
.sub, small, th, label { color: var(--muted); }
.sub { font-size: 1rem; }
a { color: #83aaff; text-decoration: none; font-weight: 600; }
a:hover { color: #b7d0ff; text-decoration: underline; }
.card, .info, section.card {
  background: linear-gradient(145deg, rgba(20,31,49,.96), rgba(13,22,36,.98));
  border: 1px solid var(--border); border-radius: 16px;
  padding: 24px; margin: 0 0 20px; box-shadow: var(--shadow);
}
.cards { display: grid; grid-template-columns: repeat(4,minmax(0,1fr)); gap: 16px; margin: 26px 0; }
.card .card, .metric { background: var(--surface-2); border: 1px solid var(--border); border-radius: 13px; }
.cards .card { position: relative; overflow: hidden; padding: 22px; margin: 0; }
.cards .card:before { content: ''; position: absolute; inset: 0 auto 0 0; width: 3px; background: linear-gradient(var(--blue),var(--cyan)); }
.card h3, .metric strong { color: var(--muted); font-size: .76rem; text-transform: uppercase; letter-spacing: .08em; }
.cards .card p { color: #f5f8ff; font-size: 2rem; font-weight: 700; margin: 8px 0 0; }
.table-container { overflow-x: auto; border: 1px solid var(--border); border-radius: 12px; }
table { width: 100%; border-collapse: collapse; min-width: 760px; background: rgba(10,17,29,.42); }
th,td { text-align: left; padding: 15px 14px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { font-size: .7rem; text-transform: uppercase; letter-spacing: .09em; font-weight: 700; background: rgba(255,255,255,.025); }
td { color: #d6dfed; }
tbody tr:hover { background: rgba(91,140,255,.07); }
tbody tr:last-child td { border-bottom: 0; }
.severity { display: inline-flex; align-items: center; border-radius: 999px; padding: 5px 10px; font-size: .72rem; letter-spacing: .06em; font-weight: 800; color: #ffc0c4; background: rgba(255,107,117,.13); border: 1px solid rgba(255,107,117,.25); }
button {
  background: linear-gradient(135deg,#477df4,#3564d9); color: white; border: 1px solid rgba(130,165,255,.28);
  padding: 11px 17px; border-radius: 9px; cursor: pointer; font: 600 .9rem 'DM Sans',sans-serif;
  box-shadow: 0 7px 20px rgba(53,100,217,.18); transition: transform .16s ease, filter .16s ease;
}
button:hover { filter: brightness(1.12); transform: translateY(-1px); }
button:disabled { opacity: .55; cursor: wait; transform: none; }
button.secondary { background: #34445d; }
button.danger { background: #a83e4a; }
input,textarea,select {
  width: 100%; padding: 12px 13px; margin: 7px 0 14px; color: var(--text);
  background: #0b1423; border: 1px solid #2b3b54; border-radius: 9px; font: inherit;
}
input:focus,textarea:focus,select:focus { outline: 2px solid rgba(91,140,255,.32); border-color: var(--blue); }
textarea { min-height: 90px; }
label { display: block; font-size: .83rem; font-weight: 600; }
pre,code { color: #c7e6ff; background: #0a1321; border: 1px solid var(--border); border-radius: 9px; }
pre { padding: 16px; white-space: pre-wrap; overflow-wrap: anywhere; overflow-x: auto; }
code { padding: 2px 5px; }
.entry { border-bottom: 1px solid var(--border); padding: 14px 0; }
.entry:last-child { border-bottom: 0; }
#message { padding: 12px 15px; border: 1px solid var(--border); border-radius: 10px; }
@media(max-width: 900px) { body { padding: 20px; } .cards { grid-template-columns: repeat(2,minmax(0,1fr)); } }
@media(max-width: 560px) { body { padding: 13px; } .cards,.grid { grid-template-columns: 1fr !important; } .card,.info,section.card { padding: 17px; } }
@media print {
  body { background: white; color: #111; padding: 0; }
  h1,h2,h3,p,td { color: #111; }
  .card,.info { background: white; box-shadow: none; border: 1px solid #ddd; }
  button { display: none !important; }
}

body { display: grid; place-items: center; padding: 24px; }
main { width: min(430px,100%); }
main > h1 { text-align: center; font-size: 2rem; }
main > p { text-align: center; color: var(--muted); }
main form { margin-top: 24px; }
main button { width: 100%; margin-top: 8px; }

</style>
    </head>
    <body><main>
      <h1>CEHpoint</h1><p>Analyst sign in</p>
      <form method="post" action="/login">
        <label>Username</label>
        <input name="username" autocomplete="username" required>
        <label>Password</label>
        <input name="password" type="password"
               autocomplete="current-password" required>
        <button type="submit">Sign in</button>
      </form>
    </main></body></html>
    """)


@app.post("/login")
async def login(request: Request):
    client_ip = get_login_client_ip(request)
    retry_after = get_login_retry_after(client_ip)
    if retry_after:
        return login_rate_limited_response(retry_after)

    form = parse_qs((await request.body()).decode("utf-8"), keep_blank_values=True)
    username = form.get("username", [""])[0].strip()
    password = form.get("password", [""])[0]

    if not verify_password(username, password):
        retry_after = record_failed_login(client_ip)
        if retry_after:
            return login_rate_limited_response(retry_after)

        return HTMLResponse(
            "<h2>Login failed</h2><p>Invalid username or password.</p>"
            '<p><a href="/login">Try again</a></p>',
            status_code=401
        )

    clear_failed_logins(client_ip)
    token = create_session(username)
    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(
        key="cehpoint_session",
        value=token,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        max_age=8 * 60 * 60,
        path="/"
    )
    return response


@app.post("/logout")
def logout():
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(
        key="cehpoint_session",
        path="/",
        httponly=True,
        secure=False,
        samesite="strict"
    )
    return response



# ==========================================
# SHARED HELPERS
# ==========================================

def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def validate_actor(value):
    if not isinstance(value, str) or not value.strip():
        raise HTTPException(
            status_code=400,
            detail="A valid actor or author is required."
        )

    return value.strip()


def record_case_audit(
    conn,
    case_id,
    actor,
    action,
    old_value=None,
    new_value=None,
    details=None
):
    conn.execute(
        """
        INSERT INTO case_audit_logs
        (
            case_id,
            actor,
            action,
            old_value,
            new_value,
            details,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            case_id,
            actor,
            action,
            old_value,
            new_value,
            details,
            current_timestamp()
        )
    )


# ==========================================
# STARTUP
# ==========================================

@app.on_event("startup")
def startup():
    init_db()


# ==========================================
# HEALTH CHECK
# ==========================================

@app.get("/health")
def health():

    try:
        with connect() as conn:
            conn.execute("SELECT 1").fetchone()

        return {
            "status": "ok",
            "database": "ok",
            "version": app.version
        }

    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Database unavailable: {exc}"
        )


# ==========================================
# ALERT API
# ==========================================

@app.get("/api/alerts")
def list_alerts():

    with connect() as conn:

        rows = conn.execute(
            """
            SELECT
                a.*,
                c.id AS case_id,
                c.status AS case_status,
                c.assigned_to,
                c.verdict
            FROM alerts a
            LEFT JOIN cases c ON c.alert_id = a.id
            ORDER BY a.id DESC
            """
        ).fetchall()

        return [dict(row) for row in rows]


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: int):

    with connect() as conn:

        alert = conn.execute(
            "SELECT * FROM alerts WHERE id = ?",
            (alert_id,)
        ).fetchone()

        if not alert:
            raise HTTPException(
                status_code=404,
                detail="Alert not found"
            )

        evidence = conn.execute(
            """
            SELECT e.*
            FROM events e
            JOIN alert_events ae ON ae.event_id = e.id
            WHERE ae.alert_id = ?
            ORDER BY e.timestamp
            """,
            (alert_id,)
        ).fetchall()

        return {
            "alert": dict(alert),
            "evidence": [dict(row) for row in evidence]
        }


# ==========================================
# CASE LIST API
# ==========================================

@app.get("/api/cases")
def list_cases():

    with connect() as conn:

        rows = conn.execute(
            """
            SELECT
                c.*,
                a.title AS alert_title,
                a.severity,
                a.rule_id,
                a.summary AS alert_summary
            FROM cases c
            JOIN alerts a ON a.id = c.alert_id
            ORDER BY
                CASE c.status
                    WHEN 'open' THEN 1
                    WHEN 'investigating' THEN 2
                    WHEN 'closed' THEN 3
                    ELSE 4
                END,
                c.id DESC
            """
        ).fetchall()

        return [dict(row) for row in rows]


# ==========================================
# CASE DETAIL API
# ==========================================

@app.get("/api/cases/{case_id}")
def get_case(case_id: int):

    with connect() as conn:

        case = conn.execute(
            """
            SELECT
                c.*,
                a.title AS alert_title,
                a.severity,
                a.rule_id,
                a.summary AS alert_summary,
                a.created_at AS alert_created_at
            FROM cases c
            JOIN alerts a ON a.id = c.alert_id
            WHERE c.id = ?
            """,
            (case_id,)
        ).fetchone()

        if not case:
            raise HTTPException(
                status_code=404,
                detail="Case not found"
            )

        comments = conn.execute(
            """
            SELECT *
            FROM case_comments
            WHERE case_id = ?
            ORDER BY created_at DESC
            """,
            (case_id,)
        ).fetchall()

        audit_logs = conn.execute(
            """
            SELECT *
            FROM case_audit_logs
            WHERE case_id = ?
            ORDER BY created_at DESC
            """,
            (case_id,)
        ).fetchall()

        agent_runs = conn.execute(
            """
            SELECT *
            FROM agent_runs
            WHERE case_id = ?
            ORDER BY created_at DESC
            """,
            (case_id,)
        ).fetchall()

        evidence = conn.execute(
            """
            SELECT e.*
            FROM events e
            JOIN alert_events ae ON ae.event_id = e.id
            JOIN cases c ON c.alert_id = ae.alert_id
            WHERE c.id = ?
            ORDER BY e.timestamp
            """,
            (case_id,)
        ).fetchall()

        return {
            "case": dict(case),
            "comments": [dict(row) for row in comments],
            "audit_logs": [dict(row) for row in audit_logs],
            "agent_runs": [dict(row) for row in agent_runs],
            "evidence": [dict(row) for row in evidence]
        }


# ==========================================
# CASE ASSIGNMENT API
# ==========================================

@app.patch("/api/cases/{case_id}/assignment")
def assign_case(
    request: Request,
    case_id: int,
    payload: dict = Body(...)
):

    actor = validate_actor(request.state.user)

    assigned_to = payload.get("assigned_to")

    if assigned_to is not None:

        if not isinstance(assigned_to, str):
            raise HTTPException(
                status_code=400,
                detail="assigned_to must be a string or null."
            )

        assigned_to = assigned_to.strip() or None

    with connect() as conn:

        case = conn.execute(
            "SELECT * FROM cases WHERE id = ?",
            (case_id,)
        ).fetchone()

        if not case:
            raise HTTPException(
                status_code=404,
                detail="Case not found"
            )

        old_value = case["assigned_to"]

        if old_value == assigned_to:

            return {
                "message": "Assignment unchanged.",
                "case_id": case_id,
                "assigned_to": assigned_to
            }

        conn.execute(
            """
            UPDATE cases
            SET assigned_to = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                assigned_to,
                current_timestamp(),
                case_id
            )
        )

        record_case_audit(
            conn,
            case_id,
            actor,
            "assignment_changed",
            old_value,
            assigned_to
        )

        return {
            "message": "Case assignment updated.",
            "case_id": case_id,
            "assigned_to": assigned_to
        }


# ==========================================
# CASE COMMENTS API
# ==========================================

@app.post("/api/cases/{case_id}/comments")
def add_case_comment(
    request: Request,
    case_id: int,
    payload: dict = Body(...)
):

    author = validate_actor(request.state.user)

    comment = payload.get("comment")

    if not isinstance(comment, str) or not comment.strip():

        raise HTTPException(
            status_code=400,
            detail="Comment cannot be empty."
        )

    comment = comment.strip()

    if len(comment) > 5000:

        raise HTTPException(
            status_code=400,
            detail="Comment cannot exceed 5000 characters."
        )

    with connect() as conn:

        case = conn.execute(
            "SELECT id FROM cases WHERE id = ?",
            (case_id,)
        ).fetchone()

        if not case:
            raise HTTPException(
                status_code=404,
                detail="Case not found"
            )

        created_at = current_timestamp()

        cursor = conn.execute(
            """
            INSERT INTO case_comments
            (
                case_id,
                author,
                comment,
                created_at
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                case_id,
                author,
                comment,
                created_at
            )
        )

        comment_id = cursor.lastrowid

        record_case_audit(
            conn,
            case_id,
            author,
            "comment_added",
            details=f"Comment ID: {comment_id}"
        )

        return {
            "message": "Comment added successfully.",
            "comment_id": comment_id,
            "case_id": case_id
        }


# ==========================================
# CASE STATUS API
# ==========================================

@app.patch("/api/cases/{case_id}/status")
def update_case_status(
    request: Request,
    case_id: int,
    payload: dict = Body(...)
):

    actor = validate_actor(request.state.user)

    new_status = payload.get("status")

    allowed_statuses = [
        "open",
        "investigating",
        "closed"
    ]

    if new_status not in allowed_statuses:

        raise HTTPException(
            status_code=400,
            detail=(
                "Invalid status. Allowed values: "
                "open, investigating, closed."
            )
        )

    closure_reason = payload.get("closure_reason")

    if new_status == "closed":

        if (
            not isinstance(closure_reason, str)
            or not closure_reason.strip()
        ):

            raise HTTPException(
                status_code=400,
                detail="A closure reason is required."
            )

        closure_reason = closure_reason.strip()

    with connect() as conn:

        case = conn.execute(
            "SELECT * FROM cases WHERE id = ?",
            (case_id,)
        ).fetchone()

        if not case:
            raise HTTPException(
                status_code=404,
                detail="Case not found"
            )

        old_status = case["status"]

        if old_status == new_status:

            return {
                "message": "Status unchanged.",
                "case_id": case_id,
                "status": new_status
            }

        timestamp = current_timestamp()

        if new_status == "closed":

            conn.execute(
                """
                UPDATE cases
                SET
                    status = ?,
                    closure_reason = ?,
                    closed_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    new_status,
                    closure_reason,
                    timestamp,
                    timestamp,
                    case_id
                )
            )

        else:

            conn.execute(
                """
                UPDATE cases
                SET
                    status = ?,
                    closure_reason = NULL,
                    closed_at = NULL,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    new_status,
                    timestamp,
                    case_id
                )
            )

        record_case_audit(
            conn,
            case_id,
            actor,
            "status_changed",
            old_status,
            new_status,
            details=(
                f"Closure reason: {closure_reason}"
                if new_status == "closed"
                else None
            )
        )

        return {
            "message": "Case status updated.",
            "case_id": case_id,
            "old_status": old_status,
            "new_status": new_status
        }


# ==========================================
# AGENT INVESTIGATION API
# ==========================================

@app.post("/api/cases/{case_id}/investigate")
def investigate_case(case_id: int):

    # 1. Retrieve case and alert

    with connect() as conn:

        row = conn.execute(
            """
            SELECT
                c.id AS case_id,
                c.status AS case_status,
                c.verdict,
                a.*
            FROM cases c
            JOIN alerts a ON a.id = c.alert_id
            WHERE c.id = ?
            """,
            (case_id,)
        ).fetchone()

        if not row:

            raise HTTPException(
                status_code=404,
                detail="Case not found"
            )

        alert = dict(row)

        evidence_row = conn.execute(
            """
            SELECT e.*
            FROM events e
            JOIN alert_events ae ON ae.event_id = e.id
            WHERE ae.alert_id = ?
            ORDER BY e.timestamp DESC
            LIMIT 1
            """,
            (alert["id"],)
        ).fetchone()

        if evidence_row:

            event = dict(evidence_row)

            alert["host"] = event.get("host")
            alert["username"] = event.get("username")
            alert["source_ip"] = event.get("source_ip")
            alert["process_name"] = event.get("process_name")

            raw_json = event.get("raw_json")

            if raw_json:

                try:

                    raw_data = json.loads(raw_json)

                    if isinstance(raw_data, dict):

                        alert.update({
                            key: value
                            for key, value in raw_data.items()
                            if alert.get(key) is None
                        })

                except (json.JSONDecodeError, TypeError):
                    pass

        # 2. Create agent run record

        created_at = current_timestamp()

        cursor = conn.execute(
            """
            INSERT INTO agent_runs
            (
                case_id,
                status,
                prompt,
                tool_trace,
                created_at
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                case_id,
                "running",
                json.dumps(alert, default=str),
                "[]",
                created_at
            )
        )

        run_id = cursor.lastrowid

    # 3. Execute investigation

    start_time = time.perf_counter()

    try:

        result = investigate_alert(alert)

        duration_ms = result.get(
            "duration_ms",
            round(
                (time.perf_counter() - start_time) * 1000,
                2
            )
        )

        # 4. Persist results

        with connect() as conn:

            conn.execute(
                """
                UPDATE agent_runs
                SET
                    status = ?,
                    tool_trace = ?,
                    result = ?,
                    duration_ms = ?,
                    token_count = ?
                WHERE id = ?
                """,
                (
                    result["status"],
                    json.dumps(
                        result.get("tool_history", []),
                        default=str
                    ),
                    result.get("report", ""),
                    duration_ms,
                    result.get("token_count"),
                    run_id
                )
            )

        # 5. Return investigation

        return {
            "run_id": run_id,
            "case_id": case_id,
            "status": result["status"],
            "tool_calls": result["tool_calls"],
            "max_tool_calls": result["max_tool_calls"],
            "duration_ms": duration_ms,
            "token_count": result.get("token_count"),
            "report": result["report"],
            "tool_history": result["tool_history"],
            "evidence_summary": result["evidence_summary"]
        }

    except Exception as error:

        duration_ms = round(
            (time.perf_counter() - start_time) * 1000,
            2
        )

        with connect() as conn:

            conn.execute(
                """
                UPDATE agent_runs
                SET
                    status = ?,
                    result = ?,
                    duration_ms = ?
                WHERE id = ?
                """,
                (
                    "failed",
                    str(error),
                    duration_ms,
                    run_id
                )
            )

        raise HTTPException(
            status_code=500,
            detail=f"Investigation failed: {error}"
        )


# ==========================================
# DASHBOARD
# ==========================================

@app.get("/", response_class=HTMLResponse)
def home():

    with connect() as conn:

        alerts = conn.execute(
            """
            SELECT
                a.*,
                c.id AS case_id,
                c.status AS case_status,
                c.assigned_to,
                c.verdict
            FROM alerts a
            LEFT JOIN cases c ON c.alert_id = a.id
            ORDER BY a.id DESC
            """
        ).fetchall()

        case_counts = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END)
                    AS open_cases,
                SUM(CASE WHEN status = 'investigating' THEN 1 ELSE 0 END)
                    AS investigating_cases,
                SUM(CASE WHEN status = 'closed' THEN 1 ELSE 0 END)
                    AS closed_cases
            FROM cases
            """
        ).fetchone()

    rows = ""

    for a in alerts:

        title = html.escape(str(a["title"]))

        severity = html.escape(
            str(a["severity"]).upper()
        )

        case_status = html.escape(
            str(a["case_status"] or "No case")
        )

        verdict = html.escape(
            str(a["verdict"] or "untriaged")
        )

        assigned_to = html.escape(
            str(a["assigned_to"] or "Unassigned")
        )

        rows += (
            "<tr>"
            f"<td>#{a['id']}</td>"
            f"<td>{title}</td>"
            f"<td><span class='severity'>{severity}</span></td>"
            f"<td>{case_status}</td>"
            f"<td>{verdict}</td>"
            f"<td>{assigned_to}</td>"
            f"<td><a href='/alert/{a['id']}'>"
            "Inspect evidence</a></td>"
            "</tr>"
        )

    if not rows:

        rows = (
            "<tr><td colspan='7'>"
            "No alerts yet. Generate and ingest the sample dataset."
            "</td></tr>"
        )

    total = case_counts["total"] or 0
    open_cases = case_counts["open_cases"] or 0
    investigating_cases = (
        case_counts["investigating_cases"] or 0
    )
    closed_cases = case_counts["closed_cases"] or 0

    return f"""<!doctype html>
<html lang="en">

<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>CEHpoint | SOC Triage Console</title>

<style>

:root {{
  color-scheme: dark;
  --bg: #080d18;
  --surface: #101827;
  --surface-2: #151f31;
  --surface-3: #1b2940;
  --border: rgba(148,163,184,.16);
  --text: #e8eef8;
  --muted: #91a0b8;
  --blue: #5b8cff;
  --cyan: #38d6d0;
  --green: #35c995;
  --amber: #f5b84b;
  --red: #ff6b75;
  --shadow: 0 18px 50px rgba(0,0,0,.22);
}}
* {{ box-sizing: border-box; }}
html {{ min-height: 100%; background: var(--bg); }}
body {{
  font-family: 'DM Sans', Inter, system-ui, -apple-system, Segoe UI, sans-serif;
  background:
    radial-gradient(ellipse at 12% -10%, rgba(48,95,180,.18), transparent 38%),
    radial-gradient(ellipse at 90% 0%, rgba(34,184,180,.09), transparent 30%),
    var(--bg);
  color: var(--text); margin: 0; padding: 30px;
  line-height: 1.55; min-height: 100vh;
}}
main {{ width: min(1440px, 100%); margin: 0 auto; }}
h1,h2,h3,h4 {{ font-family: 'Space Grotesk','DM Sans',sans-serif; color: #f4f7fc; letter-spacing: -.025em; }}
h1 {{ font-size: clamp(1.55rem, 2.4vw, 2rem); line-height: 1.25; margin: 0 0 10px; }}
h2 {{ font-size: 1.35rem; margin: 0 0 16px; }}
h3 {{ font-size: 1rem; }}
p {{ color: #c2cde0; }}
.sub, small, th, label {{ color: var(--muted); }}
.sub {{ font-size: 1rem; }}
a {{ color: #83aaff; text-decoration: none; font-weight: 600; }}
a:hover {{ color: #b7d0ff; text-decoration: underline; }}
.card, .info, section.card {{
  background: linear-gradient(145deg, rgba(20,31,49,.96), rgba(13,22,36,.98));
  border: 1px solid var(--border); border-radius: 16px;
  padding: 24px; margin: 0 0 20px; box-shadow: var(--shadow);
}}
.cards {{ display: grid; grid-template-columns: repeat(4,minmax(0,1fr)); gap: 16px; margin: 26px 0; }}
.card .card, .metric {{ background: var(--surface-2); border: 1px solid var(--border); border-radius: 13px; }}
.cards .card {{ position: relative; overflow: hidden; padding: 22px; margin: 0; }}
.cards .card:before {{ content: ''; position: absolute; inset: 0 auto 0 0; width: 3px; background: linear-gradient(var(--blue),var(--cyan)); }}
.card h3, .metric strong {{ color: var(--muted); font-size: .76rem; text-transform: uppercase; letter-spacing: .08em; }}
.cards .card p {{ color: #f5f8ff; font-size: 2rem; font-weight: 700; margin: 8px 0 0; }}
.table-container {{ overflow-x: auto; border: 1px solid var(--border); border-radius: 12px; }}
table {{ width: 100%; border-collapse: collapse; min-width: 760px; background: rgba(10,17,29,.42); }}
th,td {{ text-align: left; padding: 15px 14px; border-bottom: 1px solid var(--border); vertical-align: top; }}
th {{ font-size: .7rem; text-transform: uppercase; letter-spacing: .09em; font-weight: 700; background: rgba(255,255,255,.025); }}
td {{ color: #d6dfed; }}
tbody tr:hover {{ background: rgba(91,140,255,.07); }}
tbody tr:last-child td {{ border-bottom: 0; }}
.severity {{ display: inline-flex; align-items: center; border-radius: 999px; padding: 5px 10px; font-size: .72rem; letter-spacing: .06em; font-weight: 800; color: #ffc0c4; background: rgba(255,107,117,.13); border: 1px solid rgba(255,107,117,.25); }}
button {{
  background: linear-gradient(135deg,#477df4,#3564d9); color: white; border: 1px solid rgba(130,165,255,.28);
  padding: 11px 17px; border-radius: 9px; cursor: pointer; font: 600 .9rem 'DM Sans',sans-serif;
  box-shadow: 0 7px 20px rgba(53,100,217,.18); transition: transform .16s ease, filter .16s ease;
}}
button:hover {{ filter: brightness(1.12); transform: translateY(-1px); }}
button:disabled {{ opacity: .55; cursor: wait; transform: none; }}
button.secondary {{ background: #34445d; }}
button.danger {{ background: #a83e4a; }}
input,textarea,select {{
  width: 100%; padding: 12px 13px; margin: 7px 0 14px; color: var(--text);
  background: #0b1423; border: 1px solid #2b3b54; border-radius: 9px; font: inherit;
}}
input:focus,textarea:focus,select:focus {{ outline: 2px solid rgba(91,140,255,.32); border-color: var(--blue); }}
textarea {{ min-height: 90px; }}
label {{ display: block; font-size: .83rem; font-weight: 600; }}
pre,code {{ color: #c7e6ff; background: #0a1321; border: 1px solid var(--border); border-radius: 9px; }}
pre {{ padding: 16px; white-space: pre-wrap; overflow-wrap: anywhere; overflow-x: auto; }}
code {{ padding: 2px 5px; }}
.entry {{ border-bottom: 1px solid var(--border); padding: 14px 0; }}
.entry:last-child {{ border-bottom: 0; }}
#message {{ padding: 12px 15px; border: 1px solid var(--border); border-radius: 10px; }}
@media(max-width: 900px) {{ body {{ padding: 20px; }} .cards {{ grid-template-columns: repeat(2,minmax(0,1fr)); }} }}
@media(max-width: 560px) {{ body {{ padding: 13px; }} .cards,.grid {{ grid-template-columns: 1fr !important; }} .card,.info,section.card {{ padding: 17px; }} }}
@media print {{
  body {{ background: white; color: #111; padding: 0; }}
  h1,h2,h3,p,td {{ color: #111; }}
  .card,.info {{ background: white; box-shadow: none; border: 1px solid #ddd; }}
  button {{ display: none !important; }}
}}

body {{ padding-top: 42px; }}
main > h1 {{ display: inline-block; margin: 0; }}
main > form {{ float: right; margin: 0 0 10px 16px; }}
main > p.sub {{ clear: both; padding-top: 14px; margin-bottom: 22px; }}
.cards .card p {{ font-size: 2.1rem; }}
section.card > h2 {{ font-size: 1.5rem; }}
section.card > p {{ color: var(--muted); }}

</style>
</head>

<body>

<main>

<h1>CEHpoint SOC Triage Console</h1>\n<form method="post" action="/logout" style="text-align:right"><button type="submit">Sign out</button></form>

<p class="sub">
Agentic Security Operations Center ·
Synthetic telemetry · Human review required
</p>

<section class="cards">

<div class="card">
<h3>Total Cases</h3>
<p>{total}</p>
</div>

<div class="card">
<h3>Open Cases</h3>
<p>{open_cases}</p>
</div>

<div class="card">
<h3>Investigating</h3>
<p>{investigating_cases}</p>
</div>

<div class="card">
<h3>Closed Cases</h3>
<p>{closed_cases}</p>
</div>

</section>

<section class="card">

<h2>Alert Queue</h2>

<p>{len(alerts)} alert(s) detected</p>

<div class="table-container">

<table>

<thead>
<tr>
<th>ID</th>
<th>Alert</th>
<th>Severity</th>
<th>Case Status</th>
<th>Verdict</th>
<th>Assigned Analyst</th>
<th>Evidence</th>
</tr>
</thead>

<tbody>
{rows}
</tbody>

</table>

</div>

</section>

</main>

</body>
</html>"""


# ==========================================
# ALERT EVIDENCE PAGE
# ==========================================

@app.get("/alert/{alert_id}", response_class=HTMLResponse)
def alert_page(alert_id: int):

    with connect() as conn:

        alert = conn.execute(
            "SELECT * FROM alerts WHERE id = ?",
            (alert_id,)
        ).fetchone()

        if not alert:

            raise HTTPException(
                status_code=404,
                detail="Alert not found"
            )

        evidence = conn.execute(
            """
            SELECT e.*
            FROM events e
            JOIN alert_events ae ON ae.event_id = e.id
            WHERE ae.alert_id = ?
            ORDER BY e.timestamp
            """,
            (alert_id,)
        ).fetchall()

        case = conn.execute(
            """
            SELECT id, status, assigned_to, verdict
            FROM cases
            WHERE alert_id = ?
            """,
            (alert_id,)
        ).fetchone()

    items = ""

    for e in evidence:

        timestamp = html.escape(str(e["timestamp"]))
        event_type = html.escape(str(e["event_type"]))
        username = html.escape(str(e["username"] or "-"))
        source_ip = html.escape(str(e["source_ip"] or "-"))
        host = html.escape(str(e["host"]))
        message = html.escape(str(e["message"]))
        line_number = e["line_number"]

        items += (
            "<tr>"
            f"<td>{timestamp}</td>"
            f"<td>{event_type}</td>"
            f"<td>{username}</td>"
            f"<td>{source_ip}</td>"
            f"<td>{host}</td>"
            f"<td><code>{message}</code></td>"
            f"<td>Line {line_number}</td>"
            "</tr>"
        )

    if not items:

        items = (
            "<tr><td colspan='7'>"
            "No evidence is linked to this alert."
            "</td></tr>"
        )

    case_information = ""

    if case:

        case_information = f"""
        <section class="info">
            <h2>Associated Case</h2>
            <p><strong>Case ID:</strong> #{case['id']}</p>
            <p><strong>Status:</strong> {html.escape(str(case['status']))}</p>
            <p><strong>Verdict:</strong> {html.escape(str(case['verdict']))}</p>
            <p><strong>Assigned Analyst:</strong>
            {html.escape(str(case['assigned_to'] or 'Unassigned'))}</p>
            <p><a href="/api/cases/{case['id']}">
            View Case Details (API)</a></p>
        </section>
        """

    title = html.escape(str(alert["title"]))
    severity = html.escape(str(alert["severity"]).upper())
    summary = html.escape(str(alert["summary"]))
    rule_id = html.escape(str(alert["rule_id"]))

    return f"""<!doctype html>
<html lang="en">

<head>

<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>CEHpoint | Alert #{alert_id}</title>

<style>

:root {{
  color-scheme: dark;
  --bg: #080d18;
  --surface: #101827;
  --surface-2: #151f31;
  --surface-3: #1b2940;
  --border: rgba(148,163,184,.16);
  --text: #e8eef8;
  --muted: #91a0b8;
  --blue: #5b8cff;
  --cyan: #38d6d0;
  --green: #35c995;
  --amber: #f5b84b;
  --red: #ff6b75;
  --shadow: 0 18px 50px rgba(0,0,0,.22);
}}
* {{ box-sizing: border-box; }}
html {{ min-height: 100%; background: var(--bg); }}
body {{
  font-family: 'DM Sans', Inter, system-ui, -apple-system, Segoe UI, sans-serif;
  background:
    radial-gradient(ellipse at 12% -10%, rgba(48,95,180,.18), transparent 38%),
    radial-gradient(ellipse at 90% 0%, rgba(34,184,180,.09), transparent 30%),
    var(--bg);
  color: var(--text); margin: 0; padding: 30px;
  line-height: 1.55; min-height: 100vh;
}}
main {{ width: min(1440px, 100%); margin: 0 auto; }}
h1,h2,h3,h4 {{ font-family: 'Space Grotesk','DM Sans',sans-serif; color: #f4f7fc; letter-spacing: -.025em; }}
h1 {{ font-size: clamp(1.55rem, 2.4vw, 2rem); line-height: 1.25; margin: 0 0 10px; }}
h2 {{ font-size: 1.35rem; margin: 0 0 16px; }}
h3 {{ font-size: 1rem; }}
p {{ color: #c2cde0; }}
.sub, small, th, label {{ color: var(--muted); }}
.sub {{ font-size: 1rem; }}
a {{ color: #83aaff; text-decoration: none; font-weight: 600; }}
a:hover {{ color: #b7d0ff; text-decoration: underline; }}
.card, .info, section.card {{
  background: linear-gradient(145deg, rgba(20,31,49,.96), rgba(13,22,36,.98));
  border: 1px solid var(--border); border-radius: 16px;
  padding: 24px; margin: 0 0 20px; box-shadow: var(--shadow);
}}
.cards {{ display: grid; grid-template-columns: repeat(4,minmax(0,1fr)); gap: 16px; margin: 26px 0; }}
.card .card, .metric {{ background: var(--surface-2); border: 1px solid var(--border); border-radius: 13px; }}
.cards .card {{ position: relative; overflow: hidden; padding: 22px; margin: 0; }}
.cards .card:before {{ content: ''; position: absolute; inset: 0 auto 0 0; width: 3px; background: linear-gradient(var(--blue),var(--cyan)); }}
.card h3, .metric strong {{ color: var(--muted); font-size: .76rem; text-transform: uppercase; letter-spacing: .08em; }}
.cards .card p {{ color: #f5f8ff; font-size: 2rem; font-weight: 700; margin: 8px 0 0; }}
.table-container {{ overflow-x: auto; border: 1px solid var(--border); border-radius: 12px; }}
table {{ width: 100%; border-collapse: collapse; min-width: 760px; background: rgba(10,17,29,.42); }}
th,td {{ text-align: left; padding: 15px 14px; border-bottom: 1px solid var(--border); vertical-align: top; }}
th {{ font-size: .7rem; text-transform: uppercase; letter-spacing: .09em; font-weight: 700; background: rgba(255,255,255,.025); }}
td {{ color: #d6dfed; }}
tbody tr:hover {{ background: rgba(91,140,255,.07); }}
tbody tr:last-child td {{ border-bottom: 0; }}
.severity {{ display: inline-flex; align-items: center; border-radius: 999px; padding: 5px 10px; font-size: .72rem; letter-spacing: .06em; font-weight: 800; color: #ffc0c4; background: rgba(255,107,117,.13); border: 1px solid rgba(255,107,117,.25); }}
button {{
  background: linear-gradient(135deg,#477df4,#3564d9); color: white; border: 1px solid rgba(130,165,255,.28);
  padding: 11px 17px; border-radius: 9px; cursor: pointer; font: 600 .9rem 'DM Sans',sans-serif;
  box-shadow: 0 7px 20px rgba(53,100,217,.18); transition: transform .16s ease, filter .16s ease;
}}
button:hover {{ filter: brightness(1.12); transform: translateY(-1px); }}
button:disabled {{ opacity: .55; cursor: wait; transform: none; }}
button.secondary {{ background: #34445d; }}
button.danger {{ background: #a83e4a; }}
input,textarea,select {{
  width: 100%; padding: 12px 13px; margin: 7px 0 14px; color: var(--text);
  background: #0b1423; border: 1px solid #2b3b54; border-radius: 9px; font: inherit;
}}
input:focus,textarea:focus,select:focus {{ outline: 2px solid rgba(91,140,255,.32); border-color: var(--blue); }}
textarea {{ min-height: 90px; }}
label {{ display: block; font-size: .83rem; font-weight: 600; }}
pre,code {{ color: #c7e6ff; background: #0a1321; border: 1px solid var(--border); border-radius: 9px; }}
pre {{ padding: 16px; white-space: pre-wrap; overflow-wrap: anywhere; overflow-x: auto; }}
code {{ padding: 2px 5px; }}
.entry {{ border-bottom: 1px solid var(--border); padding: 14px 0; }}
.entry:last-child {{ border-bottom: 0; }}
#message {{ padding: 12px 15px; border: 1px solid var(--border); border-radius: 10px; }}
@media(max-width: 900px) {{ body {{ padding: 20px; }} .cards {{ grid-template-columns: repeat(2,minmax(0,1fr)); }} }}
@media(max-width: 560px) {{ body {{ padding: 13px; }} .cards,.grid {{ grid-template-columns: 1fr !important; }} .card,.info,section.card {{ padding: 17px; }} }}
@media print {{
  body {{ background: white; color: #111; padding: 0; }}
  h1,h2,h3,p,td {{ color: #111; }}
  .card,.info {{ background: white; box-shadow: none; border: 1px solid #ddd; }}
  button {{ display: none !important; }}
}}

main > p:first-child {{ margin: 0 0 20px; }}
.info p {{ margin: 9px 0; font-size: .95rem; }}
.alert-overview p {{ font-size: .95rem; margin: 10px 0; line-height: 1.6; }}
.alert-overview .alert-summary {{ color: #d6dfed; }}
.alert-overview .alert-meta {{ color: var(--muted); }}
.severity {{ color: #ffc0c4; }}

</style>

</head>

<body>

<main>

<p><a href="/">← Back to Dashboard</a></p>

<section class="card alert-overview">

<h1>Alert #{alert_id}: {title}</h1>

<p class="alert-meta">Severity: <span class="severity">{severity}</span></p>

<p class="alert-meta"><strong>Detection Rule:</strong> <code>{rule_id}</code></p>

<p class="alert-summary"><strong>Summary:</strong> {summary}</p>

<p class="alert-meta"><strong>Evidence Events:</strong> {len(evidence)}</p>

</section>

{case_information}

<section class="card">

<h2>Raw Evidence</h2>

<p>
The following events are linked directly to this alert
in the local SQLite database.
</p>

<div class="table-container">

<table>

<thead>
<tr>
<th>Timestamp</th>
<th>Event Type</th>
<th>Username</th>
<th>Source IP</th>
<th>Host</th>
<th>Raw Message</th>
<th>Source Line</th>
</tr>
</thead>

<tbody>
{items}
</tbody>

</table>

</div>

</section>

</main>

</body>
</html>"""
# ==========================================
# CASE INVESTIGATION UI
# ==========================================

@app.get("/cases/{case_id}", response_class=HTMLResponse)
def case_page(case_id: int):

    page = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CEHpoint | Case Investigation</title>

<style>

:root {
  color-scheme: dark;
  --bg: #080d18;
  --surface: #101827;
  --surface-2: #151f31;
  --surface-3: #1b2940;
  --border: rgba(148,163,184,.16);
  --text: #e8eef8;
  --muted: #91a0b8;
  --blue: #5b8cff;
  --cyan: #38d6d0;
  --green: #35c995;
  --amber: #f5b84b;
  --red: #ff6b75;
  --shadow: 0 18px 50px rgba(0,0,0,.22);
}
* { box-sizing: border-box; }
html { min-height: 100%; background: var(--bg); }
body {
  font-family: 'DM Sans', Inter, system-ui, -apple-system, Segoe UI, sans-serif;
  background:
    radial-gradient(ellipse at 12% -10%, rgba(48,95,180,.18), transparent 38%),
    radial-gradient(ellipse at 90% 0%, rgba(34,184,180,.09), transparent 30%),
    var(--bg);
  color: var(--text); margin: 0; padding: 30px;
  line-height: 1.55; min-height: 100vh;
}
main { width: min(1440px, 100%); margin: 0 auto; }
h1,h2,h3,h4 { font-family: 'Space Grotesk','DM Sans',sans-serif; color: #f4f7fc; letter-spacing: -.025em; }
h1 { font-size: clamp(1.55rem, 2.4vw, 2rem); line-height: 1.25; margin: 0 0 10px; }
h2 { font-size: 1.35rem; margin: 0 0 16px; }
h3 { font-size: 1rem; }
p { color: #c2cde0; }
.sub, small, th, label { color: var(--muted); }
.sub { font-size: 1rem; }
a { color: #83aaff; text-decoration: none; font-weight: 600; }
a:hover { color: #b7d0ff; text-decoration: underline; }
.card, .info, section.card {
  background: linear-gradient(145deg, rgba(20,31,49,.96), rgba(13,22,36,.98));
  border: 1px solid var(--border); border-radius: 16px;
  padding: 24px; margin: 0 0 20px; box-shadow: var(--shadow);
}
.cards { display: grid; grid-template-columns: repeat(4,minmax(0,1fr)); gap: 16px; margin: 26px 0; }
.card .card, .metric { background: var(--surface-2); border: 1px solid var(--border); border-radius: 13px; }
.cards .card { position: relative; overflow: hidden; padding: 22px; margin: 0; }
.cards .card:before { content: ''; position: absolute; inset: 0 auto 0 0; width: 3px; background: linear-gradient(var(--blue),var(--cyan)); }
.card h3, .metric strong { color: var(--muted); font-size: .76rem; text-transform: uppercase; letter-spacing: .08em; }
.cards .card p { color: #f5f8ff; font-size: 2rem; font-weight: 700; margin: 8px 0 0; }
.table-container { overflow-x: auto; border: 1px solid var(--border); border-radius: 12px; }
table { width: 100%; border-collapse: collapse; min-width: 760px; background: rgba(10,17,29,.42); }
th,td { text-align: left; padding: 15px 14px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { font-size: .7rem; text-transform: uppercase; letter-spacing: .09em; font-weight: 700; background: rgba(255,255,255,.025); }
td { color: #d6dfed; }
tbody tr:hover { background: rgba(91,140,255,.07); }
tbody tr:last-child td { border-bottom: 0; }
.severity { display: inline-flex; align-items: center; border-radius: 999px; padding: 5px 10px; font-size: .72rem; letter-spacing: .06em; font-weight: 800; color: #ffc0c4; background: rgba(255,107,117,.13); border: 1px solid rgba(255,107,117,.25); }
button {
  background: linear-gradient(135deg,#477df4,#3564d9); color: white; border: 1px solid rgba(130,165,255,.28);
  padding: 11px 17px; border-radius: 9px; cursor: pointer; font: 600 .9rem 'DM Sans',sans-serif;
  box-shadow: 0 7px 20px rgba(53,100,217,.18); transition: transform .16s ease, filter .16s ease;
}
button:hover { filter: brightness(1.12); transform: translateY(-1px); }
button:disabled { opacity: .55; cursor: wait; transform: none; }
button.secondary { background: #34445d; }
button.danger { background: #a83e4a; }
input,textarea,select {
  width: 100%; padding: 12px 13px; margin: 7px 0 14px; color: var(--text);
  background: #0b1423; border: 1px solid #2b3b54; border-radius: 9px; font: inherit;
}
input:focus,textarea:focus,select:focus { outline: 2px solid rgba(91,140,255,.32); border-color: var(--blue); }
textarea { min-height: 90px; }
label { display: block; font-size: .83rem; font-weight: 600; }
pre,code { color: #c7e6ff; background: #0a1321; border: 1px solid var(--border); border-radius: 9px; }
pre { padding: 16px; white-space: pre-wrap; overflow-wrap: anywhere; overflow-x: auto; }
code { padding: 2px 5px; }
.entry { border-bottom: 1px solid var(--border); padding: 14px 0; }
.entry:last-child { border-bottom: 0; }
#message { padding: 12px 15px; border: 1px solid var(--border); border-radius: 10px; }
@media(max-width: 900px) { body { padding: 20px; } .cards { grid-template-columns: repeat(2,minmax(0,1fr)); } }
@media(max-width: 560px) { body { padding: 13px; } .cards,.grid { grid-template-columns: 1fr !important; } .card,.info,section.card { padding: 17px; } }
@media print {
  body { background: white; color: #111; padding: 0; }
  h1,h2,h3,p,td { color: #111; }
  .card,.info { background: white; box-shadow: none; border: 1px solid #ddd; }
  button { display: none !important; }
}

.grid { display: grid; grid-template-columns: repeat(3,minmax(0,1fr)); gap: 14px; }
.metric { padding: 16px; min-width: 0; }
.metric strong { display: block; margin-bottom: 8px; }
.metric span { overflow-wrap: anywhere; }
#case-summary { line-height: 1.65; font-size: .96rem; color: #d6dfed; }
#closure-reason { font-size: .9rem; color: var(--amber); }
.metric span { font-size: .92rem; line-height: 1.45; }
.metric strong { font-size: .7rem; }
section.card > p { font-size: .95rem; }
.entry p { font-size: .9rem; margin: 6px 0; }
@media(max-width: 700px) { .grid { grid-template-columns: repeat(2,minmax(0,1fr)); } }
@media(max-width: 480px) { .grid { grid-template-columns: 1fr; } }
#investigation-result { margin-top: 18px; }

</style>
</head>

<body>
<main>

<p><a href="/">← Back to Dashboard</a></p>

<h1>Case Investigation</h1>
<p class="sub">CEHpoint Security Operations Center</p>

<div id="message"></div>

<section class="card">
    <h2 id="case-title">Loading case...</h2>
    <div class="grid">
        <div class="metric">
            <strong>STATUS</strong>
            <span id="case-status">-</span>
        </div>
        <div class="metric">
            <strong>SEVERITY</strong>
            <span id="case-severity">-</span>
        </div>
        <div class="metric">
            <strong>VERDICT</strong>
            <span id="case-verdict">-</span>
        </div>
        <div class="metric">
            <strong>ASSIGNED ANALYST</strong>
            <span id="case-assigned">-</span>
        </div>
        <div class="metric">
            <strong>DETECTION RULE</strong>
            <span id="case-rule">-</span>
        </div>
        <div class="metric">
            <strong>CREATED</strong>
            <span id="case-created">-</span>
        </div>
    </div>
    <p id="case-summary"></p>
    <p id="closure-reason"></p>
</section>

<section class="card">
    <h2>Analyst Assignment</h2>

    <label>Analyst name</label>
    <input id="assigned-to" placeholder="Enter analyst name">

    <label>Actor performing this action</label>
    <input id="assignment-actor" value="admin">

    <button onclick="assignCase()">Save Assignment</button>
</section>

<section class="card">
    <h2>Case Status</h2>

    <label>New status</label>
    <select id="new-status">
        <option value="open">Open</option>
        <option value="investigating">Investigating</option>
        <option value="closed">Closed</option>
    </select>

    <label>Actor</label>
    <input id="status-actor" value="analyst1">

    <label>Closure reason (required when closing)</label>
    <textarea id="closure-input"
        placeholder="Explain why this case is being closed"></textarea>

    <button onclick="updateStatus()">Update Status</button>
</section>

<section class="card">
    <h2>AI Investigation</h2>
    <p class="sub">
        Run the local LLM agent against this case.
        Its output requires analyst review.
    </p>

    <button onclick="investigateCase()" id="investigate-button">
        Run AI Investigation
    </button>

    <div id="investigation-result"></div>
</section>

<section class="card">
    <h2>Analyst Comments</h2>

    <input id="comment-author" value="analyst1"
        placeholder="Analyst name">

    <textarea id="comment-text"
        placeholder="Write an investigation note..."></textarea>

    <button onclick="addComment()">Add Comment</button>

    <div id="comments"></div>
</section>

<section class="card">
    <h2>Agent Execution History</h2>
    <div id="agent-runs"></div>
</section>

<section class="card">
    <h2>Raw Evidence</h2>
    <div class="table-container">
        <table>
            <thead>
                <tr>
                    <th>Timestamp</th>
                    <th>Event</th>
                    <th>Username</th>
                    <th>Source IP</th>
                    <th>Host</th>
                    <th>Raw Message</th>
                    <th>Source Line</th>
                </tr>
            </thead>
            <tbody id="evidence"></tbody>
        </table>
    </div>
</section>

<section class="card">
    <h2>Case Audit History</h2>
    <div id="audit-history"></div>
</section>

</main>

<script>
const CASE_ID = "__CASE_ID__";

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[char]);
}

function showMessage(text, isError = false) {
    const box = document.getElementById("message");
    box.style.display = "block";
    box.style.background = isError ? "#fef3f2" : "#ecfdf3";
    box.style.color = isError ? "#b42318" : "#027a48";
    box.textContent = text;
}

async function api(url, method = "GET", data = null) {
    const options = { method, headers: {} };

    if (data !== null) {
        options.headers["Content-Type"] = "application/json";
        options.body = JSON.stringify(data);
    }

    const response = await fetch(url, options);
    const result = await response.json().catch(() => ({}));

    if (!response.ok) {
        throw new Error(result.detail || "Request failed");
    }

    return result;
}

async function loadCase() {
    try {
        const data = await api(`/api/cases/${CASE_ID}`);
        const c = data.case;

        document.getElementById("case-title").textContent =
            `Case #${c.id}: ${c.alert_title}`;

        document.getElementById("case-status").textContent = c.status;
        document.getElementById("case-severity").textContent = c.severity;
        document.getElementById("case-verdict").textContent = c.verdict;
        document.getElementById("case-assigned").textContent =
            c.assigned_to || "Unassigned";
        document.getElementById("case-rule").textContent = c.rule_id;
        document.getElementById("case-created").textContent = c.created_at;
        document.getElementById("case-summary").textContent =
            c.alert_summary || "";

        document.getElementById("closure-reason").textContent =
            c.closure_reason
                ? "Closure reason: " + c.closure_reason
                : "";

        document.getElementById("assigned-to").value =
            c.assigned_to || "";

        document.getElementById("new-status").value = c.status;

        renderComments(data.comments);
        renderEvidence(data.evidence);
        renderAudit(data.audit_logs);
        renderAgentRuns(data.agent_runs);

    } catch (error) {
        showMessage(error.message, true);
    }
}

async function assignCase() {
    try {
        const result = await api(
            `/api/cases/${CASE_ID}/assignment`,
            "PATCH",
            {
                actor: document.getElementById("assignment-actor").value,
                assigned_to:
                    document.getElementById("assigned-to").value || null
            }
        );

        showMessage(result.message);
        await loadCase();

    } catch (error) {
        showMessage(error.message, true);
    }
}

async function updateStatus() {
    try {
        const status = document.getElementById("new-status").value;

        const payload = {
            actor: document.getElementById("status-actor").value,
            status: status
        };

        if (status === "closed") {
            payload.closure_reason =
                document.getElementById("closure-input").value;
        }

        const result = await api(
            `/api/cases/${CASE_ID}/status`,
            "PATCH",
            payload
        );

        showMessage(result.message);
        await loadCase();

    } catch (error) {
        showMessage(error.message, true);
    }
}

async function addComment() {
    try {
        const result = await api(
            `/api/cases/${CASE_ID}/comments`,
            "POST",
            {
                author: document.getElementById("comment-author").value,
                comment: document.getElementById("comment-text").value
            }
        );

        document.getElementById("comment-text").value = "";
        showMessage(result.message);
        await loadCase();

    } catch (error) {
        showMessage(error.message, true);
    }
}

async function investigateCase() {
    const button = document.getElementById("investigate-button");
    const output = document.getElementById("investigation-result");

    button.disabled = true;
    button.textContent = "Investigation running...";
    output.textContent = "Please wait. The local model may take some time.";

    try {
        const result = await api(
            `/api/cases/${CASE_ID}/investigate`,
            "POST"
        );

        output.innerHTML = `
            <h3>Investigation Result</h3>
            <p><strong>Status:</strong> ${escapeHTML(result.status)}</p>
            <p><strong>Tool calls:</strong>
                ${escapeHTML(result.tool_calls)}
                / ${escapeHTML(result.max_tool_calls)}
            </p>
            <p><strong>Duration:</strong>
                ${escapeHTML(result.duration_ms)} ms
            </p>
            <p><strong>Tokens used:</strong>
                ${escapeHTML(result.token_count ?? "N/A")}
            </p>
            <h3>Agent Report</h3>
            <pre>${escapeHTML(result.report)}</pre>
        `;

        showMessage("AI investigation completed. Review the report.");
        await loadCase();

    } catch (error) {
        output.textContent = error.message;
        showMessage(error.message, true);

    } finally {
        button.disabled = false;
        button.textContent = "Run AI Investigation";
    }
}

function renderComments(comments) {
    document.getElementById("comments").innerHTML =
        comments.length ? comments.map(item => `
            <div class="entry">
                <strong>${escapeHTML(item.author)}</strong>
                <small>${escapeHTML(item.created_at)}</small>
                <p>${escapeHTML(item.comment)}</p>
            </div>
        `).join("") : "<p>No comments yet.</p>";
}

function renderEvidence(events) {
    document.getElementById("evidence").innerHTML =
        events.length ? events.map(e => `
            <tr>
                <td>${escapeHTML(e.timestamp)}</td>
                <td>${escapeHTML(e.event_type)}</td>
                <td>${escapeHTML(e.username || "-")}</td>
                <td>${escapeHTML(e.source_ip || "-")}</td>
                <td>${escapeHTML(e.host || "-")}</td>
                <td><code>${escapeHTML(e.message)}</code></td>
                <td>${escapeHTML(e.line_number)}</td>
            </tr>
        `).join("") :
        "<tr><td colspan='7'>No evidence found.</td></tr>";
}

function renderAudit(logs) {
    document.getElementById("audit-history").innerHTML =
        logs.length ? logs.map(item => `
            <div class="entry">
                <strong>${escapeHTML(item.action)}</strong>
                <p>Actor: ${escapeHTML(item.actor)}</p>
                <p>Old value: ${escapeHTML(item.old_value || "-")}</p>
                <p>New value: ${escapeHTML(item.new_value || "-")}</p>
                <p>${escapeHTML(item.details || "")}</p>
                <small>${escapeHTML(item.created_at)}</small>
            </div>
        `).join("") : "<p>No audit records.</p>";
}

function renderAgentRuns(runs) {
    document.getElementById("agent-runs").innerHTML =
        runs.length ? runs.map(run => {
            let trace = run.tool_trace || "[]";

            try {
                trace = JSON.stringify(JSON.parse(trace), null, 2);
            } catch (_) {}

            return `
                <div class="entry">
                    <h3>Run #${escapeHTML(run.id)}</h3>
                    <p><strong>Status:</strong>
                        ${escapeHTML(run.status)}</p>
                    <p><strong>Duration:</strong>
                        ${escapeHTML(run.duration_ms ?? "N/A")} ms</p>
                    <p><strong>Tokens used:</strong>
                        ${escapeHTML(run.token_count ?? "N/A")}</p>
                    <h4>Agent Report</h4>
                    <pre>${escapeHTML(run.result || "No result stored.")}</pre>
                    <h4>Tool Execution Trace</h4>
                    <pre>${escapeHTML(trace)}</pre>
                </div>
            `;
        }).join("") : "<p>No agent investigations yet.</p>";
}

loadCase();
</script>

</body>
</html>
"""

    return HTMLResponse(
        content=page.replace("__CASE_ID__", str(case_id))
    )

# ==========================================
# DAILY HTML REPORT
# ==========================================

@app.get("/reports/daily", response_class=HTMLResponse)
def daily_report(date: str | None = None):

    # Default to today's UTC date
    if date is None:
        date = datetime.now(timezone.utc).date().isoformat()

    # Validate date
    try:
        datetime.strptime(date, "%Y-%m-%d")
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Invalid date. Use YYYY-MM-DD."
        )

    with connect() as conn:

        # Alert statistics
        total_alerts = conn.execute(
            """
            SELECT COUNT(*) AS total
            FROM alerts
            WHERE substr(created_at, 1, 10) = ?
            """,
            (date,)
        ).fetchone()["total"]

        severity_rows = conn.execute(
            """
            SELECT severity, COUNT(*) AS total
            FROM alerts
            WHERE substr(created_at, 1, 10) = ?
            GROUP BY severity
            """,
            (date,)
        ).fetchall()

        severity_counts = {
            str(row["severity"]).lower(): row["total"]
            for row in severity_rows
        }

        # Case statistics
        case_rows = conn.execute(
            """
            SELECT
                status,
                COUNT(*) AS total
            FROM cases
            WHERE substr(created_at, 1, 10) = ?
            GROUP BY status
            """,
            (date,)
        ).fetchall()

        case_counts = {
            row["status"]: row["total"]
            for row in case_rows
        }

        total_cases = sum(case_counts.values())

        # Event statistics
        total_events = conn.execute(
            """
            SELECT COUNT(*) AS total
            FROM events
            WHERE substr(timestamp, 1, 10) = ?
            """,
            (date,)
        ).fetchone()["total"]

        # Ingestion statistics
        ingestion = conn.execute(
            """
            SELECT
                COUNT(*) AS sources,
                COALESCE(SUM(event_count), 0) AS events_ingested
            FROM sources
            WHERE substr(ingested_at, 1, 10) = ?
            """,
            (date,)
        ).fetchone()

        # Cases created on report date
        cases = conn.execute(
            """
            SELECT
                c.*,
                a.title AS alert_title,
                a.severity,
                a.rule_id,
                a.summary AS alert_summary
            FROM cases c
            JOIN alerts a ON a.id = c.alert_id
            WHERE substr(c.created_at, 1, 10) = ?
            ORDER BY c.id DESC
            """,
            (date,)
        ).fetchall()

        # Analyst activity
        audit_logs = conn.execute(
            """
            SELECT
                l.*,
                l.case_id
            FROM case_audit_logs l
            WHERE substr(l.created_at, 1, 10) = ?
            ORDER BY l.created_at DESC
            """,
            (date,)
        ).fetchall()

        # Comments
        comments = conn.execute(
            """
            SELECT *
            FROM case_comments
            WHERE substr(created_at, 1, 10) = ?
            ORDER BY created_at DESC
            """,
            (date,)
        ).fetchall()

        # AI agent runs
        agent_runs = conn.execute(
            """
            SELECT *
            FROM agent_runs
            WHERE substr(created_at, 1, 10) = ?
            ORDER BY created_at DESC
            """,
            (date,)
        ).fetchall()

    # ==========================================
    # CURRENT SOC SNAPSHOT (ALL-TIME DATA)
    # ==========================================

    with connect() as conn:

        # Total records currently in the database
        snapshot_alerts = conn.execute(
            "SELECT COUNT(*) AS total FROM alerts"
        ).fetchone()["total"]

        snapshot_cases = conn.execute(
            "SELECT COUNT(*) AS total FROM cases"
        ).fetchone()["total"]

        snapshot_events = conn.execute(
            "SELECT COUNT(*) AS total FROM events"
        ).fetchone()["total"]

        snapshot_sources = conn.execute(
            "SELECT COUNT(*) AS total FROM sources"
        ).fetchone()["total"]

        # Current case statuses
        snapshot_status_rows = conn.execute(
            """
            SELECT status, COUNT(*) AS total
            FROM cases
            GROUP BY status
            """
        ).fetchall()

        snapshot_status = {
            row["status"]: row["total"]
            for row in snapshot_status_rows
        }

        # Current alert severity
        snapshot_severity_rows = conn.execute(
            """
            SELECT severity, COUNT(*) AS total
            FROM alerts
            GROUP BY severity
            """
        ).fetchall()

        snapshot_severity = {
            str(row["severity"]).lower(): row["total"]
            for row in snapshot_severity_rows
        }
    # Build case table
    case_html = ""

    for case in cases:

        case_html += f"""
        <tr>
            <td>#{case['id']}</td>
            <td>{html.escape(str(case['alert_title']))}</td>
            <td>{html.escape(str(case['severity']))}</td>
            <td>{html.escape(str(case['status']))}</td>
            <td>{html.escape(str(case['assigned_to'] or 'Unassigned'))}</td>
            <td>{html.escape(str(case['verdict']))}</td>
            <td>{html.escape(str(case['closure_reason'] or '-'))}</td>
        </tr>
        """

    if not case_html:
        case_html = "<tr><td colspan='7'>No cases created on this date.</td></tr>"

    # Build audit history
    audit_html = ""

    for log in audit_logs:

        audit_html += f"""
        <tr>
            <td>{html.escape(str(log['case_id']))}</td>
            <td>{html.escape(str(log['actor']))}</td>
            <td>{html.escape(str(log['action']))}</td>
            <td>{html.escape(str(log['old_value'] or '-'))}</td>
            <td>{html.escape(str(log['new_value'] or '-'))}</td>
            <td>{html.escape(str(log['created_at']))}</td>
        </tr>
        """

    if not audit_html:
        audit_html = "<tr><td colspan='6'>No analyst activity.</td></tr>"

    # Build comments
    comments_html = ""

    for comment in comments:

        comments_html += f"""
        <div class="entry">
            <strong>Case #{comment['case_id']}</strong>
            — {html.escape(str(comment['author']))}

            <p>{html.escape(str(comment['comment']))}</p>

            <small>{html.escape(str(comment['created_at']))}</small>
        </div>
        """

    if not comments_html:
        comments_html = "<p>No comments recorded.</p>"

    # Build agent run history
    agent_html = ""

    for run in agent_runs:

        agent_html += f"""
        <tr>
            <td>{run['id']}</td>
            <td>{run['case_id'] or '-'}</td>
            <td>{html.escape(str(run['status']))}</td>
            <td>{html.escape(str(run['duration_ms'] or 'N/A'))}</td>
            <td>{html.escape(str(run['created_at']))}</td>
        </tr>
        """

    if not agent_html:
        agent_html = "<tr><td colspan='5'>No AI investigations.</td></tr>"

    # Severity statistics
    critical = severity_counts.get("critical", 0)
    high = severity_counts.get("high", 0)
    medium = severity_counts.get("medium", 0)
    low = severity_counts.get("low", 0)

    open_cases = case_counts.get("open", 0)
    investigating = case_counts.get("investigating", 0)
    closed = case_counts.get("closed", 0)

    return f"""
    <!DOCTYPE html>
    <html lang="en">

    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">

        <title>CEHpoint Daily SOC Report - {date}</title>

        <style>

:root {{
  color-scheme: dark;
  --bg: #080d18;
  --surface: #101827;
  --surface-2: #151f31;
  --surface-3: #1b2940;
  --border: rgba(148,163,184,.16);
  --text: #e8eef8;
  --muted: #91a0b8;
  --blue: #5b8cff;
  --cyan: #38d6d0;
  --green: #35c995;
  --amber: #f5b84b;
  --red: #ff6b75;
  --shadow: 0 18px 50px rgba(0,0,0,.22);
}}
* {{ box-sizing: border-box; }}
html {{ min-height: 100%; background: var(--bg); }}
body {{
  font-family: 'DM Sans', Inter, system-ui, -apple-system, Segoe UI, sans-serif;
  background:
    radial-gradient(ellipse at 12% -10%, rgba(48,95,180,.18), transparent 38%),
    radial-gradient(ellipse at 90% 0%, rgba(34,184,180,.09), transparent 30%),
    var(--bg);
  color: var(--text); margin: 0; padding: 30px;
  line-height: 1.55; min-height: 100vh;
}}
main {{ width: min(1440px, 100%); margin: 0 auto; }}
h1,h2,h3,h4 {{ font-family: 'Space Grotesk','DM Sans',sans-serif; color: #f4f7fc; letter-spacing: -.025em; }}
h1 {{ font-size: clamp(1.55rem, 2.4vw, 2rem); line-height: 1.25; margin: 0 0 10px; }}
h2 {{ font-size: 1.35rem; margin: 0 0 16px; }}
h3 {{ font-size: 1rem; }}
p {{ color: #c2cde0; }}
.sub, small, th, label {{ color: var(--muted); }}
.sub {{ font-size: 1rem; }}
a {{ color: #83aaff; text-decoration: none; font-weight: 600; }}
a:hover {{ color: #b7d0ff; text-decoration: underline; }}
.card, .info, section.card {{
  background: linear-gradient(145deg, rgba(20,31,49,.96), rgba(13,22,36,.98));
  border: 1px solid var(--border); border-radius: 16px;
  padding: 24px; margin: 0 0 20px; box-shadow: var(--shadow);
}}
.cards {{ display: grid; grid-template-columns: repeat(4,minmax(0,1fr)); gap: 16px; margin: 26px 0; }}
.card .card, .metric {{ background: var(--surface-2); border: 1px solid var(--border); border-radius: 13px; }}
.cards .card {{ position: relative; overflow: hidden; padding: 22px; margin: 0; }}
.cards .card:before {{ content: ''; position: absolute; inset: 0 auto 0 0; width: 3px; background: linear-gradient(var(--blue),var(--cyan)); }}
.card h3, .metric strong {{ color: var(--muted); font-size: .76rem; text-transform: uppercase; letter-spacing: .08em; }}
.cards .card p {{ color: #f5f8ff; font-size: 2rem; font-weight: 700; margin: 8px 0 0; }}
.table-container {{ overflow-x: auto; border: 1px solid var(--border); border-radius: 12px; }}
table {{ width: 100%; border-collapse: collapse; min-width: 760px; background: rgba(10,17,29,.42); }}
th,td {{ text-align: left; padding: 15px 14px; border-bottom: 1px solid var(--border); vertical-align: top; }}
th {{ font-size: .7rem; text-transform: uppercase; letter-spacing: .09em; font-weight: 700; background: rgba(255,255,255,.025); }}
td {{ color: #d6dfed; }}
tbody tr:hover {{ background: rgba(91,140,255,.07); }}
tbody tr:last-child td {{ border-bottom: 0; }}
.severity {{ display: inline-flex; align-items: center; border-radius: 999px; padding: 5px 10px; font-size: .72rem; letter-spacing: .06em; font-weight: 800; color: #ffc0c4; background: rgba(255,107,117,.13); border: 1px solid rgba(255,107,117,.25); }}
button {{
  background: linear-gradient(135deg,#477df4,#3564d9); color: white; border: 1px solid rgba(130,165,255,.28);
  padding: 11px 17px; border-radius: 9px; cursor: pointer; font: 600 .9rem 'DM Sans',sans-serif;
  box-shadow: 0 7px 20px rgba(53,100,217,.18); transition: transform .16s ease, filter .16s ease;
}}
button:hover {{ filter: brightness(1.12); transform: translateY(-1px); }}
button:disabled {{ opacity: .55; cursor: wait; transform: none; }}
button.secondary {{ background: #34445d; }}
button.danger {{ background: #a83e4a; }}
input,textarea,select {{
  width: 100%; padding: 12px 13px; margin: 7px 0 14px; color: var(--text);
  background: #0b1423; border: 1px solid #2b3b54; border-radius: 9px; font: inherit;
}}
input:focus,textarea:focus,select:focus {{ outline: 2px solid rgba(91,140,255,.32); border-color: var(--blue); }}
textarea {{ min-height: 90px; }}
label {{ display: block; font-size: .83rem; font-weight: 600; }}
pre,code {{ color: #c7e6ff; background: #0a1321; border: 1px solid var(--border); border-radius: 9px; }}
pre {{ padding: 16px; white-space: pre-wrap; overflow-wrap: anywhere; overflow-x: auto; }}
code {{ padding: 2px 5px; }}
.entry {{ border-bottom: 1px solid var(--border); padding: 14px 0; }}
.entry:last-child {{ border-bottom: 0; }}
#message {{ padding: 12px 15px; border: 1px solid var(--border); border-radius: 10px; }}
@media(max-width: 900px) {{ body {{ padding: 20px; }} .cards {{ grid-template-columns: repeat(2,minmax(0,1fr)); }} }}
@media(max-width: 560px) {{ body {{ padding: 13px; }} .cards,.grid {{ grid-template-columns: 1fr !important; }} .card,.info,section.card {{ padding: 17px; }} }}
@media print {{
  body {{ background: white; color: #111; padding: 0; }}
  h1,h2,h3,p,td {{ color: #111; }}
  .card,.info {{ background: white; box-shadow: none; border: 1px solid #ddd; }}
  button {{ display: none !important; }}
}}

.grid {{ display: grid; grid-template-columns: repeat(4,minmax(0,1fr)); gap: 14px; }}
.metric {{ padding: 17px; }}
.metric strong {{ display: block; margin-bottom: 9px; }}
.metric span {{ font-size: 1.7rem; font-weight: 700; color: var(--text); }}

</style>
    </head>

    <body>

    <main>

        <h1>CEHpoint</h1>

        <h2>Daily SOC Activity Report</h2>

        <p class="sub">
            Report date: {html.escape(date)} UTC
        </p>

        <p class="sub">
            Current SOC Snapshot reflects all database records.
            Daily Activity includes records created, ingested, or logged on the selected UTC date.
        </p>

        <button onclick="window.print()">Print Report</button>

        <section class="card">

            <h2>Daily Activity Overview</h2>

            <div class="grid">

                <div class="metric">
                    <strong>NEW ALERTS</strong>
                    <span>{total_alerts}</span>
                </div>

                <div class="metric">
                    <strong>NEW CASES</strong>
                    <span>{total_cases}</span>
                </div>

                <div class="metric">
                    <strong>EVENTS ON REPORT DATE</strong>
                    <span>{total_events}</span>
                </div>

                <div class="metric">
                    <strong>SOURCES INGESTED ON DATE</strong>
                    <span>{ingestion['sources']}</span>
                </div>

            </div>

        </section>

        <section class="card">

            <h2>Current SOC Snapshot</h2>

            <p class="sub">
                All records currently stored in the database, regardless of creation date.
            </p>

            <div class="grid">

                <div class="metric">
                    <strong>TOTAL ALERTS</strong>
                    <span>{snapshot_alerts}</span>
                </div>

                <div class="metric">
                    <strong>TOTAL CASES</strong>
                    <span>{snapshot_cases}</span>
                </div>

                <div class="metric">
                    <strong>TOTAL EVENTS</strong>
                    <span>{snapshot_events:,}</span>
                </div>

                <div class="metric">
                    <strong>TOTAL SOURCES</strong>
                    <span>{snapshot_sources}</span>
                </div>

                <div class="metric">
                    <strong>OPEN CASES</strong>
                    <span>{snapshot_status.get("open", 0)}</span>
                </div>

                <div class="metric">
                    <strong>INVESTIGATING CASES</strong>
                    <span>{snapshot_status.get("investigating", 0)}</span>
                </div>

                <div class="metric">
                    <strong>CLOSED CASES</strong>
                    <span>{snapshot_status.get("closed", 0)}</span>
                </div>

                <div class="metric">
                    <strong>HIGH SEVERITY ALERTS</strong>
                    <span>{snapshot_severity.get("high", 0)}</span>
                </div>

            </div>

        </section>

        <section class="card">

            <h2>Severity of New Alerts</h2>

            <div class="grid">

                <div class="metric">
                    <strong>CRITICAL</strong>
                    <span>{critical}</span>
                </div>

                <div class="metric">
                    <strong>HIGH</strong>
                    <span>{high}</span>
                </div>

                <div class="metric">
                    <strong>MEDIUM</strong>
                    <span>{medium}</span>
                </div>

                <div class="metric">
                    <strong>LOW</strong>
                    <span>{low}</span>
                </div>

            </div>

        </section>

        <section class="card">

            <h2>Current Status of Cases Created on Report Date</h2>

            <div class="grid">

                <div class="metric">
                    <strong>OPEN</strong>
                    <span>{open_cases}</span>
                </div>

                <div class="metric">
                    <strong>INVESTIGATING</strong>
                    <span>{investigating}</span>
                </div>

                <div class="metric">
                    <strong>CLOSED</strong>
                    <span>{closed}</span>
                </div>

                <div class="metric">
                    <strong>INGESTED EVENTS</strong>
                    <span>{ingestion['events_ingested']}</span>
                </div>

            </div>

        </section>

        <section class="card">

            <h2>Case Details</h2>

            <div class="table-container">

                <table>

                    <thead>
                        <tr>
                            <th>Case</th>
                            <th>Alert</th>
                            <th>Severity</th>
                            <th>Status</th>
                            <th>Analyst</th>
                            <th>Verdict</th>
                            <th>Closure Reason</th>
                        </tr>
                    </thead>

                    <tbody>
                        {case_html}
                    </tbody>

                </table>

            </div>

        </section>

        <section class="card">

            <h2>Analyst Audit History</h2>

            <div class="table-container">

                <table>

                    <thead>
                        <tr>
                            <th>Case</th>
                            <th>Actor</th>
                            <th>Action</th>
                            <th>Previous Value</th>
                            <th>New Value</th>
                            <th>Timestamp</th>
                        </tr>
                    </thead>

                    <tbody>
                        {audit_html}
                    </tbody>

                </table>

            </div>

        </section>

        <section class="card">

            <h2>Analyst Comments</h2>

            {comments_html}

        </section>

        <section class="card">

            <h2>AI Investigation History</h2>

            <div class="table-container">

                <table>

                    <thead>
                        <tr>
                            <th>Run ID</th>
                            <th>Case ID</th>
                            <th>Status</th>
                            <th>Duration (ms)</th>
                            <th>Created</th>
                        </tr>
                    </thead>

                    <tbody>
                        {agent_html}
                    </tbody>

                </table>

            </div>

        </section>

        <p class="sub">
            Generated by CEHpoint Local SOC Triage Console.
            All timestamps are in UTC.
        </p>

    </main>

    </body>
    </html>
    """