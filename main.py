"""
VLESS over WebSocket Gateway
Railway-ready deployment
"""

import asyncio
import json
import os
import hashlib
import secrets
import time
from datetime import datetime
from urllib.parse import quote
from collections import deque, defaultdict

from fastapi import FastAPI, Request, HTTPException, WebSocket, WebSocketDisconnect, Depends
from fastapi.responses import Response, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
import httpx
import logging
import psutil

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("Gateway")

app = FastAPI(title="VLESS Gateway", docs_url=None, redoc_url=None)

# ─── Config ──────────────────────────────────────────────────────────────────

CONFIG = {
    "port": int(os.environ.get("PORT", 8000)),
    "secret": os.environ.get("SECRET_KEY", secrets.token_urlsafe(32)),
}

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─── State ───────────────────────────────────────────────────────────────────

connections: dict = {}
connection_sockets: dict = {}

stats = {
    "total_bytes": 0,
    "total_requests": 0,
    "total_errors": 0,
    "start_time": time.time(),
}

error_logs: deque = deque(maxlen=100)
hourly_traffic: dict = defaultdict(int)
http_client: httpx.AsyncClient | None = None

LINKS: dict = {}
LINKS_LOCK = asyncio.Lock()

SESSION_COOKIE = "gw_session"
SESSION_TTL = 60 * 60 * 24 * 7


# ─── Auth ─────────────────────────────────────────────────────────────────────

def hash_password(pw: str) -> str:
    return hashlib.sha256(f"{pw}{CONFIG['secret']}".encode()).hexdigest()


AUTH = {"password_hash": hash_password(os.environ.get("ADMIN_PASSWORD", "admin"))}
SESSIONS: dict = {}
SESSIONS_LOCK = asyncio.Lock()


async def create_session() -> str:
    token = secrets.token_urlsafe(32)
    async with SESSIONS_LOCK:
        SESSIONS[token] = time.time() + SESSION_TTL
    return token


async def is_valid_session(token: str | None) -> bool:
    if not token:
        return False
    async with SESSIONS_LOCK:
        exp = SESSIONS.get(token)
        if exp is None or exp < time.time():
            SESSIONS.pop(token, None)
            return False
        return True


async def destroy_session(token: str | None):
    if token:
        async with SESSIONS_LOCK:
            SESSIONS.pop(token, None)


async def require_auth(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if not await is_valid_session(token):
        raise HTTPException(status_code=401, detail="Unauthorized")
    return token


# ─── Lifecycle ───────────────────────────────────────────────────────────────

async def keep_alive():
    """Pings the service every 10 min to prevent Railway sleep on free tier."""
    while True:
        await asyncio.sleep(600)
        try:
            domain = get_domain()
            if domain and "localhost" not in domain:
                async with httpx.AsyncClient(timeout=10.0) as c:
                    await c.get(f"https://{domain}/health")
                logger.info("Keep-alive ping sent")
        except Exception:
            pass


@app.on_event("startup")
async def startup():
    global http_client
    limits = httpx.Limits(max_connections=500, max_keepalive_connections=100)
    timeout = httpx.Timeout(30.0, connect=10.0)
    http_client = httpx.AsyncClient(limits=limits, timeout=timeout, follow_redirects=True)
    logger.info(f"Gateway started on port {CONFIG['port']}")
    asyncio.create_task(keep_alive())


@app.on_event("shutdown")
async def shutdown():
    if http_client:
        await http_client.aclose()


# ─── Helpers ─────────────────────────────────────────────────────────────────

def get_domain() -> str:
    raw = os.environ.get(
        "RAILWAY_PUBLIC_DOMAIN",
        os.environ.get("RENDER_EXTERNAL_URL", "localhost")
    )
    return raw.replace("https://", "").replace("http://", "")


def generate_uuid(seed: str | None = None) -> str:
    if seed is None:
        h = secrets.token_hex(16)
    else:
        h = hashlib.sha256(f"{seed}{CONFIG['secret']}".encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def generate_vless_link(uuid: str, remark: str = "GW") -> str:
    domain = get_domain()
    path = f"/ws/{uuid}"
    params = {
        "encryption": "none",
        "security": "tls",
        "type": "ws",
        "host": domain,
        "path": path,
        "sni": domain,
        "fp": "chrome",
        "alpn": "http/1.1",
    }
    query = "&".join(f"{k}={quote(str(v))}" for k, v in params.items())
    return f"vless://{uuid}@{domain}:443?{query}#{quote(remark)}"


def uptime() -> str:
    secs = int(time.time() - stats["start_time"])
    h, m, s = secs // 3600, (secs % 3600) // 60, secs % 60
    return f"{h:02d}:{m:02d}:{s:02d}"


def parse_size_to_bytes(value: float, unit: str) -> int:
    unit = unit.upper()
    if unit == "GB":
        return int(value * 1024 ** 3)
    if unit == "MB":
        return int(value * 1024 ** 2)
    if unit == "KB":
        return int(value * 1024)
    return int(value)


async def ensure_default_link():
    async with LINKS_LOCK:
        if not LINKS:
            uid = generate_uuid("default")
            LINKS[uid] = {
                "label": "Default",
                "limit_bytes": 0,
                "used_bytes": 0,
                "created_at": datetime.now().isoformat(),
                "active": True,
            }


async def close_connections_for_link(uid: str):
    to_close = [cid for cid, info in connections.items() if info.get("uuid") == uid]
    for cid in to_close:
        ws = connection_sockets.get(cid)
        if ws:
            try:
                await ws.close(code=1000, reason="link deleted")
            except Exception:
                pass
        connections.pop(cid, None)
        connection_sockets.pop(cid, None)


# ─── Basic Routes ─────────────────────────────────────────────────────────────

@app.get("/")
async def root(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if await is_valid_session(token):
        return RedirectResponse("/dashboard")
    return RedirectResponse("/login")


@app.get("/health")
async def health():
    return {"status": "ok", "connections": len(connections), "uptime": uptime()}


@app.get("/login", response_class=HTMLResponse)
async def login_page():
    return HTMLResponse(LOGIN_HTML)


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard_page(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if not await is_valid_session(token):
        return RedirectResponse("/login")
    return HTMLResponse(DASHBOARD_HTML)


# ─── Auth API ─────────────────────────────────────────────────────────────────

@app.post("/api/login")
async def api_login(request: Request):
    body = await request.json()
    password = str(body.get("password") or "")
    if hash_password(password) != AUTH["password_hash"]:
        raise HTTPException(status_code=401, detail="Invalid password")
    token = await create_session()
    resp = JSONResponse({"ok": True})
    resp.set_cookie(
        key=SESSION_COOKIE, value=token,
        max_age=SESSION_TTL, httponly=True, samesite="lax", path="/"
    )
    return resp


@app.post("/api/logout")
async def api_logout(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    await destroy_session(token)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


@app.get("/api/me")
async def api_me(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    return {"authenticated": await is_valid_session(token)}


@app.post("/api/change-password")
async def api_change_password(request: Request, _=Depends(require_auth)):
    body = await request.json()
    current = str(body.get("current_password") or "")
    new = str(body.get("new_password") or "")
    if hash_password(current) != AUTH["password_hash"]:
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    if len(new) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters")
    AUTH["password_hash"] = hash_password(new)
    current_token = request.cookies.get(SESSION_COOKIE)
    async with SESSIONS_LOCK:
        SESSIONS.clear()
        if current_token:
            SESSIONS[current_token] = time.time() + SESSION_TTL
    return {"ok": True}


# ─── Stats API ────────────────────────────────────────────────────────────────

@app.get("/stats")
async def get_stats(_=Depends(require_auth)):
    return {
        "active_connections": len(connections),
        "total_traffic_mb": round(stats["total_bytes"] / (1024 * 1024), 2),
        "total_requests": stats["total_requests"],
        "total_errors": stats["total_errors"],
        "uptime": uptime(),
        "timestamp": datetime.now().isoformat(),
        "recent_errors": list(error_logs)[-10:],
        "links_count": len(LINKS),
        "domain": get_domain(),
        "cpu_percent": psutil.cpu_percent(interval=0.1),
        "memory_percent": psutil.virtual_memory().percent,
        "hourly_traffic": dict(hourly_traffic),
    }


# ─── Links API ────────────────────────────────────────────────────────────────

@app.post("/api/links")
async def create_link(request: Request, _=Depends(require_auth)):
    body = await request.json()
    label = (body.get("label") or "New Link").strip()[:60]
    limit_value = float(body.get("limit_value") or 0)
    limit_unit = body.get("limit_unit") or "GB"
    limit_bytes = 0 if limit_value <= 0 else parse_size_to_bytes(limit_value, limit_unit)
    uid = generate_uuid(label + secrets.token_hex(4))
    async with LINKS_LOCK:
        LINKS[uid] = {
            "label": label,
            "limit_bytes": limit_bytes,
            "used_bytes": 0,
            "created_at": datetime.now().isoformat(),
            "active": True,
        }
    return {
        "uuid": uid,
        "label": label,
        "limit_bytes": limit_bytes,
        "used_bytes": 0,
        "active": True,
        "created_at": LINKS[uid]["created_at"],
        "vless_link": generate_vless_link(uid, remark=label),
    }


@app.get("/api/links")
async def list_links(_=Depends(require_auth)):
    result = []
    async with LINKS_LOCK:
        for uid, data in LINKS.items():
            result.append({
                "uuid": uid,
                "label": data["label"],
                "limit_bytes": data["limit_bytes"],
                "used_bytes": data["used_bytes"],
                "active": data["active"],
                "created_at": data["created_at"],
                "vless_link": generate_vless_link(uid, remark=data["label"]),
            })
    result.sort(key=lambda x: x["created_at"], reverse=True)
    return {"links": result}


@app.patch("/api/links/{uid}")
async def update_link(uid: str, request: Request, _=Depends(require_auth)):
    body = await request.json()
    async with LINKS_LOCK:
        if uid not in LINKS:
            raise HTTPException(status_code=404, detail="Link not found")
        if "active" in body:
            LINKS[uid]["active"] = bool(body["active"])
        if "limit_value" in body:
            limit_value = float(body.get("limit_value") or 0)
            limit_unit = body.get("limit_unit") or "GB"
            LINKS[uid]["limit_bytes"] = 0 if limit_value <= 0 else parse_size_to_bytes(limit_value, limit_unit)
        if "reset_usage" in body and body["reset_usage"]:
            LINKS[uid]["used_bytes"] = 0
        if "label" in body:
            LINKS[uid]["label"] = str(body["label"])[:60]
    return {"ok": True}


@app.delete("/api/links/{uid}")
async def delete_link(uid: str, _=Depends(require_auth)):
    async with LINKS_LOCK:
        LINKS.pop(uid, None)
    await close_connections_for_link(uid)
    return {"ok": True}


# ─── VLESS Tunnel ─────────────────────────────────────────────────────────────

RELAY_BUF = 64 * 1024


async def parse_vless_header(first_chunk: bytes):
    """Parse the VLESS protocol header from the first WebSocket message."""
    if len(first_chunk) < 24:
        raise ValueError("First chunk too small for VLESS header")
    pos = 0
    pos += 1           # version
    pos += 16          # UUID
    addon_len = first_chunk[pos]; pos += 1
    pos += addon_len   # addons
    command = first_chunk[pos]; pos += 1
    port = int.from_bytes(first_chunk[pos:pos + 2], "big"); pos += 2
    addr_type = first_chunk[pos]; pos += 1

    if addr_type == 1:   # IPv4
        address = ".".join(str(b) for b in first_chunk[pos:pos + 4])
        pos += 4
    elif addr_type == 2:  # Domain
        domain_len = first_chunk[pos]; pos += 1
        address = first_chunk[pos:pos + domain_len].decode("utf-8", errors="ignore")
        pos += domain_len
    elif addr_type == 3:  # IPv6
        addr_bytes = first_chunk[pos:pos + 16]; pos += 16
        address = ":".join(f"{addr_bytes[i]:02x}{addr_bytes[i+1]:02x}" for i in range(0, 16, 2))
    else:
        raise ValueError(f"Unknown address type: {addr_type}")

    return command, address, port, first_chunk[pos:]


async def check_quota(uid: str, extra_bytes: int = 0) -> bool:
    async with LINKS_LOCK:
        link = LINKS.get(uid)
        if link is None:
            return False
        if not link["active"]:
            return False
        if link["limit_bytes"] == 0:
            return True
        return (link["used_bytes"] + extra_bytes) <= link["limit_bytes"]


async def add_usage(uid: str, n: int):
    async with LINKS_LOCK:
        if uid in LINKS:
            LINKS[uid]["used_bytes"] += n


async def ws_to_tcp(
    websocket: WebSocket,
    writer: asyncio.StreamWriter,
    conn_id: str,
    link_uid: str,
):
    try:
        while True:
            msg = await websocket.receive()
            if msg["type"] == "websocket.disconnect":
                break
            data = msg.get("bytes") or (msg.get("text") or "").encode()
            if not data:
                continue
            size = len(data)
            if not await check_quota(link_uid, size):
                await websocket.close(code=1008, reason="Quota exceeded")
                break
            stats["total_bytes"] += size
            stats["total_requests"] += 1
            connections[conn_id]["bytes"] += size
            hourly_traffic[datetime.now().strftime("%H:00")] += size
            await add_usage(link_uid, size)
            writer.write(data)
            await writer.drain()
    except WebSocketDisconnect:
        pass
    finally:
        try:
            writer.write_eof()
        except Exception:
            pass


async def tcp_to_ws(
    websocket: WebSocket,
    reader: asyncio.StreamReader,
    conn_id: str,
    link_uid: str,
):
    first = True
    try:
        while True:
            data = await reader.read(RELAY_BUF)
            if not data:
                break
            size = len(data)
            if not await check_quota(link_uid, size):
                await websocket.close(code=1008, reason="Quota exceeded")
                break
            stats["total_bytes"] += size
            connections[conn_id]["bytes"] += size
            hourly_traffic[datetime.now().strftime("%H:00")] += size
            await add_usage(link_uid, size)
            # VLESS response header: version=0, addon_length=0
            await websocket.send_bytes((b"\x00\x00" + data) if first else data)
            first = False
    except Exception:
        pass


@app.websocket("/ws/{uuid}")
async def websocket_tunnel(websocket: WebSocket, uuid: str):
    await ensure_default_link()
    await websocket.accept()

    conn_id = secrets.token_urlsafe(8)
    connections[conn_id] = {
        "uuid": uuid,
        "connected_at": datetime.now().isoformat(),
        "bytes": 0,
    }
    connection_sockets[conn_id] = websocket
    writer = None

    try:
        if not await check_quota(uuid):
            await websocket.close(code=1008, reason="Quota exceeded or link not found")
            return

        first_msg = await asyncio.wait_for(websocket.receive(), timeout=15.0)
        if first_msg["type"] == "websocket.disconnect":
            return

        first_chunk = first_msg.get("bytes") or (first_msg.get("text") or "").encode()
        if not first_chunk:
            return

        command, address, port, initial_payload = await parse_vless_header(first_chunk)
        logger.info(f"[{conn_id}] Tunneling → {address}:{port}")

        size = len(first_chunk)
        stats["total_bytes"] += size
        stats["total_requests"] += 1
        connections[conn_id]["bytes"] += size
        hourly_traffic[datetime.now().strftime("%H:00")] += size
        await add_usage(uuid, size)

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(address, port), timeout=10.0
        )

        if initial_payload:
            p_size = len(initial_payload)
            stats["total_bytes"] += p_size
            connections[conn_id]["bytes"] += p_size
            hourly_traffic[datetime.now().strftime("%H:00")] += p_size
            await add_usage(uuid, p_size)
            writer.write(initial_payload)
            await writer.drain()

        task_up = asyncio.create_task(ws_to_tcp(websocket, writer, conn_id, uuid))
        task_down = asyncio.create_task(tcp_to_ws(websocket, reader, conn_id, uuid))
        done, pending = await asyncio.wait(
            {task_up, task_down}, return_when=asyncio.FIRST_COMPLETED
        )
        for t in pending:
            t.cancel()

    except WebSocketDisconnect:
        pass
    except Exception as exc:
        stats["total_errors"] += 1
        error_logs.append({"error": str(exc), "time": datetime.now().isoformat()})
        logger.error(f"[{conn_id}] Error: {exc}")
    finally:
        if writer:
            try:
                writer.close()
            except Exception:
                pass
        connections.pop(conn_id, None)
        connection_sockets.pop(conn_id, None)


# ─── HTML Pages ───────────────────────────────────────────────────────────────

LOGIN_HTML = """<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Gateway · Login</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{--bg:#09090b;--surface:#18181b;--surface2:#27272a;--border:rgba(255,255,255,0.08);--text:rgba(255,255,255,0.92);--text2:rgba(255,255,255,0.55);--text3:rgba(255,255,255,0.25);--primary:#6366f1;--primary-glow:rgba(99,102,241,0.2);--error:#f87171;--error-bg:rgba(248,113,113,0.08)}
[data-theme="light"]{--bg:#fafafa;--surface:#fff;--surface2:#f4f4f5;--border:rgba(0,0,0,0.07);--text:rgba(0,0,0,0.9);--text2:rgba(0,0,0,0.5);--text3:rgba(0,0,0,0.25);--primary:#4f46e5;--primary-glow:rgba(79,70,229,0.15);--error:#dc2626;--error-bg:rgba(220,38,38,0.07)}
body{font-family:'Inter',sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--text);transition:.3s}
.top{position:fixed;top:16px;right:16px;display:flex;gap:6px}
.icon-btn{width:34px;height:34px;border-radius:9px;border:1px solid var(--border);background:var(--surface);color:var(--text2);cursor:pointer;display:flex;align-items:center;justify-content:center;transition:.2s}
.icon-btn:hover{border-color:var(--primary);color:var(--primary)}
.card{background:var(--surface);border:1px solid var(--border);border-radius:18px;padding:40px 32px 32px;width:100%;max-width:360px;position:relative;overflow:hidden;box-shadow:0 4px 32px rgba(0,0,0,0.12)}
.card::after{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,var(--primary),#818cf8)}
.logo{display:flex;flex-direction:column;align-items:center;margin-bottom:32px;gap:14px}
.logo-icon{width:52px;height:52px;border-radius:14px;background:linear-gradient(135deg,#6366f1,#4f46e5);display:flex;align-items:center;justify-content:center;box-shadow:0 8px 24px rgba(99,102,241,0.3)}
.logo-icon svg{width:26px;height:26px;stroke:#fff;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.logo h1{font-size:18px;font-weight:700;letter-spacing:-.02em}
.logo p{font-size:11px;color:var(--text3);letter-spacing:.06em;text-transform:uppercase;margin-top:-10px}
.field{margin-bottom:16px}
.field label{display:block;font-size:11px;font-weight:600;color:var(--text2);margin-bottom:7px;text-transform:uppercase;letter-spacing:.04em}
.field input{width:100%;padding:10px 13px;background:var(--surface2);border:1px solid var(--border);border-radius:9px;color:var(--text);font-size:13px;font-family:inherit;outline:none;transition:.2s}
.field input:focus{border-color:var(--primary);box-shadow:0 0 0 3px var(--primary-glow)}
.field input::placeholder{color:var(--text3)}
.btn-login{width:100%;padding:11px;background:var(--primary);border:none;border-radius:9px;color:#fff;font-size:13px;font-weight:600;font-family:inherit;cursor:pointer;transition:.2s;margin-top:4px}
.btn-login:hover{filter:brightness(1.1);transform:translateY(-1px)}
.error{background:var(--error-bg);border:1px solid rgba(248,113,113,0.15);color:var(--error);padding:9px 13px;border-radius:9px;font-size:12px;display:none;margin-bottom:14px;text-align:center;font-weight:500}
.error.show{display:block}
</style>
</head>
<body>
<div class="top">
  <button class="icon-btn" onclick="toggleTheme()" id="theme-btn" title="Toggle theme">
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="5"/><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/></svg>
  </button>
</div>
<div class="card">
  <div class="logo">
    <div class="logo-icon">
      <svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg>
    </div>
    <h1>VLESS Gateway</h1>
    <p>Admin Panel</p>
  </div>
  <div class="error" id="err"></div>
  <form id="form">
    <div class="field">
      <label>Password</label>
      <input type="password" id="pw" placeholder="Enter admin password" autofocus>
    </div>
    <button type="submit" class="btn-login">Sign In →</button>
  </form>
</div>
<script>
let theme = localStorage.getItem('gw_theme') || 'dark';
function applyTheme(t) {
  theme = t;
  document.documentElement.setAttribute('data-theme', t);
  localStorage.setItem('gw_theme', t);
}
function toggleTheme() { applyTheme(theme === 'dark' ? 'light' : 'dark'); }
applyTheme(theme);

document.getElementById('form').addEventListener('submit', async e => {
  e.preventDefault();
  const err = document.getElementById('err');
  err.classList.remove('show');
  try {
    const r = await fetch('/api/login', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({password: document.getElementById('pw').value})
    });
    if (!r.ok) {
      const d = await r.json().catch(() => ({}));
      throw new Error(d.detail || 'Login failed');
    }
    location.href = '/dashboard';
  } catch(e) {
    err.textContent = e.message;
    err.classList.add('show');
  }
});
</script>
</body>
</html>"""

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Gateway · Dashboard</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.js"></script>
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{--bg:#09090b;--surface:#18181b;--surface2:#27272a;--surface3:#3f3f46;--border:rgba(255,255,255,0.08);--border2:rgba(255,255,255,0.12);--text:rgba(255,255,255,0.92);--text2:rgba(255,255,255,0.55);--text3:rgba(255,255,255,0.25);--primary:#6366f1;--primary-glow:rgba(99,102,241,0.18);--primary-dim:rgba(99,102,241,0.1);--green:#22c55e;--green-dim:rgba(34,197,94,0.1);--red:#f87171;--red-dim:rgba(248,113,113,0.08);--yellow:#fbbf24;--sidebar:140px;--shadow:0 1px 4px rgba(0,0,0,0.5)}
[data-theme="light"]{--bg:#fafafa;--surface:#fff;--surface2:#f4f4f5;--surface3:#e4e4e7;--border:rgba(0,0,0,0.07);--border2:rgba(0,0,0,0.12);--text:rgba(0,0,0,0.9);--text2:rgba(0,0,0,0.5);--text3:rgba(0,0,0,0.25);--primary:#4f46e5;--primary-glow:rgba(79,70,229,0.12);--primary-dim:rgba(79,70,229,0.07);--green:#16a34a;--green-dim:rgba(22,163,74,0.08);--red:#dc2626;--red-dim:rgba(220,38,38,0.07);--yellow:#d97706;--shadow:0 1px 4px rgba(0,0,0,0.08)}
html,body{height:100%;overflow:hidden}
body{font-family:'Inter',sans-serif;background:var(--bg);color:var(--text);display:flex;transition:.3s}
::-webkit-scrollbar{width:4px}::-webkit-scrollbar-thumb{background:var(--surface3);border-radius:2px}

/* Sidebar */
.sidebar{width:var(--sidebar);background:var(--surface);border-right:1px solid var(--border);display:flex;flex-direction:column;flex-shrink:0}
.sb-brand{padding:14px 12px 12px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:8px}
.sb-brand .icon{width:26px;height:26px;border-radius:7px;background:linear-gradient(135deg,#6366f1,#4f46e5);display:flex;align-items:center;justify-content:center;flex-shrink:0}
.sb-brand .icon svg{width:13px;height:13px;stroke:#fff;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.sb-brand .name{font-size:12px;font-weight:700;letter-spacing:-.01em}
.sb-nav{flex:1;padding:6px;overflow-y:auto}
.nav-btn{display:flex;flex-direction:column;align-items:center;gap:4px;width:100%;padding:10px 6px;border-radius:8px;border:none;background:none;color:var(--text3);font-size:10px;font-weight:600;font-family:inherit;cursor:pointer;transition:.15s;text-align:center;margin-bottom:2px}
.nav-btn svg{width:18px;height:18px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;flex-shrink:0}
.nav-btn:hover{background:var(--primary-dim);color:var(--text2)}
.nav-btn.active{background:var(--primary-dim);color:var(--primary)}
.sb-footer{padding:8px;border-top:1px solid var(--border);display:flex;flex-direction:column;gap:4px}
.sb-icon-btn{width:100%;height:30px;border-radius:7px;border:1px solid var(--border);background:none;color:var(--text3);cursor:pointer;display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:600;font-family:inherit;transition:.2s;gap:5px}
.sb-icon-btn svg{width:13px;height:13px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round}
.sb-icon-btn:hover{border-color:var(--border2);color:var(--text2)}
.sb-icon-btn.logout:hover{background:var(--red-dim);border-color:rgba(248,113,113,0.2);color:var(--red)}

/* Main */
.main{flex:1;overflow-y:auto;padding:20px 22px 48px}
.page{display:none}.page.active{display:block}

/* Page header */
.ph{display:flex;align-items:flex-start;justify-content:space-between;margin-bottom:18px;gap:12px}
.ph-title{font-size:16px;font-weight:700;letter-spacing:-.02em}
.ph-sub{font-size:11px;color:var(--text3);margin-top:3px}
.ph-actions{display:flex;gap:6px;flex-shrink:0}

/* Stat cards */
.stats-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:14px}
.stat{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px 16px}
.stat-label{font-size:10px;color:var(--text3);font-weight:600;text-transform:uppercase;letter-spacing:.05em;margin-bottom:6px}
.stat-value{font-size:20px;font-weight:700;letter-spacing:-.02em}
.stat-unit{font-size:11px;font-weight:400;color:var(--text3)}

/* Cards */
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:16px;margin-bottom:10px}
.card-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:12px}
.card-title{font-size:12px;font-weight:600;color:var(--text)}
.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:10px}

/* Buttons */
.btn{font-family:inherit;font-size:11px;font-weight:600;border-radius:7px;padding:7px 13px;cursor:pointer;display:inline-flex;align-items:center;gap:5px;border:none;transition:.15s;white-space:nowrap}
.btn-primary{background:var(--primary);color:#fff}
.btn-primary:hover{filter:brightness(1.1)}
.btn-secondary{background:var(--surface2);color:var(--text2);border:1px solid var(--border)}
.btn-secondary:hover{border-color:var(--primary);color:var(--primary)}
.btn-danger{background:var(--red-dim);color:var(--red);border:1px solid rgba(248,113,113,0.12)}
.btn-danger:hover{background:rgba(248,113,113,0.14)}
.btn-sm{padding:4px 9px;font-size:10px;border-radius:6px}

/* Table */
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse}
th{text-align:left;font-size:10px;font-weight:600;color:var(--text3);padding:9px 11px;text-transform:uppercase;letter-spacing:.05em;border-bottom:1px solid var(--border);background:var(--surface2)}
td{padding:9px 11px;border-bottom:1px solid var(--border);font-size:12px;vertical-align:middle}
tr:last-child td{border-bottom:none}
tbody tr:hover td{background:var(--primary-dim)}

/* Tags */
.tag{display:inline-flex;align-items:center;padding:2px 7px;border-radius:4px;font-size:9px;font-weight:700;letter-spacing:.04em;text-transform:uppercase}
.tag-on{background:var(--green-dim);color:var(--green)}
.tag-off{background:var(--red-dim);color:var(--red)}
.tag-vless{background:var(--primary-dim);color:var(--primary)}

/* Usage bar */
.usage{display:flex;align-items:center;gap:7px;font-size:11px}
.usage-bar{flex:1;height:4px;background:var(--surface2);border-radius:2px;min-width:40px}
.usage-fill{height:100%;border-radius:2px;transition:width .3s}
.usage-used{font-weight:600}
.usage-limit{color:var(--text3)}

/* Toggle */
.toggle{width:32px;height:16px;border-radius:8px;background:var(--surface3);position:relative;cursor:pointer;transition:.2s;border:1px solid var(--border);flex-shrink:0}
.toggle::after{content:'';position:absolute;width:10px;height:10px;border-radius:50%;background:var(--text3);top:2px;left:2px;transition:.2s}
.toggle.on{background:var(--green);border-color:var(--green)}
.toggle.on::after{left:18px;background:#fff}

/* System bars */
.sys-bar{height:5px;background:var(--surface2);border-radius:3px;overflow:hidden}
.sys-fill{height:100%;border-radius:3px;transition:width .4s}
.status-row{display:flex;align-items:center;justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--border)}
.status-row:last-child{border-bottom:none}
.status-key{font-size:11px;color:var(--text2)}
.status-val{font-size:11px;font-weight:600}

/* Form */
.form-group{display:flex;flex-direction:column;gap:5px;margin-bottom:10px}
.form-label{font-size:10px;font-weight:600;color:var(--text2);text-transform:uppercase;letter-spacing:.05em}
.form-input,.form-select{padding:8px 11px;border-radius:8px;border:1px solid var(--border);font-family:inherit;font-size:12px;outline:none;color:var(--text);background:var(--surface2);transition:.2s}
.form-input:focus,.form-select:focus{border-color:var(--primary);box-shadow:0 0 0 3px var(--primary-glow)}
.form-row{display:flex;gap:8px}
.form-row .form-group{flex:1;margin-bottom:0}

/* Empty */
.empty{text-align:center;padding:36px 16px;color:var(--text3);font-size:12px}

/* Toast */
.toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%) translateY(12px);background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:9px;padding:9px 18px;font-size:12px;font-weight:500;opacity:0;transition:.25s;z-index:999;box-shadow:0 8px 24px rgba(0,0,0,0.25);white-space:nowrap}
.toast.show{opacity:1;transform:translateX(-50%) translateY(0)}
.toast.err{border-color:rgba(248,113,113,0.25);color:var(--red)}

/* Modal */
.overlay{position:fixed;inset:0;background:rgba(0,0,0,0.55);z-index:200;display:none;align-items:center;justify-content:center;backdrop-filter:blur(4px)}
.overlay.show{display:flex}
.modal{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:22px;width:100%;max-width:440px;box-shadow:0 20px 60px rgba(0,0,0,0.3);transform:scale(.92);opacity:0;transition:all .25s cubic-bezier(.34,1.56,.64,1)}
.overlay.show .modal{transform:scale(1);opacity:1}
.modal-title{font-size:14px;font-weight:700;margin-bottom:16px}

/* Toolbar */
.toolbar{display:flex;align-items:center;gap:8px;margin-bottom:10px;flex-wrap:wrap}
.search{flex:1;min-width:150px;position:relative}
.search input{width:100%;padding:7px 11px 7px 30px;background:var(--surface2);border:1px solid var(--border);border-radius:8px;color:var(--text);font-size:11px;font-family:inherit;outline:none;transition:.2s}
.search input:focus{border-color:var(--primary)}
.search svg{position:absolute;left:9px;top:50%;transform:translateY(-50%);width:12px;height:12px;stroke:var(--text3);fill:none;stroke-width:2}
.chips{display:flex;gap:2px;background:var(--surface2);border:1px solid var(--border);border-radius:7px;padding:2px}
.chip{padding:4px 10px;border-radius:5px;font-size:10px;font-weight:600;color:var(--text3);cursor:pointer;border:none;background:none;font-family:inherit;transition:.15s}
.chip.active{background:var(--primary);color:#fff}
.chip:hover:not(.active){color:var(--text2)}

/* QR */
.qr-box{text-align:center;padding:20px;background:var(--surface2);border-radius:12px;margin-top:12px;border:1px solid var(--border)}
.qr-box img{max-width:200px;border-radius:8px}

/* Mono */
.mono{font-family:'SF Mono',Monaco,Consolas,monospace;font-size:11px;padding:8px 10px;background:var(--surface2);border:1px solid var(--border);border-radius:7px;color:var(--text2);word-break:break-all;line-height:1.5}

@media(max-width:600px){
  :root{--sidebar:52px}
  .nav-btn span{display:none}
  .sb-brand .name{display:none}
  .main{padding:14px 14px 48px}
  .stats-grid{grid-template-columns:1fr 1fr}
  .grid-2{grid-template-columns:1fr}
}
</style>
</head>
<body>
<div class="toast" id="toast"></div>

<aside class="sidebar">
  <div class="sb-brand">
    <div class="icon">
      <svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg>
    </div>
    <span class="name">Gateway</span>
  </div>
  <nav class="sb-nav">
    <button class="nav-btn active" data-page="dashboard">
      <svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>
      <span>Dashboard</span>
    </button>
    <button class="nav-btn" data-page="inbounds">
      <svg viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 00-3-3.87"/><path d="M16 3.13a4 4 0 010 7.75"/></svg>
      <span>Inbounds<br><span id="links-badge" style="font-size:9px;color:var(--text3)"></span></span>
    </button>
    <button class="nav-btn" data-page="traffic">
      <svg viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
      <span>Traffic</span>
    </button>
    <button class="nav-btn" data-page="security">
      <svg viewBox="0 0 24 24"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0110 0v4"/></svg>
      <span>Security</span>
    </button>
  </nav>
  <div class="sb-footer">
    <button class="sb-icon-btn" onclick="toggleTheme()" title="Toggle theme">
      <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="5"/><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/></svg>
    </button>
    <button class="sb-icon-btn logout" onclick="logout()">
      <svg viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>
      Out
    </button>
  </div>
</aside>

<main class="main">

  <!-- Dashboard -->
  <section class="page active" id="page-dashboard">
    <div class="ph">
      <div>
        <div class="ph-title">Dashboard</div>
        <div class="ph-sub" id="last-update">Loading…</div>
      </div>
      <div class="ph-actions">
        <button class="btn btn-secondary" onclick="quickCreate(0.5)">+ 0.5 GB</button>
        <button class="btn btn-primary" onclick="quickCreate(1)">+ 1 GB</button>
      </div>
    </div>
    <div class="stats-grid">
      <div class="stat">
        <div class="stat-label">Traffic</div>
        <div class="stat-value" id="s-traffic">—<span class="stat-unit"> MB</span></div>
      </div>
      <div class="stat">
        <div class="stat-label">Inbounds</div>
        <div class="stat-value" id="s-links">—</div>
      </div>
      <div class="stat">
        <div class="stat-label">Uptime</div>
        <div class="stat-value" id="s-uptime" style="font-size:14px">—</div>
      </div>
      <div class="stat">
        <div class="stat-label">Domain</div>
        <div class="stat-value" id="s-domain" style="font-size:10px;font-weight:500;word-break:break-all">—</div>
      </div>
    </div>
    <div class="grid-2">
      <div class="card">
        <div class="card-header">
          <span class="card-title">CPU</span>
          <span id="cpu-val" style="font-size:16px;font-weight:700;color:var(--primary)">—%</span>
        </div>
        <div class="sys-bar"><div class="sys-fill" id="cpu-bar" style="background:var(--primary)"></div></div>
      </div>
      <div class="card">
        <div class="card-header">
          <span class="card-title">Memory</span>
          <span id="mem-val" style="font-size:16px;font-weight:700;color:var(--green)">—%</span>
        </div>
        <div class="sys-bar"><div class="sys-fill" id="mem-bar" style="background:var(--green)"></div></div>
      </div>
    </div>
    <div class="card">
      <div class="card-header"><span class="card-title">Hourly Traffic</span></div>
      <div style="height:160px"><canvas id="traffic-chart"></canvas></div>
    </div>
  </section>

  <!-- Inbounds -->
  <section class="page" id="page-inbounds">
    <div class="ph">
      <div>
        <div class="ph-title">Inbounds</div>
        <div class="ph-sub">VLESS over WebSocket</div>
      </div>
      <button class="btn btn-primary" onclick="showAdd()">+ Add</button>
    </div>
    <div class="toolbar">
      <div class="search">
        <svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
        <input id="search" placeholder="Search by name or UUID…" oninput="filterLinks()">
      </div>
      <div class="chips">
        <button class="chip active" onclick="setFilter('all',this)">All</button>
        <button class="chip" onclick="setFilter('active',this)">Active</button>
        <button class="chip" onclick="setFilter('off',this)">Disabled</button>
      </div>
    </div>
    <div class="card" style="padding:0;overflow:hidden">
      <div class="table-wrap">
        <table>
          <thead><tr>
            <th>#</th><th>Name</th><th>Type</th><th>Usage</th><th>Status</th><th>Actions</th>
          </tr></thead>
          <tbody id="links-tbody"></tbody>
        </table>
      </div>
      <div class="empty" id="links-empty" style="display:none">No inbounds found</div>
    </div>
  </section>

  <!-- Traffic -->
  <section class="page" id="page-traffic">
    <div class="ph"><div><div class="ph-title">Traffic</div><div class="ph-sub">Usage statistics</div></div></div>
    <div class="card">
      <div class="status-row"><span class="status-key">Total traffic</span><span class="status-val" id="t-traffic">—</span></div>
      <div class="status-row"><span class="status-key">Total requests</span><span class="status-val" id="t-reqs">—</span></div>
      <div class="status-row"><span class="status-key">Total errors</span><span class="status-val" id="t-errs">—</span></div>
      <div class="status-row"><span class="status-key">Uptime</span><span class="status-val" id="t-uptime">—</span></div>
      <div class="status-row"><span class="status-key">Active connections</span><span class="status-val" id="t-conns">—</span></div>
    </div>
  </section>

  <!-- Security -->
  <section class="page" id="page-security">
    <div class="ph"><div><div class="ph-title">Security</div><div class="ph-sub">Change admin password</div></div></div>
    <div class="card" style="max-width:380px">
      <div class="form-group">
        <label class="form-label">Current Password</label>
        <input class="form-input" type="password" id="cur-pw" placeholder="Current password">
      </div>
      <div class="form-group">
        <label class="form-label">New Password</label>
        <input class="form-input" type="password" id="new-pw" placeholder="Min 4 characters">
      </div>
      <button class="btn btn-primary" onclick="changePassword()">Update Password</button>
    </div>
  </section>

</main>

<!-- Add Modal -->
<div class="overlay" id="add-modal" onclick="if(event.target===this)closeModal('add-modal')">
  <div class="modal">
    <div class="modal-title">Add Inbound</div>
    <div class="form-group">
      <label class="form-label">Name / Remark</label>
      <input class="form-input" id="new-label" placeholder="e.g. Alice">
    </div>
    <div class="form-row">
      <div class="form-group">
        <label class="form-label">Traffic Limit</label>
        <input class="form-input" id="new-limit" type="number" min="0" step="0.5" placeholder="0 = Unlimited">
      </div>
      <div class="form-group" style="max-width:90px">
        <label class="form-label">Unit</label>
        <select class="form-select" id="new-unit">
          <option value="GB">GB</option>
          <option value="MB">MB</option>
        </select>
      </div>
    </div>
    <div style="display:flex;gap:8px;margin-top:6px">
      <button class="btn btn-secondary" style="flex:1" onclick="closeModal('add-modal')">Cancel</button>
      <button class="btn btn-primary" style="flex:1;justify-content:center" onclick="createLink()">Create</button>
    </div>
  </div>
</div>

<!-- Detail Modal -->
<div class="overlay" id="detail-modal" onclick="if(event.target===this)closeModal('detail-modal')">
  <div class="modal" style="max-width:500px">
    <div class="modal-title" id="detail-title">Inbound Details</div>
    <div id="detail-body"></div>
    <button class="btn btn-secondary" style="margin-top:14px" onclick="closeModal('detail-modal')">Close</button>
  </div>
</div>

<!-- QR Modal -->
<div class="overlay" id="qr-modal" onclick="if(event.target===this)closeModal('qr-modal')">
  <div class="modal">
    <div class="modal-title">QR Code</div>
    <div class="qr-box"><img id="qr-img" src="" alt="QR Code" style="max-width:190px;border-radius:6px"></div>
    <div style="display:flex;gap:8px;margin-top:12px">
      <button class="btn btn-secondary" style="flex:1" onclick="closeModal('qr-modal')">Close</button>
      <button class="btn btn-primary" style="flex:1;justify-content:center" onclick="downloadQR()">Download</button>
    </div>
  </div>
</div>

<script>
// ─── State ─────────────────────────────────────────────────────────────────
let theme = localStorage.getItem('gw_theme') || 'dark';
let allLinks = [];
let filterMode = 'all';
let trafficChart = null;

// ─── Theme ─────────────────────────────────────────────────────────────────
function applyTheme(t) {
  theme = t;
  document.documentElement.setAttribute('data-theme', t);
  localStorage.setItem('gw_theme', t);
  if (trafficChart) updateChart();
}
function toggleTheme() { applyTheme(theme === 'dark' ? 'light' : 'dark'); }

// ─── Navigation ────────────────────────────────────────────────────────────
document.querySelectorAll('.nav-btn').forEach(btn => {
  btn.addEventListener('click', () => switchPage(btn.dataset.page));
});
function switchPage(id) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.getElementById('page-' + id)?.classList.add('active');
  document.querySelectorAll('.nav-btn').forEach(b => b.classList.toggle('active', b.dataset.page === id));
}

// ─── Toast ─────────────────────────────────────────────────────────────────
function toast(msg, isErr = false) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast' + (isErr ? ' err' : '') + ' show';
  setTimeout(() => t.classList.remove('show'), 2800);
}

// ─── Modal ─────────────────────────────────────────────────────────────────
function openModal(id) { document.getElementById(id).classList.add('show'); }
function closeModal(id) { document.getElementById(id).classList.remove('show'); }
function showAdd() { document.getElementById('new-label').value = ''; document.getElementById('new-limit').value = ''; openModal('add-modal'); }

// ─── Formatting ────────────────────────────────────────────────────────────
function fmtBytes(b) {
  if (b > 1073741824) return (b / 1073741824).toFixed(2) + ' GB';
  if (b > 1048576) return (b / 1048576).toFixed(2) + ' MB';
  return (b / 1024).toFixed(1) + ' KB';
}
function fmtLimit(b) {
  if (b === 0) return 'Unlimited';
  const gb = b / 1073741824;
  return (gb % 1 === 0 ? gb.toFixed(0) : gb.toFixed(2)) + ' GB';
}
function esc(s) { return String(s).replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }

// ─── Filter ────────────────────────────────────────────────────────────────
function setFilter(f, el) {
  filterMode = f;
  document.querySelectorAll('.chip').forEach(c => c.classList.remove('active'));
  el.classList.add('active');
  filterLinks();
}
function filterLinks() {
  const q = (document.getElementById('search')?.value || '').toLowerCase();
  let list = allLinks;
  if (filterMode === 'active') list = list.filter(l => l.active);
  if (filterMode === 'off') list = list.filter(l => !l.active);
  if (q) list = list.filter(l => l.label.toLowerCase().includes(q) || l.uuid.toLowerCase().includes(q));
  renderLinks(list);
}

// ─── Render links ──────────────────────────────────────────────────────────
function renderLinks(links) {
  const tbody = document.getElementById('links-tbody');
  const empty = document.getElementById('links-empty');
  if (!links.length) { tbody.innerHTML = ''; empty.style.display = 'block'; return; }
  empty.style.display = 'none';
  let idx = links.length;
  tbody.innerHTML = links.map(l => {
    const u = l.used_bytes, lim = l.limit_bytes;
    const pct = lim > 0 ? Math.min(100, (u / lim) * 100) : 0;
    const col = pct > 90 ? 'var(--red)' : pct > 70 ? 'var(--yellow)' : 'var(--primary)';
    const i = idx--;
    return `<tr>
      <td style="color:var(--text3);font-size:10px">${i}</td>
      <td style="font-weight:600">${esc(l.label)}</td>
      <td><span class="tag tag-vless">VLESS</span></td>
      <td>
        <div class="usage">
          <span class="usage-used">${fmtBytes(u)}</span>
          <div class="usage-bar"><div class="usage-fill" style="width:${pct}%;background:${col}"></div></div>
          <span class="usage-limit">${fmtLimit(lim)}</span>
        </div>
      </td>
      <td><span class="tag ${l.active ? 'tag-on' : 'tag-off'}">${l.active ? 'On' : 'Off'}</span></td>
      <td>
        <div style="display:flex;gap:3px;align-items:center">
          <div class="toggle ${l.active ? 'on' : ''}" data-uid="${l.uuid}" onclick="toggleLink(this)" title="Toggle"></div>
          <button class="btn btn-secondary btn-sm" onclick="showDetail('${l.uuid}')">⋯</button>
          <button class="btn btn-secondary btn-sm" onclick="copyLink('${esc(l.vless_link)}')">Copy</button>
          <button class="btn btn-secondary btn-sm" onclick="showQR('${esc(l.vless_link)}')">QR</button>
          <button class="btn btn-danger btn-sm" onclick="deleteLink('${l.uuid}')">✕</button>
        </div>
      </td>
    </tr>`;
  }).join('');
}

// ─── API calls ─────────────────────────────────────────────────────────────
async function loadStats() {
  try {
    const r = await fetch('/stats');
    if (!r.ok) throw new Error();
    const d = await r.json();
    document.getElementById('s-traffic').innerHTML = d.total_traffic_mb + '<span class="stat-unit"> MB</span>';
    document.getElementById('s-links').textContent = d.links_count;
    document.getElementById('s-uptime').textContent = d.uptime;
    document.getElementById('s-domain').textContent = d.domain;
    document.getElementById('links-badge').textContent = d.links_count + ' links';
    document.getElementById('last-update').textContent = 'Updated ' + new Date().toLocaleTimeString();
    document.getElementById('t-traffic').textContent = d.total_traffic_mb + ' MB';
    document.getElementById('t-reqs').textContent = d.total_requests.toLocaleString();
    document.getElementById('t-errs').textContent = d.total_errors;
    document.getElementById('t-uptime').textContent = d.uptime;
    document.getElementById('t-conns').textContent = d.active_connections;

    const cpu = d.cpu_percent || 0;
    const cpuCol = cpu > 80 ? 'var(--red)' : cpu > 50 ? 'var(--yellow)' : 'var(--primary)';
    document.getElementById('cpu-val').textContent = cpu.toFixed(1) + '%';
    document.getElementById('cpu-val').style.color = cpuCol;
    document.getElementById('cpu-bar').style.width = cpu + '%';
    document.getElementById('cpu-bar').style.background = cpuCol;

    const mem = d.memory_percent || 0;
    const memCol = mem > 80 ? 'var(--red)' : mem > 50 ? 'var(--yellow)' : 'var(--green)';
    document.getElementById('mem-val').textContent = mem.toFixed(1) + '%';
    document.getElementById('mem-val').style.color = memCol;
    document.getElementById('mem-bar').style.width = mem + '%';
    document.getElementById('mem-bar').style.background = memCol;

    updateChart(d.hourly_traffic || {});
  } catch(e) {}
}

async function loadLinks() {
  try {
    const r = await fetch('/api/links');
    if (!r.ok) throw new Error();
    const d = await r.json();
    allLinks = d.links || [];
    filterLinks();
  } catch(e) {}
}

async function createLink() {
  const label = document.getElementById('new-label').value.trim() || 'New Link';
  const limitVal = parseFloat(document.getElementById('new-limit').value) || 0;
  const unit = document.getElementById('new-unit').value;
  try {
    const r = await fetch('/api/links', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({label, limit_value: limitVal, limit_unit: unit})
    });
    if (!r.ok) throw new Error();
    const d = await r.json();
    closeModal('add-modal');
    toast('Created: ' + label);
    await loadLinks();
    await loadStats();
  } catch(e) { toast('Failed to create', true); }
}

async function quickCreate(gb) {
  try {
    const now = new Date();
    const label = `Quick-${now.getHours()}:${String(now.getMinutes()).padStart(2,'0')}`;
    const r = await fetch('/api/links', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({label, limit_value: gb, limit_unit: 'GB'})
    });
    if (!r.ok) throw new Error();
    toast(`Created ${gb}GB link`);
    await loadLinks();
    await loadStats();
  } catch(e) { toast('Failed', true); }
}

async function toggleLink(el) {
  const uid = el.dataset.uid;
  const link = allLinks.find(l => l.uuid === uid);
  if (!link) return;
  const newState = !link.active;
  try {
    const r = await fetch('/api/links/' + uid, {
      method: 'PATCH',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({active: newState})
    });
    if (!r.ok) throw new Error();
    await loadLinks();
  } catch(e) { toast('Failed', true); }
}

async function deleteLink(uid) {
  if (!confirm('Delete this inbound?')) return;
  try {
    await fetch('/api/links/' + uid, {method: 'DELETE'});
    toast('Deleted');
    await loadLinks();
    await loadStats();
  } catch(e) { toast('Failed', true); }
}

async function resetUsage(uid) {
  try {
    await fetch('/api/links/' + uid, {
      method: 'PATCH',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({reset_usage: true})
    });
    toast('Usage reset');
    await loadLinks();
  } catch(e) { toast('Failed', true); }
}

function showDetail(uid) {
  const link = allLinks.find(l => l.uuid === uid);
  if (!link) return;
  document.getElementById('detail-title').textContent = link.label;
  document.getElementById('detail-body').innerHTML = `
    <div style="margin-bottom:10px">
      <div class="form-label" style="margin-bottom:5px">UUID</div>
      <div class="mono">${esc(link.uuid)}</div>
    </div>
    <div style="margin-bottom:10px">
      <div class="form-label" style="margin-bottom:5px">VLESS Link</div>
      <div class="mono">${esc(link.vless_link)}</div>
    </div>
    <div style="margin-bottom:10px">
      <div class="form-label" style="margin-bottom:5px">Created</div>
      <div class="mono">${new Date(link.created_at).toLocaleString()}</div>
    </div>
    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:12px">
      <button class="btn btn-secondary btn-sm" onclick="copyLink('${esc(link.vless_link)}')">Copy Link</button>
      <button class="btn btn-secondary btn-sm" onclick="showQR('${esc(link.vless_link)}');closeModal('detail-modal')">Show QR</button>
      <button class="btn btn-secondary btn-sm" onclick="resetUsage('${link.uuid}')">Reset Usage</button>
      <button class="btn btn-danger btn-sm" onclick="deleteLink('${link.uuid}');closeModal('detail-modal')">Delete</button>
    </div>
  `;
  openModal('detail-modal');
}

async function copyLink(link) {
  try {
    await navigator.clipboard.writeText(link);
    toast('Copied to clipboard!');
  } catch(e) { toast('Copy failed', true); }
}

function showQR(link) {
  const url = 'https://api.qrserver.com/v1/create-qr-code/?size=200x200&data=' + encodeURIComponent(link);
  document.getElementById('qr-img').src = url;
  document.getElementById('qr-img').dataset.link = link;
  openModal('qr-modal');
}

function downloadQR() {
  const img = document.getElementById('qr-img');
  const a = document.createElement('a');
  a.href = img.src;
  a.download = 'vless-qr.png';
  a.click();
}

async function changePassword() {
  const cur = document.getElementById('cur-pw').value;
  const nw = document.getElementById('new-pw').value;
  try {
    const r = await fetch('/api/change-password', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({current_password: cur, new_password: nw})
    });
    if (!r.ok) {
      const d = await r.json().catch(() => ({}));
      throw new Error(d.detail || 'Failed');
    }
    toast('Password updated');
    document.getElementById('cur-pw').value = '';
    document.getElementById('new-pw').value = '';
  } catch(e) { toast(e.message, true); }
}

async function logout() {
  await fetch('/api/logout', {method: 'POST'});
  location.href = '/login';
}

// ─── Chart ─────────────────────────────────────────────────────────────────
function updateChart(data = {}) {
  const hours = Array.from({length: 24}, (_, i) => `${String(i).padStart(2,'0')}:00`);
  const values = hours.map(h => (data[h] || 0) / (1024 * 1024));
  const isDark = theme === 'dark';
  const textColor = isDark ? 'rgba(255,255,255,0.35)' : 'rgba(0,0,0,0.35)';
  const gridColor = isDark ? 'rgba(255,255,255,0.05)' : 'rgba(0,0,0,0.05)';

  if (trafficChart) {
    trafficChart.data.datasets[0].data = values;
    trafficChart.options.scales.x.ticks.color = textColor;
    trafficChart.options.scales.y.ticks.color = textColor;
    trafficChart.options.scales.x.grid.color = gridColor;
    trafficChart.options.scales.y.grid.color = gridColor;
    trafficChart.update('none');
    return;
  }
  const ctx = document.getElementById('traffic-chart').getContext('2d');
  trafficChart = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: hours,
      datasets: [{
        data: values,
        backgroundColor: 'rgba(99,102,241,0.5)',
        borderColor: 'rgba(99,102,241,0.8)',
        borderWidth: 1,
        borderRadius: 3,
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {legend: {display: false}, tooltip: {
        callbacks: {label: ctx => ctx.parsed.y.toFixed(2) + ' MB'}
      }},
      scales: {
        x: {ticks: {color: textColor, font: {size: 9}, maxTicksLimit: 12}, grid: {color: gridColor}},
        y: {ticks: {color: textColor, font: {size: 9}}, grid: {color: gridColor},
            title: {display: true, text: 'MB', color: textColor, font: {size: 9}}}
      }
    }
  });
}

// ─── Init ──────────────────────────────────────────────────────────────────
applyTheme(theme);
loadStats();
loadLinks();
setInterval(loadStats, 10000);
setInterval(loadLinks, 15000);
</script>
</body>
</html>"""

# ─── Entry point ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=CONFIG["port"],
        log_level="info",
        ws_ping_interval=20,
        ws_ping_timeout=30,
    )
