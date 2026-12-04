import asyncio
import datetime
import logging
from pathlib import Path
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, Depends, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse, PlainTextResponse, FileResponse, RedirectResponse, JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update, func

from .config import settings
from .database import init_db, get_db, AsyncSessionLocal
from .models import Host, Decision, Bouncer, User
from .api import (
    agent, dashboard, settings as settings_api, wazuh,
    ai_investigator as ai_investigator_api, auth as auth_api,
    topology as topology_api, mcp_gateway_api,
    mikrotik as mikrotik_api, unifi as unifi_api, waf as waf_api,
    troubleshoot as troubleshoot_api, wazuh_actions as wazuh_actions_api,
    executive_report as executive_report_api, maldet as maldet_api,
    anti_persistence as anti_persistence_api, users as users_api,
    agentic_api, aisoc_extensions_api
)
from .services.telegram import notify_host_down
from .services.auth import seed_default_users, get_current_user_optional, verify_session_token
from .services.agentic_defense import seed_initial_agentic_data, run_autonomous_defense_cycle

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("crowdsec_monitor")

BASE_DIR = Path(__file__).resolve().parent.parent

# --- Real-Time WebSocket Event Broadcaster ---
class ConnectionManager:
    def __init__(self):
        self.active_connections: list = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(f"WebSocket client connected. Total clients: {len(self.active_connections)}")

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger.info(f"WebSocket client disconnected. Total clients: {len(self.active_connections)}")

    async def broadcast(self, message: dict):
        dead_connections = []
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception:
                dead_connections.append(connection)
        for dc in dead_connections:
            if dc in self.active_connections:
                self.active_connections.remove(dc)

ws_manager = ConnectionManager()

# --- Background Task: Check Host Liveness ---
async def host_liveness_worker():
    logger.info("Host liveness background monitor started.")
    while True:
        try:
            await asyncio.sleep(15)
            async with AsyncSessionLocal() as db:
                now = datetime.datetime.utcnow()
                stmt = select(Host).where(Host.status != "offline")
                res = await db.execute(stmt)
                hosts = res.scalars().all()

                for h in hosts:
                    if h.last_heartbeat:
                        elapsed = (now - h.last_heartbeat).total_seconds()
                        if elapsed > settings.HEARTBEAT_TIMEOUT_SECONDS:
                            logger.warning(f"Host {h.hostname} is offline (last seen {int(elapsed)}s ago)")
                            h.status = "offline"
                            await db.commit()
                            await notify_host_down(h.hostname, h.ip_address, int(elapsed))
                            await ws_manager.broadcast({
                                "type": "host_status",
                                "hostname": h.hostname,
                                "status": "offline"
                            })
                        elif elapsed > settings.DEGRADED_THRESHOLD_SECONDS and h.status != "degraded":
                            h.status = "degraded"
                            await db.commit()
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error(f"Error in host_liveness_worker: {e}")

# --- Background Task: Agentic Autonomous Defense Loop ---
async def agentic_defense_worker():
    logger.info("Aegis Agentic Autonomous Defense loop started.")
    await asyncio.sleep(8)
    while True:
        try:
            await asyncio.sleep(25)
            async with AsyncSessionLocal() as db:
                cycle_res = await run_autonomous_defense_cycle(db)
                if cycle_res and cycle_res.get("auto_remediated_count", 0) > 0:
                    await ws_manager.broadcast({
                        "type": "autonomous_remediation",
                        "data": cycle_res,
                        "timestamp": datetime.datetime.utcnow().isoformat()
                    })
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error(f"Error in agentic_defense_worker: {e}")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    logger.info("Initializing Aegis Cybersecurity & Central SOC Server...")
    await init_db()
    async with AsyncSessionLocal() as db:
        await seed_default_users(db)
        await seed_initial_agentic_data(db)
    task1 = asyncio.create_task(host_liveness_worker())
    task2 = asyncio.create_task(agentic_defense_worker())
    yield
    # Shutdown
    task1.cancel()
    task2.cancel()
    logger.info("Aegis Cybersecurity & Central SOC Server shutdown.")

app = FastAPI(
    title=settings.APP_NAME,
    description="Centralized Web Monitoring & Execution Dashboard for CrowdSec Multi-Host",
    version="1.0.0",
    lifespan=lifespan
)

# --- Authentication Guard Middleware ---
@app.middleware("http")
async def auth_guard_middleware(request: Request, call_next):
    path = request.url.path

    # Public whitelist paths
    public_prefixes = [
        "/login",
        "/logout",
        "/static",
        "/api/v1/auth",
        "/api/v1/agent",
        "/api/v1/network/topology",
        "/embed",
        "/wallboard",
        "/ws",
        "/install-agent.sh",
        "/metrics",
        "/docs",
        "/openapi.json"
    ]

    # Allow exact or prefix match for public routes
    if any(path.startswith(p) for p in public_prefixes):
        response = await call_next(request)
        if path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-cache, must-revalidate"
        return response

    # Allow read-only telemetry for NOC Wallboard TV displays, MCP tool discovery, MikroTik, analytics, and maldet status
    if request.method == "GET" and (
        path.startswith("/api/v1/overview") or 
        path.startswith("/api/v1/decisions") or 
        path == "/api/v1/mcp/tools" or 
        path.startswith("/api/v1/mikrotik/") or
        path.startswith("/api/v1/analytics") or
        path.startswith("/api/v1/maldet/hosts") or
        path.startswith("/api/v1/agentic/") or
        path.startswith("/api/v1/hunting/") or
        path.startswith("/api/v1/cases") or
        path.startswith("/api/v1/entities/") or
        path.startswith("/api/v1/detection-rules") or
        path.startswith("/api/v1/crowdsec/whitelists")
    ):
        return await call_next(request)

    # Check session cookie or bearer token
    token = request.cookies.get("noc_session_token")
    if not token:
        auth_hdr = request.headers.get("Authorization", "")
        if auth_hdr.startswith("Bearer "):
            token = auth_hdr[7:].strip()

    data = verify_session_token(token) if token else None

    if not data or "uid" not in data:
        # Not authenticated:
        if path.startswith("/api/"):
            return JSONResponse(
                status_code=401,
                content={"status": "error", "message": "Autentikasi diperlukan. Silakan login terlebih dahulu."}
            )
        # For browser page views, redirect to /login
        return RedirectResponse(url="/login", status_code=303)

    # Role enforcement for 'viewer' (Monitoring only)
    user_role = data.get("role")
    if not user_role:
        async with AsyncSessionLocal() as db_session:
            u_stmt = select(User.role).where(User.id == data["uid"])
            u_role_res = await db_session.execute(u_stmt)
            user_role = u_role_res.scalar() or "viewer"

    if user_role != "admin":
        # Viewer cannot access admin-only pages (User Manager, Settings)
        if path.startswith("/users") or path.startswith("/settings"):
            return RedirectResponse(url="/?error=viewer_restricted", status_code=303)

        # Viewer cannot perform actions, setting updates, or mutations
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            viewer_allowed_prefixes = (
                "/login",
                "/logout",
                "/api/v1/auth/login",
                "/api/v1/auth/logout",
                "/api/v1/troubleshoot/lookup",
                "/api/v1/ai/chat",
                "/api/v1/ai/investigate",
            )
            if not any(path.startswith(p) for p in viewer_allowed_prefixes):
                return JSONResponse(
                    status_code=403,
                    content={
                        "status": "error",
                        "message": "Akses ditolak: Akun Anda memiliki peran 'viewer' (hanya monitoring) dan tidak diizinkan melakukan tindakan atau perubahan konfigurasi."
                    }
                )

    # Authenticated user, proceed
    response = await call_next(request)
    if request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache, must-revalidate"
    return response

# Mount Static Files & Templates
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

# Include API Routers
app.include_router(agent.router)
app.include_router(dashboard.router)
app.include_router(settings_api.router)
app.include_router(wazuh.router)
app.include_router(ai_investigator_api.router)
app.include_router(auth_api.router)
app.include_router(topology_api.router)
app.include_router(mcp_gateway_api.router)
app.include_router(mikrotik_api.router)
app.include_router(unifi_api.router)
app.include_router(waf_api.router)
app.include_router(troubleshoot_api.router)
app.include_router(wazuh_actions_api.router)
app.include_router(executive_report_api.router)
app.include_router(maldet_api.router)
app.include_router(anti_persistence_api.router)
app.include_router(users_api.router)
app.include_router(agentic_api.router)
app.include_router(aisoc_extensions_api.router)

# Serve the 1-Line Agent Installer Script
@app.get("/install-agent.sh", response_class=PlainTextResponse)
async def get_installer_script(request: Request):
    script_path = BASE_DIR / "public" / "install-agent.sh"
    if script_path.exists():
        content = script_path.read_text()
        base_url = str(request.base_url).rstrip("/")
        # Replace default host placeholders if needed
        return content.replace("{{DASHBOARD_URL}}", base_url)
    return "#!/bin/bash\necho 'Installer script not found.'\nexit 1\n"

# Serve Prometheus Exporter Metrics
@app.get("/metrics", response_class=PlainTextResponse)
async def get_prometheus_metrics():
    async with AsyncSessionLocal() as db:
        hosts_res = await db.execute(select(Host))
        hosts = hosts_res.scalars().all()
        total_hosts = len(hosts)
        online_hosts = sum(1 for h in hosts if h.status == "online")
        offline_hosts = sum(1 for h in hosts if h.status == "offline")

        dec_count = (await db.execute(select(func.count(Decision.id)).where(Decision.is_active == True))).scalar() or 0
        bnc_count = (await db.execute(select(func.count(Bouncer.id)).where(Bouncer.status == "healthy"))).scalar() or 0

    lines = [
        "# HELP crowdsec_hosts_total Total monitored hosts",
        "# TYPE crowdsec_hosts_total gauge",
        f"crowdsec_hosts_total {total_hosts}",
        "# HELP crowdsec_hosts_online Online monitored hosts",
        "# TYPE crowdsec_hosts_online gauge",
        f"crowdsec_hosts_online {online_hosts}",
        "# HELP crowdsec_hosts_offline Offline monitored hosts",
        "# TYPE crowdsec_hosts_offline gauge",
        f"crowdsec_hosts_offline {offline_hosts}",
        "# HELP crowdsec_active_decisions_total Total active bans across all hosts",
        "# TYPE crowdsec_active_decisions_total gauge",
        f"crowdsec_active_decisions_total {dec_count}",
        "# HELP crowdsec_healthy_bouncers_total Healthy bouncers count",
        "# TYPE crowdsec_healthy_bouncers_total gauge",
        f"crowdsec_healthy_bouncers_total {bnc_count}"
    ]
    return "\n".join(lines) + "\n"

# --- Web UI Frontend Pages ---

@app.get("/login", response_class=HTMLResponse)
async def page_login(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    if user:
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(request=request, name="login.html", context={"active_page": "login"})

@app.get("/logout")
async def page_logout():
    resp = RedirectResponse(url="/login", status_code=303)
    resp.delete_cookie(key="noc_session_token", path="/")
    return resp

@app.get("/", response_class=HTMLResponse)
async def page_overview(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    return templates.TemplateResponse(request=request, name="index.html", context={"active_page": "overview", "current_user": user})

@app.get("/statistics", response_class=HTMLResponse)
async def page_statistics(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    return templates.TemplateResponse(request=request, name="statistics.html", context={"active_page": "statistics", "current_user": user})

@app.get("/hosts", response_class=HTMLResponse)
async def page_hosts(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    return templates.TemplateResponse(request=request, name="hosts.html", context={"active_page": "hosts", "current_user": user})

@app.get("/decisions", response_class=HTMLResponse)
async def page_decisions(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    return templates.TemplateResponse(request=request, name="decisions.html", context={"active_page": "decisions", "current_user": user})

@app.get("/bouncers", response_class=HTMLResponse)
async def page_bouncers(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    return templates.TemplateResponse(request=request, name="bouncers.html", context={"active_page": "bouncers", "current_user": user})

@app.get("/tasks", response_class=HTMLResponse)
async def page_tasks(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    stmt = select(Host).order_by(Host.hostname.asc())
    res = await db.execute(stmt)
    hosts = res.scalars().all()
    return templates.TemplateResponse(request=request, name="tasks.html", context={"active_page": "tasks", "current_user": user, "hosts": hosts})

@app.get("/attacks", response_class=HTMLResponse)
async def page_attacks(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    return templates.TemplateResponse(request=request, name="attacks.html", context={"active_page": "attacks", "current_user": user})

@app.get("/collections", response_class=HTMLResponse)
async def page_collections(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    return templates.TemplateResponse(request=request, name="collections.html", context={"active_page": "collections", "current_user": user})

@app.get("/settings", response_class=HTMLResponse)
async def page_settings(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    if not user or user.role != "admin":
        return RedirectResponse(url="/?error=admin_only", status_code=303)
    return templates.TemplateResponse(request=request, name="settings.html", context={"active_page": "settings", "current_user": user})

@app.get("/users", response_class=HTMLResponse)
async def page_users(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    if not user or user.role != "admin":
        return RedirectResponse(url="/?error=admin_only", status_code=303)
    return templates.TemplateResponse(request=request, name="users.html", context={"active_page": "users", "current_user": user})

@app.get("/wazuh", response_class=HTMLResponse)
async def page_wazuh(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    h_stmt = select(Host).order_by(Host.hostname.asc())
    h_res = await db.execute(h_stmt)
    hosts = h_res.scalars().all()
    return templates.TemplateResponse(request=request, name="wazuh.html", context={"active_page": "wazuh", "current_user": user, "hosts": hosts})

@app.get("/topology", response_class=HTMLResponse)
async def page_topology(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    return templates.TemplateResponse(request=request, name="topology.html", context={"active_page": "topology", "current_user": user})

@app.get("/threat-map", response_class=HTMLResponse)
async def page_threat_map(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    return templates.TemplateResponse(request=request, name="threat_map.html", context={"active_page": "threat_map", "current_user": user})

@app.get("/embed/topology", response_class=HTMLResponse)
async def page_topology_embed(request: Request):
    """
    Public standalone embeddable page for embedding inside <iframe> on external websites
    or displaying directly on NOC TV wallboards without navigation chrome.
    """
    response = templates.TemplateResponse(
        request=request, 
        name="topology_embed.html", 
        context={"request": request}
    )
    # Enable embedding across origins
    response.headers["Content-Security-Policy"] = "frame-ancestors *"
    if "x-frame-options" in response.headers:
        del response.headers["x-frame-options"]
    return response

@app.get("/mikrotik", response_class=HTMLResponse)
async def page_mikrotik(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    return templates.TemplateResponse(request=request, name="mikrotik.html", context={"active_page": "mikrotik", "current_user": user})

@app.get("/unifi", response_class=HTMLResponse)
async def page_unifi(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    return templates.TemplateResponse(request=request, name="unifi.html", context={"active_page": "unifi", "current_user": user})

@app.get("/waf", response_class=HTMLResponse)
async def page_waf(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    return templates.TemplateResponse(request=request, name="waf.html", context={"active_page": "waf", "current_user": user})

@app.get("/wallboard", response_class=HTMLResponse)
async def page_wallboard(request: Request):
    """NOC TV Wallboard / SOC Fullscreen mode."""
    return templates.TemplateResponse(request=request, name="wallboard.html", context={"active_page": "wallboard"})

@app.get("/wallboard/tv", response_class=HTMLResponse)
async def page_wallboard_tv(request: Request):
    """NOC 4K/1080p TV Wallboard Fullscreen mode with live telemetry."""
    return templates.TemplateResponse(request=request, name="wallboard.html", context={"active_page": "wallboard_tv"})

@app.websocket("/ws/live-events")
async def websocket_live_events(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)

@app.get("/executive-report", response_class=HTMLResponse)
async def page_executive_report(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    return templates.TemplateResponse(request=request, name="executive_report.html", context={"active_page": "executive_report", "current_user": user})

@app.get("/maldet", response_class=HTMLResponse)
async def page_maldet(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    h_stmt = select(Host).order_by(Host.hostname.asc())
    h_res = await db.execute(h_stmt)
    hosts = h_res.scalars().all()
    return templates.TemplateResponse(
        request=request,
        name="maldet.html",
        context={"active_page": "maldet", "current_user": user, "hosts": hosts}
    )

@app.get("/anti-persistence", response_class=HTMLResponse)
async def page_anti_persistence(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    h_stmt = select(Host).order_by(Host.hostname.asc())
    h_res = await db.execute(h_stmt)
    hosts = h_res.scalars().all()
    return templates.TemplateResponse(
        request=request,
        name="anti_persistence.html",
        context={"active_page": "anti_persistence", "current_user": user, "hosts": hosts}
    )

@app.get("/threat-hunting", response_class=HTMLResponse)
async def page_threat_hunting(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    h_stmt = select(Host).order_by(Host.hostname.asc())
    h_res = await db.execute(h_stmt)
    hosts = h_res.scalars().all()
    return templates.TemplateResponse(
        request=request,
        name="threat_hunting.html",
        context={"active_page": "threat_hunting", "current_user": user, "hosts": hosts}
    )

@app.get("/cases", response_class=HTMLResponse)
async def page_cases(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    h_stmt = select(Host).order_by(Host.hostname.asc())
    hosts = (await db.execute(h_stmt)).scalars().all()
    return templates.TemplateResponse(
        request=request,
        name="cases.html",
        context={"active_page": "cases", "current_user": user, "hosts": hosts}
    )

@app.get("/entities", response_class=HTMLResponse)
async def page_entities(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    h_stmt = select(Host).order_by(Host.hostname.asc())
    hosts = (await db.execute(h_stmt)).scalars().all()
    return templates.TemplateResponse(
        request=request,
        name="entities.html",
        context={"active_page": "entities", "current_user": user, "hosts": hosts}
    )

@app.get("/detection-rules", response_class=HTMLResponse)
async def page_detection_rules(request: Request, db: AsyncSession = Depends(get_db)):
    user = await get_current_user_optional(request, db)
    h_stmt = select(Host).order_by(Host.hostname.asc())
    hosts = (await db.execute(h_stmt)).scalars().all()
    return templates.TemplateResponse(
        request=request,
        name="detection_rules.html",
        context={"active_page": "detection_rules", "current_user": user, "hosts": hosts}
    )


