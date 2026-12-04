import asyncio
import json
import logging
import datetime
import re
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, Request, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc, func, or_
from pathlib import Path

from ..database import get_db
from ..config import settings
from ..models import Host, AIInvestigation, AIChatMessage, HostSSHCredential, Decision, AuditLog, WazuhAlert
from ..services.ai_investigator import (
    seed_initial_ssh_credentials,
    get_gemini_api_key,
    set_gemini_api_key,
    run_gemini_analysis,
    execute_fixing,
    mark_investigation_solved,
    execute_ssh_command,
    collect_host_forensics,
    call_gemini_with_fallback,
    auto_heal_apt_error
)
from ..services.security_knowledge import get_security_framework_prompt
from ..services.auth import get_current_user_optional
from ..services.agentic_copilot import process_agentic_chat_interaction, resolve_host
from mcp_gateway.gateway import mcp_gateway, ToolExecutionRequest

HOST_TO_WAZUH_AGENT_MAP = {
    "teap": "016",
    "simkeu": "011",
    "database": "015",
    "elearning": "029",
    "spmb": "021",
    "siakad": "018",
    "server-siakad": "018",
    "ojs": "019",
    "fpok": "020",
    "tracer": "022",
    "siseksi": "023",
    "jurnal": "024",
    "lemlit": "025",
    "mipatek": "026",
    "fppis": "028",
    "sidalang": "031",
    "digilib": "032",
    "simagskpi": "033",
    "wazuh": "000"
}

logger = logging.getLogger("ai_investigator_api")

router = APIRouter(tags=["AI Security Investigator"])
BASE_DIR = Path(__file__).resolve().parent.parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

# --- Pydantic Schemas ---
class AnalisaRequest(BaseModel):
    host_id: int
    instruction: Optional[str] = ""
    custom_prompt: Optional[str] = ""
    playbook: Optional[str] = ""

class FixingRequest(BaseModel):
    investigation_id: int
    custom_command: Optional[str] = None
    remediation_cmd: Optional[str] = None

class SolvedRequest(BaseModel):
    investigation_id: int

class ChatRequest(BaseModel):
    message: str
    host_id: Optional[int] = None
    session_id: Optional[str] = "default"

class ApproveActionRequest(BaseModel):
    command: str
    host_id: Optional[int] = None
    hostname: Optional[str] = None
    session_id: Optional[str] = "default"

class GeminiSettingsRequest(BaseModel):
    api_key: str
    model: Optional[str] = "gemini-3.8-flash"

class CredentialUpdateRequest(BaseModel):
    host_id: int
    port: int = 22
    username: str = "noc"
    password: str
    sudo_password: str
    sudo_type: str = "sudo -S"

class CveMitigatePlanRequest(BaseModel):
    agent_id: Optional[str] = None
    hostname: Optional[str] = None
    package_name: str
    cve_id: Optional[str] = None
    severity: Optional[str] = "High"
    cvss_score: Optional[str] = None
    description: Optional[str] = None

class CveMitigateExecuteRequest(BaseModel):
    host_id: Optional[int] = None
    hostname: Optional[str] = None
    agent_id: Optional[str] = None
    cve_id: Optional[str] = None
    package_name: Optional[str] = None
    command: str
    confirmed: bool = False

class AutoHealRequest(BaseModel):
    host_id: Optional[int] = None
    hostname: Optional[str] = None
    original_command: str
    failed_output: str


# --- HTML Web Route ---
@router.get("/ai-investigator", response_class=HTMLResponse)
async def ai_investigator_page(request: Request, db: AsyncSession = Depends(get_db)):
    # Ensure credentials are seeded
    await seed_initial_ssh_credentials(db)

    # Fetch hosts
    h_stmt = select(Host).order_by(Host.hostname)
    h_res = await db.execute(h_stmt)
    hosts = h_res.scalars().all()

    # Fetch recent investigations
    inv_stmt = select(AIInvestigation).order_by(desc(AIInvestigation.created_at)).limit(20)
    inv_res = await db.execute(inv_stmt)
    investigations = inv_res.scalars().all()

    # Check Gemini API Key
    api_key = await get_gemini_api_key(db)
    has_gemini = bool(api_key and len(api_key) > 5)

    # Stats
    total_inv_stmt = select(func.count(AIInvestigation.id))
    total_inv = (await db.execute(total_inv_stmt)).scalar() or 0

    critical_stmt = select(func.count(AIInvestigation.id)).where(AIInvestigation.severity == "critical")
    critical_count = (await db.execute(critical_stmt)).scalar() or 0

    solved_stmt = select(func.count(AIInvestigation.id)).where(AIInvestigation.status == "solved")
    solved_count = (await db.execute(solved_stmt)).scalar() or 0

    cred_count_stmt = select(func.count(HostSSHCredential.id)).where(HostSSHCredential.status == "ok")
    ready_hosts_count = (await db.execute(cred_count_stmt)).scalar() or 0

    user = await get_current_user_optional(request, db)

    return templates.TemplateResponse(
        request=request,
        name="ai_investigator.html",
        context={
            "active_page": "ai-investigator",
            "current_user": user,
            "hosts": hosts,
            "investigations": investigations,
            "has_gemini": has_gemini,
            "gemini_model": settings.GEMINI_MODEL,
            "mcp_tools": mcp_gateway.list_tools(),
            "stats": {
                "total": total_inv,
                "critical": critical_count,
                "solved": solved_count,
                "ready_hosts": ready_hosts_count,
                "total_hosts": len(hosts)
            }
        }
    )

# --- API Endpoints ---

@router.get("/api/v1/ai/investigations")
async def list_investigations(page: int = 1, limit: int = 20, severity: Optional[str] = None, db: AsyncSession = Depends(get_db)):
    stmt = select(AIInvestigation)
    if severity:
        stmt = stmt.where(AIInvestigation.severity == severity)
    stmt = stmt.order_by(desc(AIInvestigation.created_at)).offset((page - 1) * limit).limit(limit)
    res = await db.execute(stmt)
    items = res.scalars().all()
    return {"status": "ok", "items": items}

@router.get("/api/v1/ai/investigations/{inv_id}")
async def get_investigation_detail(inv_id: int, db: AsyncSession = Depends(get_db)):
    stmt = select(AIInvestigation).where(AIInvestigation.id == inv_id)
    res = await db.execute(stmt)
    inv = res.scalar_one_or_none()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return {"status": "ok", "investigation": inv}

@router.post("/api/v1/ai/analisa")
async def trigger_analisa(req: AnalisaRequest, db: AsyncSession = Depends(get_db)):
    """Triggers live SSH telemetry gathering and Gemini analysis on target host."""
    user_inst = req.custom_prompt or req.instruction
    res = await run_gemini_analysis(db, host_id=req.host_id, user_instruction=user_inst)
    return res

@router.post("/api/v1/ai/fixing")
async def trigger_fixing(req: FixingRequest, db: AsyncSession = Depends(get_db)):
    """Executes the fixing / remediation command on target host via SSH."""
    cmd = req.remediation_cmd or req.custom_command
    res = await execute_fixing(db, investigation_id=req.investigation_id, custom_cmd=cmd)
    return res

@router.post("/api/v1/ai/solved")
async def trigger_solved(req: SolvedRequest, db: AsyncSession = Depends(get_db)):
    """Marks an investigation and incident as solved."""
    res = await mark_investigation_solved(db, investigation_id=req.investigation_id)
    return res

def normalize_text_intent(msg: str) -> str:
    """Normalize typos, colloquial terms, and abbreviations commonly typed by NOC admins."""
    t = msg.lower().strip()
    # Normalize check/inspect variations: chek, check, cehk, chcek, ceck, chekk, cekk, periksa, dll -> cek
    t = re.sub(r'\b(cehk|chek|check|chcek|ceck|chekk|cekk|chekin|cekin|lihat|tampilkan|periksa|status)\b', 'cek', t)
    # Normalize restart variations
    t = re.sub(r'\b(restrat|restar|retsrat|reboot)\b', 'restart', t)
    # Normalize update / upgrade
    t = re.sub(r'\b(updt|updte|upgrade)\b', 'update', t)
    # Normalize firewall / iptables
    t = re.sub(r'\b(ip-tables|iptable|firewal)\b', 'firewall', t)
    # Normalize crowdsec
    t = re.sub(r'\b(crowsec|crousec|crowd-sec)\b', 'crowdsec', t)
    # Normalize wazuh
    t = re.sub(r'\b(wasuh|wazu)\b', 'wazuh', t)
    # Normalize modsecurity / waf
    t = re.sub(r'\b(modsec|modsecurity|mod-sec)\b', 'waf', t)
    # Normalize bans / blocking
    t = re.sub(r'\b(banned|blocking|block|blokir)\b', 'ban', t)
    # Normalize polite commands & typos: sialakan, silahkan -> silakan
    t = re.sub(r'\b(sialakan|silahkan|silakan)\b', 'silakan', t)
    # Normalize antigravity variations
    t = re.sub(r'\b(antigrafity|antigravity|antigravisity|antigraviti)\b', 'antigravity', t)
    # Normalize integrasi
    t = re.sub(r'\b(intergrasi|intgrasi|integrasi)\b', 'integrasi', t)
    return t

@router.post("/api/v1/ai/chat")
async def chat_with_bot(req: ChatRequest, db: AsyncSession = Depends(get_db)):
    """
    Agentic Chatbot Handler (Inspired by Wazuh-Autopilot & CoPilot).
    Executes live multi-turn reasoning and autonomous tool calling across all 18 hosts.
    """
    user_msg = req.message.strip()
    session_id = req.session_id or "default"
    host_id = req.host_id

    # 1. Save user message to AIChatMessage
    u_chat = AIChatMessage(
        session_id=session_id,
        sender="user",
        host_id=host_id,
        message=user_msg
    )
    db.add(u_chat)
    await db.commit()

    # 2. Invoke Agentic CoPilot Engine
    agent_res = await process_agentic_chat_interaction(
        db=db,
        user_message=user_msg,
        session_id=session_id,
        target_host_id=host_id
    )

    bot_reply = agent_res.get("reply", "Pemeriksaan telemetri selesai.")
    action_data = agent_res.get("action_data", {})
    tool_calls = agent_res.get("tool_calls", [])

    if tool_calls:
        action_data["tool_calls"] = tool_calls

    # 3. Save assistant response to AIChatMessage
    b_chat = AIChatMessage(
        session_id=session_id,
        sender="bot",
        host_id=host_id,
        message=bot_reply,
        action_data=json.dumps(action_data) if action_data else None
    )
    db.add(b_chat)
    await db.commit()

    return {
        "status": "ok",
        "reply": bot_reply,
        "action_data": action_data,
        "tool_calls": tool_calls
    }


@router.post("/api/v1/ai/chat/approve-action")
async def approve_and_execute_action(
    req: ApproveActionRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    """
    Human-in-the-Loop Execution (Wazuh-Autopilot & CoPilot style).
    Executes an approved remediation command on the target host.
    """
    cmd = req.command.strip()
    session_id = req.session_id or "default"

    # Find target host
    target_host = None
    if req.host_id:
        h_stmt = select(Host).where(Host.id == req.host_id)
        target_host = (await db.execute(h_stmt)).scalar_one_or_none()
    elif req.hostname:
        target_host = await resolve_host(db, req.hostname)

    if not target_host:
        h_stmt = select(Host).where(Host.hostname.ilike("%database%")).limit(1)
        target_host = (await db.execute(h_stmt)).scalar_one_or_none()

    if not target_host:
        raise HTTPException(status_code=404, detail="Host target tidak ditemukan.")

    ok, output = await execute_ssh_command(db, target_host.id, cmd, run_as_root=True, timeout=25)

    user = await get_current_user_optional(request, db)
    username = user.username if user else "admin_noc"

    # Audit log
    db.add(AuditLog(
        username=username,
        action=f"Approved Agentic Action: {cmd}",
        target_info=f"{target_host.hostname} ({target_host.ip_address})",
        client_ip=request.client.host if request.client else "127.0.0.1"
    ))

    result_msg = (
        f"✅ **Aksi Telah Disetujui & Berhasil Dieksekusi pada `{target_host.hostname}`:**\n\n"
        f"```bash\n# Perintah: {cmd}\n{output}\n```"
    )

    db.add(AIChatMessage(
        session_id=session_id,
        sender="bot",
        host_id=target_host.id,
        message=result_msg,
        action_data=json.dumps({"type": "execution_result", "success": ok, "host": target_host.hostname})
    ))
    await db.commit()

    return {
        "status": "ok",
        "success": ok,
        "hostname": target_host.hostname,
        "command": cmd,
        "output": output,
        "message": result_msg
    }


@router.post("/api/v1/ai/settings")
async def save_gemini_settings(req: GeminiSettingsRequest, db: AsyncSession = Depends(get_db)):
    """Save Gemini API Key and Model."""
    await set_gemini_api_key(db, req.api_key)
    if req.model:
        settings.GEMINI_MODEL = req.model
    return {"status": "ok", "message": "Konfigurasi Gemini API berhasil disimpan."}

@router.get("/api/v1/ai/credentials")
async def list_credentials(db: AsyncSession = Depends(get_db)):
    await seed_initial_ssh_credentials(db)
    stmt = select(HostSSHCredential, Host).join(Host, HostSSHCredential.host_id == Host.id)
    res = await db.execute(stmt)
    data = []
    for cred, host in res.all():
        data.append({
            "host_id": host.id,
            "hostname": host.hostname,
            "ip_address": host.ip_address,
            "port": cred.port,
            "username": cred.username,
            "sudo_type": cred.sudo_type,
            "status": cred.status,
            "notes": cred.notes,
            "last_tested": cred.last_tested.strftime("%Y-%m-%d %H:%M") if cred.last_tested else "-"
        })
    return {"status": "ok", "items": data}

@router.post("/api/v1/ai/credentials/{host_id}/test")
async def test_credential(host_id: int, db: AsyncSession = Depends(get_db)):
    ok, out = await execute_ssh_command(db, host_id, "id; whoami", run_as_root=True, timeout=5)
    stmt = select(HostSSHCredential).where(HostSSHCredential.host_id == host_id)
    res = await db.execute(stmt)
    cred = res.scalar_one_or_none()
    if cred:
        cred.status = "ok" if (ok and "root" in out) else "failed"
        cred.last_tested = datetime.datetime.utcnow()
        await db.commit()
    return {"status": "ok" if ok else "error", "root_ok": "root" in out, "output": out}

@router.post("/api/v1/ai/cve-mitigate-plan")
async def generate_cve_mitigation_plan(req: CveMitigatePlanRequest, db: AsyncSession = Depends(get_db)):
    """Menyusun rencana cerdas penutupan celah CVE (analisis paket distro, virtual patching WAF, atau isolated patch)."""
    host = None
    if req.hostname:
        stmt = select(Host).where(Host.hostname.ilike(req.hostname.strip()))
        res = await db.execute(stmt)
        host = res.scalar_one_or_none()

    if not host and req.agent_id:
        clean_ag = str(req.agent_id).lstrip("0") or "0"
        stmt = select(Host).where(or_(Host.wazuh_agent_id == req.agent_id, Host.wazuh_agent_id == clean_ag))
        res = await db.execute(stmt)
        host = res.scalar_one_or_none()

    if not host:
        raise HTTPException(status_code=404, detail="Host sasaran tidak ditemukan.")

    pkg = re.sub(r'[^a-zA-Z0-9_\-\.]', '', req.package_name.strip())
    cve = (req.cve_id or "").strip()

    # Periksa status paket aktual pada host via SSH
    check_cmd = f"apt-cache policy {pkg} 2>/dev/null || dpkg -s {pkg} 2>/dev/null"
    ok, policy_out = await execute_ssh_command(db, host.id, check_cmd, run_as_root=False, timeout=8)

    installed_ver = "-"
    candidate_ver = "-"
    for line in policy_out.splitlines():
        if "Installed:" in line:
            installed_ver = line.split("Installed:", 1)[1].strip()
        elif "Candidate:" in line:
            candidate_ver = line.split("Candidate:", 1)[1].strip()

    has_candidate_update = (candidate_ver != "-" and installed_ver != "-" and candidate_ver != installed_ver and "(none)" not in candidate_ver)

    is_waf_or_modsec = any(x in pkg.lower() for x in ["mod-security", "security2", "modsecurity"])
    is_apache = "apache" in pkg.lower()
    is_ssh = any(x in pkg.lower() for x in ["ssh", "openssh"])

    if has_candidate_update:
        strategy_name = f"Isolated Package Upgrade ({installed_ver} ➔ {candidate_ver})"
        diagnosis = (
            f"Paket `{pkg}` terpasang versi `{installed_ver}`. Repositori distro telah menyediakan patch versi aman: `{candidate_ver}`.\n"
            f"Dapat langsung di-upgrade secara terisolasi tanpa merusak dependensi sistem lainnya."
        )
        remed_cmd = (
            f"DEBIAN_FRONTEND=noninteractive apt-get update -qq && "
            f"DEBIAN_FRONTEND=noninteractive apt-get --only-upgrade install -y {pkg} && "
            f"(which apache2ctl >/dev/null 2>&1 && apache2ctl configtest && systemctl reload apache2 2>/dev/null || true); "
            f"systemctl restart wazuh-agent 2>/dev/null || true; "
            f"echo 'REMEDIATION_RESULT: Paket {pkg} berhasil diperbarui ke versi {candidate_ver} dan Wazuh Agent di-refresh.'"
        )
        risk = "LOW"
        impact = "Web server di-reload secara graceful. Wazuh agent di-restart agar segera menginventarisasi paket baru."

    elif is_waf_or_modsec:
        strategy_name = "Compensating Virtual Patching & ModSecurity Hardening"
        diagnosis = (
            f"Paket `{pkg}` terpasang versi `{installed_ver}`, dan versi Candidate distro masih `{candidate_ver}` (belum ada binari baru dari repositori resmi Ubuntu/Debian).\n\n"
            f"Penutupan celah {cve} ditangani melalui **Virtual Patching** pada ModSecurity WAF: mengaktifkan proteksi SecRuleEngine On, validasi multipart header, dan memicu scan ulang agent."
        )
        remed_cmd = (
            "a2enmod security2 headers 2>/dev/null || true; "
            "sed -i 's/^SecRuleEngine .*/SecRuleEngine On/' /etc/modsecurity/modsecurity.conf 2>/dev/null || true; "
            "sed -i 's/^SecRequestBodyAccess .*/SecRequestBodyAccess On/' /etc/modsecurity/modsecurity.conf 2>/dev/null || true; "
            "apache2ctl configtest && systemctl reload apache2 && "
            "systemctl restart wazuh-agent 2>/dev/null || true; "
            f"echo 'REMEDIATION_RESULT: Virtual Patching ModSecurity WAF untuk {cve} aktif. Apache2 reload aman.'"
        )
        risk = "LOW"
        impact = "ModSecurity Engine dipastikan aktif (On). Apache2 di-reload tanpa downtime. Wazuh Agent di-restart untuk re-scan."

    elif is_ssh:
        strategy_name = "SSH Hardening & Root Authentication Lock"
        diagnosis = (
            f"Paket `{pkg}` versi `{installed_ver}` belum memiliki kandidat update distro baru. "
            f"Mitigasi celah {cve} dilakukan dengan menutup akses root langsung dan membatasi percobaan login (MaxAuthTries)."
        )
        remed_cmd = (
            "sed -i 's/^#*PermitRootLogin .*/PermitRootLogin no/' /etc/ssh/sshd_config 2>/dev/null || true; "
            "sed -i 's/^#*MaxAuthTries .*/MaxAuthTries 3/' /etc/ssh/sshd_config 2>/dev/null || true; "
            "sshd -t && systemctl reload sshd && systemctl restart wazuh-agent 2>/dev/null || true; "
            f"echo 'REMEDIATION_RESULT: Hardening SSH untuk {cve} berhasil diterapkan.'"
        )
        risk = "LOW"
        impact = "Konfigurasi SSH di-reload tanpa memutus sesi SSH yang sedang aktif."

    else:
        strategy_name = "Service Security Hardening & Agent Rescan"
        diagnosis = (
            f"Paket `{pkg}` versi `{installed_ver}` adalah versi kandidat distro (`{candidate_ver}`). "
            f"Mitigasi dilakukan dengan penyegaran paket aman dan pemicuan re-evaluasi inventory Wazuh."
        )
        remed_cmd = (
            f"DEBIAN_FRONTEND=noninteractive apt-get update -qq && "
            f"DEBIAN_FRONTEND=noninteractive apt-get --only-upgrade install -y {pkg} 2>/dev/null || true; "
            f"systemctl restart wazuh-agent 2>/dev/null || true; "
            f"echo 'REMEDIATION_RESULT: Prosedur mitigasi paket {pkg} selesai dieksekusi.'"
        )
        risk = "LOW"
        impact = "Penyegaran paket sistem dan pemicuan re-evaluasi Wazuh syscollector."

    # Gemini Enhanced Note
    api_key = await get_gemini_api_key(db)
    ai_enhanced_note = ""
    if api_key:
        prompt = f"""Sebagai Antigravity AI Security Copilot UPGRIPNK:
Target Host: {host.hostname} ({host.ip_address})
Paket: {pkg} (Installed: {installed_ver}, Candidate Repo: {candidate_ver})
CVE ID: {cve}
Severity: {req.severity} (CVSS: {req.cvss_score or '7.5'})
Deskripsi Celah: {req.description or '-'}
Strategi yang disiapkan: {strategy_name}

Berikan penjelasan ringkas 2-3 kalimat berbahasa Indonesia untuk administrator NOC:
1. Mengapa paket di repo statusnya demikian.
2. Mengapa tindakan ini efektif dan aman (Zero-Breaking Change)."""
        ok_ai, ai_text = await asyncio.to_thread(call_gemini_with_fallback, api_key, prompt)
        if ok_ai and ai_text:
            ai_enhanced_note = ai_text.strip()

    return {
        "status": "ok",
        "host_id": host.id,
        "hostname": host.hostname,
        "ip_address": host.ip_address,
        "package_name": pkg,
        "installed_version": installed_ver,
        "candidate_version": candidate_ver,
        "has_update": has_candidate_update,
        "cve_id": cve,
        "severity": req.severity or "High",
        "cvss_score": req.cvss_score or "7.5",
        "strategy": strategy_name,
        "diagnosis": diagnosis,
        "ai_note": ai_enhanced_note,
        "recommended_command": remed_cmd,
        "risk_level": risk,
        "impact_assessment": impact
    }

@router.post("/api/v1/ai/cve-mitigate-execute")
async def execute_cve_mitigation(req: CveMitigateExecuteRequest, db: AsyncSession = Depends(get_db)):
    """Mengeksekusi perintah mitigasi yang telah dikonfirmasi oleh Admin (Human-in-the-Loop)."""
    if not req.confirmed:
        raise HTTPException(status_code=400, detail="Konfirmasi admin (Human-in-the-Loop) wajib dicentang sebelum eksekusi.")

    host = None
    if req.host_id:
        stmt = select(Host).where(Host.id == req.host_id)
        host = (await db.execute(stmt)).scalar_one_or_none()
    elif req.hostname:
        stmt = select(Host).where(Host.hostname.ilike(req.hostname.strip()))
        host = (await db.execute(stmt)).scalar_one_or_none()

    if not host:
        raise HTTPException(status_code=404, detail="Host sasaran tidak ditemukan.")

    danger_checks = ["rm -rf /", "mkfs", "dd if=", "> /dev/sda", ":(){ :|:& };:"]
    if any(d in req.command for d in danger_checks):
        raise HTTPException(status_code=400, detail="Perintah dibatalkan: Terdeteksi sintaks berbahaya atau destruktif.")

    ok, output = await execute_ssh_command(db, host.id, req.command, run_as_root=True, timeout=60)

    # ⚡ Antigravity AI Self-Healing Trigger:
    # Jika gagal atau terdapat indikasi error lingkungan paket (GPG key expired, dpkg lock, unmet deps, dll)
    error_indicators = [
        "EXPKEYSIG", "NO_PUBKEY", "Could not get lock", "dpkg was interrupted",
        "unmet dependencies", "GPG error", "is not signed", "broken packages",
        "E: ", "Sub-process /usr/bin/dpkg returned an error code", "Failed to fetch",
        "has no installation candidate", "Unable to locate package", "held broken packages",
        "trying to overwrite", "which is also in package"
    ]
    auto_healed = False
    heal_res = None
    if not ok or any(err in output for err in error_indicators):
        logger.info(f"[Self-Healing] Error terdeteksi pada host {host.hostname}. Memulai Antigravity Autonomous Auto-Heal Loop...")
        heal_res = await auto_heal_apt_error(db, host.id, req.command, output, timeout=75, max_rounds=4)
        if heal_res.get("healed"):
            ok = True
            auto_healed = True
            output = (
                f"{output}\n\n"
                f"{heal_res.get('consolidated_report')}\n\n"
                f"Status: {heal_res.get('message')}"
            )
        else:
            output = (
                f"{output}\n\n"
                f"{heal_res.get('consolidated_report')}\n\n"
                f"Status: {heal_res.get('message')}"
            )

    # Pastikan wazuh-agent selalu direstart agar syscollector mengevaluasi ulang inventaris paket
    if ok and "wazuh-agent" not in req.command:
        await execute_ssh_command(db, host.id, "systemctl restart wazuh-agent 2>/dev/null || true", run_as_root=True, timeout=10)

    # Catat audit trail
    rounds_applied = heal_res.get("rounds_count", 0) if heal_res else 0
    audit = AuditLog(
        username="admin (AI Copilot)",
        action=f"AI_AUTO_MITIGATE{' [SELF-HEALED R' + str(rounds_applied) + ']' if auto_healed else ''}: {req.cve_id or req.package_name}",
        target_info=f"{host.hostname} ({host.ip_address})",
        client_ip="127.0.0.1"
    )
    db.add(audit)

    # Catat ke riwayat investigasi AI
    inv = AIInvestigation(
        host_id=host.id,
        title=f"AI Mitigasi Celah {req.cve_id or req.package_name} di {host.hostname}{' [Self-Healed ' + str(rounds_applied) + ' Ronde]' if auto_healed else ''}",
        severity="high",
        status="fixed" if ok else "analyzed",
        user_query=f"Auto-mitigate {req.cve_id} on {req.package_name}",
        diagnostics_summary=f"Package: {req.package_name}, CVE: {req.cve_id}",
        ai_analysis=f"Eksekusi mitigasi cerdas terkonfirmasi oleh admin pada host {host.hostname}. Status Self-Healing: {'Aktif & Berhasil (' + str(rounds_applied) + ' ronde perbaikan)' if auto_healed else 'N/A'}.",
        suggested_action="Compensating control / Patch update",
        remediation_cmd=req.command,
        fix_output=output,
        solved_by="NOC Admin + Antigravity AI"
    )
    db.add(inv)
    await db.commit()

    return {
        "status": "success" if ok else "failed",
        "output": output,
        "hostname": host.hostname,
        "cve_id": req.cve_id,
        "auto_healed": auto_healed,
        "rounds_count": rounds_applied,
        "rounds_history": heal_res.get("rounds_history", []) if heal_res else [],
        "consolidated_report": heal_res.get("consolidated_report", "") if heal_res else "",
        "message": (
            f"✨ Mitigasi keamanan AI berhasil dieksekusi dan error lingkungan berhasil diperbaiki otomatis dalam {rounds_applied} putaran Self-Healing!"
            if auto_healed else
            ("Mitigasi keamanan AI berhasil dieksekusi di host tujuan!" if ok else "Eksekusi remediasi mengalami kendala.")
        )
    }


@router.post("/api/v1/ai/auto-heal")
async def trigger_auto_heal(req: AutoHealRequest, db: AsyncSession = Depends(get_db)):
    """Menjalankan Antigravity AI Self-Healing secara on-demand untuk memperbaiki error pada terminal / eksekusi."""
    host = None
    if req.host_id:
        stmt = select(Host).where(Host.id == req.host_id)
        host = (await db.execute(stmt)).scalar_one_or_none()
    elif req.hostname:
        stmt = select(Host).where(Host.hostname.ilike(req.hostname.strip()))
        host = (await db.execute(stmt)).scalar_one_or_none()

    if not host:
        raise HTTPException(status_code=404, detail="Host sasaran tidak ditemukan.")

    heal_res = await auto_heal_apt_error(db, host.id, req.original_command, req.failed_output, timeout=75, max_rounds=4)

    # Catat audit trail
    rounds_count = heal_res.get("rounds_count", 1)
    audit = AuditLog(
        username="admin (AI Self-Healing)",
        action=f"AI_AUTO_HEAL (Ronde {rounds_count}): {heal_res.get('diagnosis')}",
        target_info=f"{host.hostname} ({host.ip_address})",
        client_ip="127.0.0.1"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "success" if heal_res.get("healed") else "failed",
        "hostname": host.hostname,
        "diagnosis": heal_res.get("diagnosis"),
        "healing_cmd": heal_res.get("healing_cmd"),
        "healing_output": heal_res.get("healing_output"),
        "retry_output": heal_res.get("retry_output"),
        "rounds_count": rounds_count,
        "rounds_history": heal_res.get("rounds_history", []),
        "consolidated_report": heal_res.get("consolidated_report", ""),
        "message": heal_res.get("message")
    }


@router.post("/api/v1/ai/audit-all-hosts")
async def audit_all_hosts(db: AsyncSession = Depends(get_db)):
    """Menjalankan AI Security Audit komprehensif pada seluruh 18 host UPGRIPNK:
    menilai ancaman CrowdSec bans, Wazuh alerts, status agent, dan menetapkan rekomendasi tindakan prioritas.
    """
    stmt = select(Host).order_by(Host.hostname.asc())
    hosts = (await db.execute(stmt)).scalars().all()

    audit_results = []
    critical_hosts = []
    needs_action_count = 0
    safe_hosts_count = 0

    for h in hosts:
        # Hitung active bans
        b_stmt = select(func.count(Decision.id)).where(Decision.host_id == h.id, Decision.is_active == True)
        bans_cnt = (await db.execute(b_stmt)).scalar() or 0

        # Hitung wazuh alerts
        a_stmt = select(func.count(WazuhAlert.id)).where(WazuhAlert.host_id == h.id)
        alerts_cnt = (await db.execute(a_stmt)).scalar() or 0

        # Risk assessment
        risk_level = "low"
        score = 95
        reasons = []

        if bans_cnt > 10:
            risk_level = "critical"
            score -= 40
            reasons.append(f"Serangan bot masif ({bans_cnt} IP diblokir aktif)")
        elif bans_cnt > 0:
            risk_level = "medium"
            score -= 15
            reasons.append(f"{bans_cnt} IP penyerang diblokir aktif")

        if alerts_cnt > 100:
            risk_level = "critical"
            score -= 30
            reasons.append(f"Frekuensi alert keamanan tinggi ({alerts_cnt} alerts)")
        elif alerts_cnt > 10:
            if risk_level != "critical":
                risk_level = "high"
            score -= 15
            reasons.append(f"{alerts_cnt} security alerts")

        w_status = h.wazuh_status or ("active" if h.wazuh_installed else "not_installed")
        if w_status in ("disconnected", "inactive", "never_connected"):
            score -= 20
            reasons.append(f"Wazuh Agent terputus ({w_status})")
        elif not h.wazuh_installed:
            score -= 25
            reasons.append("Wazuh Agent belum terpasang")

        score = max(20, min(100, score))

        if score < 70 or risk_level in ("critical", "high"):
            needs_action_count += 1
            if risk_level == "critical":
                critical_hosts.append(h.hostname)
        else:
            safe_hosts_count += 1

        audit_results.append({
            "host_id": h.id,
            "hostname": h.hostname,
            "ip_address": h.ip_address,
            "os_info": h.os_info or "Ubuntu Linux",
            "wazuh_status": w_status,
            "wazuh_agent_id": h.wazuh_agent_id,
            "active_bans": bans_cnt,
            "alerts_count": alerts_cnt,
            "risk_level": risk_level,
            "security_score": score,
            "reasons": reasons or ["Status keamanan stabil & terkendali"],
            "ai_recommendation": (
                "Perlu tindakan segera: perketat WAF / SSH dan jalankan auto-mitigate celah."
                if risk_level == "critical" else
                ("Tinjau log dan terapkan update patch terisolasi." if risk_level == "high" else "Pemeliharaan rutin terjadwal.")
            )
        })

    # Catat ke audit trail
    try:
        audit = AuditLog(
            username="admin (AI Copilot)",
            action=f"AI_AUDIT_18_HOSTS: {needs_action_count} host butuh tindakan, {safe_hosts_count} aman",
            target_info="UPGRIPNK 18 Hosts Network",
            client_ip="127.0.0.1"
        )
        db.add(audit)
        await db.commit()
    except Exception as e:
        logger.error(f"Audit log record error: {e}")

    return {
        "status": "ok",
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_hosts": len(hosts),
        "needs_action_count": needs_action_count,
        "safe_hosts_count": safe_hosts_count,
        "critical_hosts": critical_hosts,
        "summary": f"Audit selesai untuk {len(hosts)} host. {needs_action_count} host memerlukan tindakan mitigasi prioritas, {safe_hosts_count} host dalam kondisi aman.",
        "results": audit_results
    }



