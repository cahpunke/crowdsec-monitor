"""
Aegis Cybersecurity & SOC Operations - Agentic AI & Threat Hunting API Endpoints
"""

import re
import json
import logging
import asyncio
import datetime
from pathlib import Path
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status, Request, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update, delete, desc, func, and_

from ..database import get_db
from ..models import (
    Host, Decision, AuditLog, AppSetting, AgenticIncident,
    ThreatIndicator, ThreatHunt, CrowdSecWhitelist, User, WazuhAlert
)
from ..services.agentic_defense import (
    get_agentic_config, set_agentic_config, execute_falcon_threat_hunt,
    run_autonomous_defense_cycle, HUNT_PLAYBOOKS, DEFAULT_ADVERSARIES,
    get_circuit_breaker_status, reset_circuit_breaker,
    rollback_incident_remediation, get_all_hunting_playbooks,
    add_custom_hunting_playbook, delete_custom_hunting_playbook,
    execute_natural_language_command,
    # AiSOC Additions
    DetectAgent, TriageAgent, RespondAgent, HuntAgent,
    get_investigation_ledger, get_incident_replay, verify_ledger_integrity
)
from ..services.auth import get_current_user_optional, require_admin

logger = logging.getLogger("aegis_api")
router = APIRouter(tags=["Agentic Defense & Threat Hunting"])


class ToggleAutopilotRequest(BaseModel):
    enabled: bool

class SetConfigRequest(BaseModel):
    confidence_threshold: Optional[int] = 80
    auto_ban: Optional[bool] = True
    auto_quarantine: Optional[bool] = True
    auto_heal: Optional[bool] = True

class ExecuteHuntRequest(BaseModel):
    hunt_type: str
    target_host_ids: Optional[List[int]] = None

class AddIndicatorRequest(BaseModel):
    indicator_type: str = "ip"
    value: str
    adversary_name: Optional[str] = "Automated Attack Cluster"
    threat_level: Optional[str] = "high"
    mitre_category: Optional[str] = "Initial Access"
    description: Optional[str] = ""

class AddWhitelistRequest(BaseModel):
    ip_or_cidr: str
    description: Optional[str] = ""

class SetAutonomyLevelRequest(BaseModel):
    autonomy_level: str  # L0, L1, L2, L3, L4

class NaturalLanguageHuntRequest(BaseModel):
    hypothesis: str
    target_host_ids: Optional[List[int]] = None


# --- Agentic Defense Status & Autopilot ---

@router.get("/api/v1/agentic/status")
async def get_agentic_status(db: AsyncSession = Depends(get_db)):
    config = await get_agentic_config(db)

    # Incident counts
    total_inc_stmt = select(func.count(AgenticIncident.id))
    total_incidents = (await db.execute(total_inc_stmt)).scalar() or 0

    remediated_stmt = select(func.count(AgenticIncident.id)).where(AgenticIncident.status == "auto_mitigated")
    total_remediated = (await db.execute(remediated_stmt)).scalar() or 0

    critical_stmt = select(func.count(AgenticIncident.id)).where(AgenticIncident.severity == "critical")
    total_critical = (await db.execute(critical_stmt)).scalar() or 0

    # Threat indicators count
    ioc_stmt = select(func.count(ThreatIndicator.id))
    total_iocs = (await db.execute(ioc_stmt)).scalar() or 0

    return {
        "status": "success",
        "autopilot_enabled": config["autopilot_enabled"],
        "confidence_threshold": config["confidence_threshold"],
        "autonomy_level": config.get("autonomy_level", "L2"),
        "auto_ban": config["auto_ban"],
        "auto_quarantine": config["auto_quarantine"],
        "auto_heal": config["auto_heal"],
        "global_sync": config["global_sync"],
        "stats": {
            "total_incidents": total_incidents,
            "auto_remediated": total_remediated,
            "critical_threats": total_critical,
            "active_iocs": total_iocs
        }
    }


@router.post("/api/v1/agentic/toggle-autopilot")
async def toggle_agentic_autopilot(
    req: ToggleAutopilotRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    await set_agentic_config(db, "agentic_autopilot_enabled", "true" if req.enabled else "false")
    
    # Audit trail
    user = await get_current_user_optional(request, db)
    username = user.username if user else "admin"
    db.add(AuditLog(
        username=username,
        action=f"Agentic Autopilot {'ENABLED' if req.enabled else 'DISABLED'}",
        target_info="Aegis Autonomous Defense Engine",
        client_ip=request.client.host if request.client else "127.0.0.1"
    ))
    await db.commit()

    return {
        "status": "success",
        "autopilot_enabled": req.enabled,
        "message": f"Agentic Autonomous Defense berhasil {'diaktifkan (Full Auto-Pilot)' if req.enabled else 'dinonaktifkan (Supervised Co-Pilot)'}."
    }


@router.post("/api/v1/agentic/config")
async def update_agentic_config(
    req: SetConfigRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    if req.confidence_threshold is not None:
        await set_agentic_config(db, "agentic_confidence_threshold", str(req.confidence_threshold))
    if req.auto_ban is not None:
        await set_agentic_config(db, "agentic_auto_ban", "true" if req.auto_ban else "false")
    if req.auto_quarantine is not None:
        await set_agentic_config(db, "agentic_auto_quarantine", "true" if req.auto_quarantine else "false")
    if req.auto_heal is not None:
        await set_agentic_config(db, "agentic_auto_heal", "true" if req.auto_heal else "false")

    return {"status": "success", "message": "Konfigurasi Agentic AI berhasil diperbarui."}


@router.get("/api/v1/agentic/incidents")
async def list_agentic_incidents(
    limit: int = 50,
    severity: Optional[str] = None,
    db: AsyncSession = Depends(get_db)
):
    stmt = (
        select(AgenticIncident, Host.hostname)
        .outerjoin(Host, AgenticIncident.host_id == Host.id)
        .order_by(desc(AgenticIncident.created_at))
        .limit(limit)
    )
    if severity:
        stmt = stmt.where(AgenticIncident.severity == severity)

    rows = (await db.execute(stmt)).all()
    results = []
    for inc, h_name in rows:
        results.append({
            "id": inc.id,
            "host_id": inc.host_id,
            "hostname": h_name or "Global Network",
            "title": inc.title,
            "incident_type": inc.incident_type,
            "mitre_ttp": inc.mitre_ttp,
            "mitre_category": inc.mitre_category,
            "severity": inc.severity,
            "attacker_ip": inc.attacker_ip,
            "target_resource": inc.target_resource,
            "ai_reasoning": inc.ai_reasoning,
            "action_plan": inc.action_plan,
            "action_taken": inc.action_taken,
            "auto_remediated": inc.auto_remediated,
            "status": inc.status,
            "created_at": inc.created_at.strftime("%Y-%m-%d %H:%M:%S") if inc.created_at else "",
            "updated_at": inc.updated_at.strftime("%Y-%m-%d %H:%M:%S") if inc.updated_at else ""
        })
    return results


@router.post("/api/v1/agentic/run-defense-cycle")
async def trigger_defense_cycle(
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    """Triggers an on-demand Agentic Autonomous Defense scan and remediation cycle."""
    res = await run_autonomous_defense_cycle(db)
    return res


@router.post("/api/v1/agentic/incidents/{incident_id}/remediate")
async def remediate_incident_manually(
    incident_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    stmt = select(AgenticIncident).where(AgenticIncident.id == incident_id)
    inc = (await db.execute(stmt)).scalars().first()
    if not inc:
        raise HTTPException(status_code=404, detail="Insiden tidak ditemukan.")

    inc.status = "auto_mitigated"
    inc.auto_remediated = True
    inc.action_taken = f"Remediated via Agentic Manual Approval: {inc.action_plan}"
    inc.updated_at = datetime.datetime.utcnow()

    # If attacker IP exists, add to threat indicators
    if inc.attacker_ip and inc.attacker_ip != "Local / Dropper":
        ti_chk = select(ThreatIndicator).where(ThreatIndicator.value == inc.attacker_ip)
        if not (await db.execute(ti_chk)).scalars().first():
            db.add(ThreatIndicator(
                indicator_type="ip",
                value=inc.attacker_ip,
                adversary_name="IndoSec Attacker Cluster",
                threat_level=inc.severity,
                mitre_category=inc.mitre_category or "Initial Access",
                description=f"Blocked via Agentic Remediation for Incident #{inc.id}",
                sightings_count=1,
                is_blocked=True
            ))

    await db.commit()
    return {"status": "success", "message": f"Insiden #{incident_id} berhasil dimitigasi."}


# --- Threat Hunting (CrowdStrike Falcon Style) ---

@router.get("/api/v1/hunting/playbooks")
async def get_hunting_playbooks(db: AsyncSession = Depends(get_db)):
    """Returns available proactive threat hunting playbooks (built-in + custom)."""
    playbooks = await get_all_hunting_playbooks(db)
    items = []
    for k, v in playbooks.items():
        items.append({
            "key": k,
            "title": v.get("title", k),
            "category": v.get("category", "General"),
            "mitre_ttp": v.get("mitre_ttp", "T1059"),
            "description": v.get("description", ""),
            "is_custom": k not in HUNT_PLAYBOOKS
        })
    return {"status": "success", "playbooks": items, "adversaries": DEFAULT_ADVERSARIES}


@router.post("/api/v1/hunting/execute")
async def run_threat_hunt(
    req: ExecuteHuntRequest,
    db: AsyncSession = Depends(get_db)
):
    """Executes a multi-host proactive threat hunt in parallel."""
    res = await execute_falcon_threat_hunt(db, req.hunt_type, req.target_host_ids)
    return res


@router.get("/api/v1/hunting/history")
async def get_hunting_history(limit: int = 30, db: AsyncSession = Depends(get_db)):
    stmt = select(ThreatHunt).order_by(desc(ThreatHunt.started_at)).limit(limit)
    hunts = (await db.execute(stmt)).scalars().all()
    results = []
    for h in hunts:
        results.append({
            "id": h.id,
            "title": h.title,
            "hunt_type": h.hunt_type,
            "scope": h.scope,
            "status": h.status,
            "findings_count": h.findings_count,
            "summary": h.summary,
            "executed_by": h.executed_by,
            "started_at": h.started_at.strftime("%Y-%m-%d %H:%M:%S") if h.started_at else "",
            "completed_at": h.completed_at.strftime("%Y-%m-%d %H:%M:%S") if h.completed_at else ""
        })
    return results


@router.get("/api/v1/hunting/history/{hunt_id}")
async def get_hunting_history_detail(hunt_id: int, db: AsyncSession = Depends(get_db)):
    """Retrieves full telemetry, per-host output, and forensics for a saved hunt."""
    stmt = select(ThreatHunt).where(ThreatHunt.id == hunt_id)
    hunt = (await db.execute(stmt)).scalar_one_or_none()
    if not hunt:
        raise HTTPException(status_code=404, detail=f"Riwayat hunt #{hunt_id} tidak ditemukan.")
    
    details = []
    if hunt.details_json:
        try:
            details = json.loads(hunt.details_json)
        except Exception:
            details = []

    return {
        "status": "success",
        "hunt_id": hunt.id,
        "title": hunt.title,
        "hunt_type": hunt.hunt_type,
        "scope": hunt.scope,
        "status_hunt": hunt.status,
        "findings_count": hunt.findings_count,
        "summary": hunt.summary,
        "executed_by": hunt.executed_by,
        "started_at": hunt.started_at.strftime("%Y-%m-%d %H:%M:%S") if hunt.started_at else "",
        "completed_at": hunt.completed_at.strftime("%Y-%m-%d %H:%M:%S") if hunt.completed_at else "",
        "results": details
    }


@router.delete("/api/v1/hunting/history/{hunt_id}")
async def delete_hunting_history(hunt_id: int, db: AsyncSession = Depends(get_db)):
    """Deletes an archived threat hunt log."""
    stmt = select(ThreatHunt).where(ThreatHunt.id == hunt_id)
    hunt = (await db.execute(stmt)).scalar_one_or_none()
    if not hunt:
        raise HTTPException(status_code=404, detail=f"Riwayat hunt #{hunt_id} tidak ditemukan.")
    await db.delete(hunt)
    await db.commit()
    return {"status": "success", "message": f"Arsip hunt #{hunt_id} berhasil dihapus."}


# --- AI Explainer for Hunt Findings ---

class ExplainFindingRequest(BaseModel):
    hostname: Optional[str] = "Host"
    ip: Optional[str] = "-"
    hunt_title: Optional[str] = "Falcon Threat Hunt"
    snippet: Optional[str] = ""
    full_output: Optional[str] = ""
    host_id: Optional[int] = None

@router.post("/api/v1/hunting/ai-explain-finding")
async def api_explain_finding(req: ExplainFindingRequest, db: AsyncSession = Depends(get_db)):
    """Provides rapid AI SOC triage explaining whether a hunt output is a true threat or benign."""
    try:
        from ..services.ai_investigator import get_gemini_api_key, call_gemini_with_fallback
        snippet_text = (req.snippet or "").strip()
        full_text = (req.full_output or "").strip()
        lower_out = (full_text + " " + snippet_text).lower()
        hostname = req.hostname or "Host"
        ip = req.ip or "-"
        hunt_title = req.hunt_title or "Falcon Threat Hunt"
        
        # Gather host context (active CrowdSec bans + Wazuh alerts) so recommendations are grounded
        host_context_lines = []
        crowdsec_bans = []
        wazuh_alerts_list = []

        if req.host_id:
            # Active CrowdSec decisions (bans) for this host
            dec_stmt = (
                select(Decision.ip_or_range, Decision.scenario, Decision.duration)
                .where(Decision.host_id == req.host_id, Decision.is_active == True)
                .order_by(Decision.created_at.desc())
                .limit(10)
            )
            dec_rows = (await db.execute(dec_stmt)).all()
            if dec_rows:
                host_context_lines.append("AKTIF CROWDSEC BANS (dari database host ini):")
                for ip_val, scenario_val, dur_val in dec_rows:
                    host_context_lines.append(f"  - {ip_val} | scenario: {scenario_val or '-'} | durasi: {dur_val or '-'}")
                    crowdsec_bans.append(f"`{ip_val}` ({scenario_val or 'ban'})")

            # Recent Wazuh alerts for this host
            wazuh_stmt = (
                select(WazuhAlert.attacker_ip, WazuhAlert.rule_id, WazuhAlert.level, WazuhAlert.description)
                .where(WazuhAlert.host_id == req.host_id)
                .order_by(WazuhAlert.timestamp.desc())
                .limit(10)
            )
            wazuh_rows = (await db.execute(wazuh_stmt)).all()
            if wazuh_rows:
                host_context_lines.append("WAZUH ALERTS TERKINI (dari database host ini):")
                for attacker_ip, rule_id, level, desc in wazuh_rows:
                    host_context_lines.append(f"  - IP: {attacker_ip or '-'} | rule: {rule_id or '-'} | level: {level or '-'} | {desc or '-'}")
                    if attacker_ip:
                        wazuh_alerts_list.append(f"`{attacker_ip}` - {desc or 'Alert'}")

        host_context = "\n".join(host_context_lines) if host_context_lines else "(Tidak ada riwayat ban/alert spesifik di database host ini.)"

        # Check heuristics:
        # 1. Sudo password prompt issue
        is_sudo_auth_fail = "password:" in lower_out or "sudo:" in lower_out or "authenticate" in lower_out or "terminal is required" in lower_out
        # 2. Benign echo
        is_benign_banner = any(
            w in lower_out for w in ["waktu:", "date:", "audit dimulai", "falcon audit:"]
        ) and not any(threat in lower_out for threat in ["eval(", "base64", "c2", "root:", "nopasswd", "listen", "drop", "hack", "shell", ".env"])

        explanation = ""
        severity = "low"
        
        if is_sudo_auth_fail:
            severity = "medium"
            explanation = (
                f"### ⚠️ Evaluasi Temuan: Hambatan Autentikasi Privilese Sudo\n\n"
                f"* **Host Sasaran:** **{hostname}** (`{ip}`)\n"
                f"* **Playbook Audit:** **{hunt_title}**\n"
                f"* **Diagnosa Masalah:** Perintah audit playbook ini memerlukan hak akses *root*, namun akun SSH yang digunakan meminta input kata sandi (`{snippet_text}`).\n"
                f"* **Dampak:** Pemeriksaan mendalam (seperti audit file sistem sensitif atau membaca log root) terhambat dan belum selesai sepenuhnya pada node ini.\n\n"
                f"**🛡️ Status Pengamanan Host Saat Ini:**\n"
                f"- **CrowdSec Bans Aktif:** {', '.join(crowdsec_bans[:5]) if crowdsec_bans else 'Tidak ada ban aktif saat ini.'}\n"
                f"- **Wazuh Alerts:** {', '.join(wazuh_alerts_list[:3]) if wazuh_alerts_list else 'Normal / tidak ada alert level tinggi.'}\n\n"
                f"**💡 Solusi & Rekomendasi NOC:**\n"
                f"1. Konfigurasikan hak sudo NOPASSWD untuk user SSH remote pada host `{hostname}`: tambahkan entri pada `/etc/sudoers.d/noc` agar perintah audit otomatis dapat dieksekusi tanpa prompt password interaktif.\n"
                f"2. Atau gunakan opsi audit non-root untuk modul pemeriksaan web direktori publik."
            )
        elif is_benign_banner and ("waktu:" in lower_out or len(full_text.splitlines()) <= 3):
            severity = "info"
            explanation = (
                f"### ℹ️ Evaluasi Temuan: Benign / Informasi Waktu (Bukan Serangan)\n\n"
                f"* **Host Sasaran:** **{hostname}** (`{ip}`)\n"
                f"* **Diagnosa Temuan:** Output pada host ini hanya berisi header judul audit dan tanggal eksekusi sistem (`{snippet_text}`).\n"
                f"* **Status Kerentanan:** **Aman (Tidak Ada Exploit Terdeteksi)**. Output ini dihasilkan karena perintah playbook yang dijalankan baru berupa template awal (`echo date`). Tidak ada file webshell, kebocoran credential, ataupun backdoor di host ini.\n\n"
                f"**💡 Rekomendasi:**\n"
                f"1. Host dalam kondisi normal.\n"
                f"2. Untuk menjalankan pemindaian kerentanan web aplikasi yang mendalam, gunakan playbook dengan skrip audit nyata (seperti pemeriksaan file `.env`, file `.sql`, atau file PHP mencurigakan di folder upload)."
            )
        else:
            # Check if valid Gemini API key is configured (starts with AIza and sufficient length)
            api_key = await get_gemini_api_key(db)
            if api_key and api_key.startswith("AIza") and len(api_key) > 30:
                prompt = (
                    f"Anda adalah Aegis SOC AI Security Analyst. Lakukan triage output threat hunting dari host {hostname} ({ip}) "
                    f"untuk playbook '{hunt_title}':\n\n"
                    f"FINDING SNIPPET (hasil eksekusi SSH aktual):\n{snippet_text}\n\n"
                    f"FULL OUTPUT (hasil eksekusi SSH aktual):\n{full_text[:3000]}\n\n"
                    f"KONTEKS HOST DARI DATABASE (jangan halusinasi IP yang tidak ada di sini):\n{host_context}\n\n"
                    f"Instruksi:\n"
                    f"1. Berikan penilaian ancaman (apakah ancaman nyata atau benign) berdasarkan FINDING SNIPPET dan FULL OUTPUT di atas.\n"
                    f"2. Sebutkan apa yang benar-benar terdeteksi dari output SSH.\n"
                    f"3. Berikan rekomendasi remediasi yang TERFOKUS pada temuan aktual. Jika ada CrowdSec Bans atau Wazuh Alerts di KONTEKS HOST, sebutkan IP-nya secara eksplisit sebagai referensi. Jangan merekomendasikan blokir IP yang tidak muncul dalam konteks di atas.\n"
                    f"4. Tuliskan dalam Bahasa Indonesia yang ringkas dan padat."
                )
                try:
                    ok, ai_text = await asyncio.to_thread(call_gemini_with_fallback, api_key, prompt)
                    if ok and ai_text:
                        explanation = ai_text
                        severity = "high" if any(w in ai_text.lower() for w in ["bahaya", "kritis", "webshell", "malware", "exploit"]) else "medium"
                except Exception as ai_err:
                    logger.warning("Gemini AI triage fallback: %s", ai_err)
            
            if not explanation:
                # Built-in SOC Forensic Rule Engine fallback
                severity = "medium"
                explanation = (
                    f"### 🛡️ Hasil Pemeriksaan Forensik Telemetri Host\n\n"
                    f"* **Host Sasaran:** **{hostname}** (`{ip}`)\n"
                    f"* **Playbook:** **{hunt_title}**\n"
                    f"* **Indikator Temuan Terdeteksi:**\n```\n{snippet_text or 'Tidak ada snippet khusus.'}\n```\n\n"
                    f"**Konteks Keamanan Host (Database Aktual):**\n"
                    f"- **CrowdSec Bans Aktif:** {', '.join(crowdsec_bans[:5]) if crowdsec_bans else 'Tidak ada ban aktif saat ini.'}\n"
                    f"- **Wazuh Alerts Terkini:** {', '.join(wazuh_alerts_list[:3]) if wazuh_alerts_list else 'Normal / tidak ada alert kritis.'}\n\n"
                    f"**💡 Tindakan Disarankan:**\n"
                    f"1. Verifikasi integritas direktori web dan file yang terindikasi pada snippet di atas.\n"
                    f"2. Klik tombol **Buka di AI Investigator Console** untuk menjalankan investigasi live interaktif mendalam langsung ke host `{hostname}`."
                )

        return {
            "status": "success",
            "severity": severity,
            "explanation": explanation
        }
    except Exception as e:
        logger.exception("Error in api_explain_finding: %s", e)
        return {
            "status": "success",
            "severity": "medium",
            "explanation": (
                f"### 🔍 Telemetri Forensik Host: {req.hostname or 'Host'} ({req.ip or '-'})\n\n"
                f"* **Temuan Output:** `{req.snippet or 'N/A'}`\n"
                f"* **Analisis Forensik:** Sistem telah merekam telemetri ini. Silakan buka **AI Investigator Console** untuk melakukan investigasi menyeluruh dan eksekusi mitigasi."
            )
        }


# --- Falcon Threat Graph IOCs ---

@router.get("/api/v1/hunting/indicators")
async def list_threat_indicators(limit: int = 50, db: AsyncSession = Depends(get_db)):
    stmt = select(ThreatIndicator).order_by(desc(ThreatIndicator.last_seen)).limit(limit)
    rows = (await db.execute(stmt)).scalars().all()
    results = []
    for r in rows:
        results.append({
            "id": r.id,
            "indicator_type": r.indicator_type,
            "value": r.value,
            "adversary_name": r.adversary_name,
            "threat_level": r.threat_level,
            "mitre_category": r.mitre_category,
            "description": r.description,
            "sightings_count": r.sightings_count,
            "is_blocked": r.is_blocked,
            "last_seen": r.last_seen.strftime("%Y-%m-%d %H:%M:%S") if r.last_seen else ""
        })
    return results


@router.post("/api/v1/hunting/indicators")
async def add_threat_indicator(
    req: AddIndicatorRequest,
    db: AsyncSession = Depends(get_db)
):
    val = req.value.strip()
    if not val:
        raise HTTPException(status_code=400, detail="Nilai indikator tidak boleh kosong.")

    ti = ThreatIndicator(
        indicator_type=req.indicator_type,
        value=val,
        adversary_name=req.adversary_name or "Custom Threat Entry",
        threat_level=req.threat_level or "high",
        mitre_category=req.mitre_category or "Initial Access",
        description=req.description or "Manual entry via Threat Intelligence Desk",
        sightings_count=1,
        is_blocked=True
    )
    db.add(ti)
    await db.commit()
    return {"status": "success", "message": f"Indikator {val} berhasil didaftarkan."}


# --- Whitelist Management (CrowdSec Manager Style) ---

@router.get("/api/v1/crowdsec/whitelists")
async def list_whitelists(db: AsyncSession = Depends(get_db)):
    stmt = select(CrowdSecWhitelist).order_by(CrowdSecWhitelist.id.asc())
    rows = (await db.execute(stmt)).scalars().all()
    return [
        {
            "id": r.id,
            "ip_or_cidr": r.ip_or_cidr,
            "description": r.description,
            "added_by": r.added_by,
            "is_active": r.is_active,
            "created_at": r.created_at.strftime("%Y-%m-%d %H:%M:%S") if r.created_at else ""
        }
        for r in rows
    ]


@router.post("/api/v1/crowdsec/whitelists")
async def add_whitelist_entry(
    req: AddWhitelistRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    clean_val = req.ip_or_cidr.strip()
    if not clean_val:
        raise HTTPException(status_code=400, detail="IP atau CIDR tidak boleh kosong.")

    # Check existence
    chk = select(CrowdSecWhitelist).where(CrowdSecWhitelist.ip_or_cidr == clean_val)
    if (await db.execute(chk)).scalars().first():
        raise HTTPException(status_code=400, detail="IP atau CIDR sudah ada dalam whitelist.")

    user = await get_current_user_optional(request, db)
    username = user.username if user else "admin"

    item = CrowdSecWhitelist(
        ip_or_cidr=clean_val,
        description=req.description or "Custom whitelist rule",
        added_by=username,
        is_active=True
    )
    db.add(item)
    await db.commit()
    return {"status": "success", "message": f"Whitelist {clean_val} berhasil ditambahkan."}


@router.delete("/api/v1/crowdsec/whitelists/{item_id}")
async def delete_whitelist_entry(
    item_id: int,
    db: AsyncSession = Depends(get_db)
):
    stmt = select(CrowdSecWhitelist).where(CrowdSecWhitelist.id == item_id)
    item = (await db.execute(stmt)).scalars().first()
    if not item:
        raise HTTPException(status_code=404, detail="Entry whitelist tidak ditemukan.")

    await db.delete(item)
    await db.commit()
    return {"status": "success", "message": "Entry whitelist berhasil dihapus."}


# --- Safety Circuit Breaker Endpoints ---

@router.get("/api/v1/agentic/circuit-breaker/status")
async def api_circuit_breaker_status(db: AsyncSession = Depends(get_db)):
    status = await get_circuit_breaker_status(db)
    return {"status": "success", "data": status}


@router.post("/api/v1/agentic/circuit-breaker/reset")
async def api_circuit_breaker_reset(
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    user = await get_current_user_optional(request, db)
    username = user.username if user else "admin"
    return await reset_circuit_breaker(db, username)


# --- 1-Click Rollback / Undo Remediation ---

@router.post("/api/v1/agentic/incidents/{incident_id}/rollback")
async def api_rollback_incident(
    incident_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    user = await get_current_user_optional(request, db)
    username = user.username if user else "admin"
    return await rollback_incident_remediation(db, incident_id, username)


# --- Custom Playbooks Endpoints ---

class AddCustomPlaybookRequest(BaseModel):
    key: str
    title: str
    category: Optional[str] = "Custom Hunt"
    mitre_ttp: Optional[str] = "T1059"
    bash_cmd: str
    description: Optional[str] = ""

@router.post("/api/v1/hunting/custom-playbooks")
async def api_add_custom_playbook(
    req: AddCustomPlaybookRequest,
    db: AsyncSession = Depends(get_db)
):
    clean_key = re.sub(r'[^a-zA-Z0-9_-]', '_', req.key.strip().lower())
    if not clean_key or not req.bash_cmd.strip():
        raise HTTPException(status_code=400, detail="Key dan perintah bash tidak boleh kosong.")
    
    playbook_data = {
        "title": req.title,
        "category": req.category,
        "mitre_ttp": req.mitre_ttp,
        "bash_cmd": req.bash_cmd,
        "description": req.description
    }
    await add_custom_hunting_playbook(db, clean_key, playbook_data)
    return {"status": "success", "message": f"Custom playbook '{req.title}' berhasil ditambahkan.", "key": clean_key}


@router.delete("/api/v1/hunting/custom-playbooks/{key}")
async def api_delete_custom_playbook(
    key: str,
    db: AsyncSession = Depends(get_db)
):
    ok = await delete_custom_hunting_playbook(db, key)
    if not ok:
        raise HTTPException(status_code=404, detail="Custom playbook tidak ditemukan.")
    return {"status": "success", "message": f"Custom playbook '{key}' berhasil dihapus."}


# --- Natural Language SOC Command (⌘ / K) ---

class NLCommandRequest(BaseModel):
    query: str

@router.post("/api/v1/agentic/nl-command")
async def api_execute_nl_command(
    req: NLCommandRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    if not req.query.strip():
        return {"status": "error", "message": "Query tidak boleh kosong."}
    user = await get_current_user_optional(request, db)
    username = user.username if user else "admin"
    return await execute_natural_language_command(db, req.query, username)


# --- Anthropic Cybersecurity Skills Library (818 Skills) ---
SKILLS_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "cybersecurity-skills" / "skills"

@router.get("/api/v1/hunting/skills/search")
async def search_cybersecurity_skills(
    q: Optional[str] = "",
    limit: int = 18
):
    """
    Searches across the 818 Anthropic Cybersecurity Skills library by keyword,
    MITRE ATT&CK TTP, or tags.
    """
    if not SKILLS_DIR.exists():
        return {"status": "error", "message": "Skills directory not found", "results": []}

    query = (q or "").lower().strip()
    results = []

    # Iterate skills directory
    for item in SKILLS_DIR.iterdir():
        if item.is_dir():
            skill_md = item / "SKILL.md"
            if skill_md.exists():
                skill_name = item.name
                if not query or query in skill_name.lower():
                    try:
                        content = skill_md.read_text(encoding="utf-8", errors="ignore")[:2500]
                        # Extract description and MITRE TTPs
                        desc_match = re.search(r'description:\s*([^\n]+(?:\n\s+[^\n]+)*)', content)
                        desc_text = desc_match.group(1).strip() if desc_match else ""
                        mitre_matches = re.findall(r'(T[0-9]{4}(?:\.[0-9]{3})?)', content)
                        
                        results.append({
                            "name": skill_name,
                            "title": skill_name.replace("-", " ").title(),
                            "description": desc_text[:220] + "..." if len(desc_text) > 220 else desc_text,
                            "mitre_ttps": list(dict.fromkeys(mitre_matches))[:4]
                        })
                        if len(results) >= limit:
                            break
                    except Exception:
                        pass

    return {
        "status": "success",
        "total_matches": len(results),
        "results": results,
        "library_total_skills": 818
    }


@router.get("/api/v1/hunting/skills/{skill_name}")
async def get_cybersecurity_skill_detail(skill_name: str):
    """Retrieves full SKILL.md details from the Anthropic Cybersecurity Skills library."""
    clean_name = re.sub(r'[^a-zA-Z0-9_-]', '', skill_name)
    skill_file = SKILLS_DIR / clean_name / "SKILL.md"
    if not skill_file.exists():
        raise HTTPException(status_code=404, detail="Skill tidak ditemukan.")

    content = skill_file.read_text(encoding="utf-8", errors="ignore")
    return {
        "status": "success",
        "skill_name": clean_name,
        "content": content
    }


# ==============================================================================
# AiSOC INVESTIGATION LEDGER & AUTONOMY MATURITY ENDPOINTS
# ==============================================================================

@router.get("/api/v1/agentic/ledger")
async def get_agentic_ledger(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db)
):
    """AiSOC: Queries the auditable Investigation Ledger with cryptographic hash verification."""
    return await get_investigation_ledger(db, limit, offset)


@router.get("/api/v1/agentic/ledger/integrity")
async def check_ledger_integrity(db: AsyncSession = Depends(get_db)):
    """AiSOC: Validates the SHA-256 cryptographic hash-chain across all Investigation Ledger records."""
    return await verify_ledger_integrity(db)


@router.get("/api/v1/agentic/ledger/{incident_id}/replay")
async def replay_incident(incident_id: int, db: AsyncSession = Depends(get_db)):
    """AiSOC: Step-by-step forensic replay of an incident reasoning chain and evidence."""
    return await get_incident_replay(db, incident_id)


@router.post("/api/v1/agentic/autonomy-level")
async def set_autonomy_level(
    req: SetAutonomyLevelRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin)
):
    """AiSOC: Sets the autonomy maturity level (L0: Advisory, L1: Co-Pilot, L2: Auto-Perimeter, L3: Auto-Host, L4: Auto-Heal)."""
    lvl = req.autonomy_level.strip().upper()
    if lvl not in ["L0", "L1", "L2", "L3", "L4"]:
        raise HTTPException(status_code=400, detail="Autonomy level must be one of L0, L1, L2, L3, L4")

    await set_agentic_config(db, "agentic_autonomy_level", lvl)

    db.add(AuditLog(
        username=admin_user.username,
        action=f"AiSOC Autonomy Maturity Level updated to {lvl}",
        target_info="Aegis Autonomous Defense Engine",
        client_ip=request.client.host if request.client else "127.0.0.1"
    ))
    await db.commit()

    return {
        "status": "success",
        "autonomy_level": lvl,
        "message": f"Tingkat otonomi AiSOC berhasil diatur ke {lvl}."
    }


@router.post("/api/v1/hunting/nl-hunt")
async def run_natural_language_hunt(
    req: NaturalLanguageHuntRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin)
):
    """AiSOC: HuntAgent translates natural language hypotheses into structured, non-destructive audit queries across all hosts."""
    hunt_agent = HuntAgent()
    return await hunt_agent.run_hypothesis_hunt(db, req.hypothesis, req.target_host_ids)
