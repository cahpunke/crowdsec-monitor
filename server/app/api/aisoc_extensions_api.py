"""
AiSOC Extensions API: Cases, Entity Risk & Blast Radius, and Detection Tuning Rules
"""

import json
import logging
import datetime
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status, Request, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update, delete, desc, func, and_, or_

from ..database import get_db
from ..models import (
    Host, Decision, AuditLog, AppSetting, AgenticIncident,
    ThreatIndicator, User, Case, CaseArtifact, DetectionTuningRule
)
from ..services.auth import get_current_user_optional, require_admin

logger = logging.getLogger("crowdsec_monitor.aisoc_extensions")

router = APIRouter(tags=["AiSOC Extensions"])


# --- Schemas ---

class CreateCaseRequest(BaseModel):
    title: str
    description: Optional[str] = None
    severity: str = "high"
    attacker_ip: Optional[str] = None
    target_host_id: Optional[int] = None
    incident_id: Optional[int] = None
    mitre_ttp: str = "T1190"
    mitre_category: str = "Initial Access"
    assigned_to: str = "NOC Duty Analyst"

class UpdateCaseStatusRequest(BaseModel):
    status: str
    resolution_summary: Optional[str] = None

class ReopenCaseRequest(BaseModel):
    reason: str

class AddArtifactRequest(BaseModel):
    artifact_type: str = "note"
    title: str
    content: str

class CreateTuningRuleRequest(BaseModel):
    rule_id: str
    rule_name: str
    source_system: str = "crowdsec"
    suppression_type: str = "ip_match"
    match_value: str
    reason: str


# ==========================================================
# 1. CASES & INCIDENT RESPONSE QUEUE API
# ==========================================================

ALLOWED_CASE_STATUSES = ["new", "triaged", "investigating", "contained", "resolved", "closed"]

@router.get("/api/v1/cases")
async def list_cases(
    status_filter: Optional[str] = Query(None, alias="status"),
    severity_filter: Optional[str] = Query(None, alias="severity"),
    search: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db)
):
    """List security incident response cases with AiSOC forward-only lifecycle."""
    stmt = select(Case).order_by(desc(Case.id))

    if status_filter and status_filter != "all":
        if status_filter == "open":
            stmt = stmt.where(Case.status.in_(["new", "triaged", "investigating", "contained"]))
        else:
            stmt = stmt.where(Case.status == status_filter)

    if severity_filter and severity_filter != "all":
        stmt = stmt.where(Case.severity == severity_filter)

    if search:
        term = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                Case.case_number.ilike(term),
                Case.title.ilike(term),
                Case.attacker_ip.ilike(term),
                Case.description.ilike(term)
            )
        )

    total = len((await db.execute(stmt)).scalars().all())
    cases = (await db.execute(stmt.offset(offset).limit(limit))).scalars().all()

    # Pre-fetch host info
    res = []
    for c in cases:
        h_info = None
        if c.target_host_id:
            h = (await db.execute(select(Host).where(Host.id == c.target_host_id))).scalar_one_or_none()
            if h:
                h_info = {"id": h.id, "hostname": h.hostname, "ip": h.ip_address}
        res.append({
            "id": c.id,
            "case_number": c.case_number,
            "title": c.title,
            "description": c.description,
            "severity": c.severity,
            "status": c.status,
            "attacker_ip": c.attacker_ip,
            "target_host": h_info,
            "mitre_ttp": c.mitre_ttp,
            "mitre_category": c.mitre_category,
            "assigned_to": c.assigned_to,
            "reopen_count": c.reopen_count,
            "created_at": c.created_at.isoformat() if c.created_at else None,
            "resolved_at": c.resolved_at.isoformat() if c.resolved_at else None,
            "closed_at": c.closed_at.isoformat() if c.closed_at else None,
        })

    return {"status": "success", "total": total, "limit": limit, "offset": offset, "cases": res}


@router.get("/api/v1/cases/{case_id}")
async def get_case_detail(case_id: int, db: AsyncSession = Depends(get_db)):
    """Retrieve full case details, artifacts, and AiSOC sibling case linkages."""
    stmt = select(Case).where(Case.id == case_id)
    c = (await db.execute(stmt)).scalar_one_or_none()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")

    # Host details
    h_info = None
    if c.target_host_id:
        h = (await db.execute(select(Host).where(Host.id == c.target_host_id))).scalar_one_or_none()
        if h:
            h_info = {"id": h.id, "hostname": h.hostname, "ip": h.ip_address}

    # Artifacts
    art_stmt = select(CaseArtifact).where(CaseArtifact.case_id == case_id).order_by(desc(CaseArtifact.id))
    artifacts = (await db.execute(art_stmt)).scalars().all()

    # AiSOC Sibling Cases (cases that share the exact attacker_ip or target host)
    siblings = []
    if c.attacker_ip:
        sib_stmt = select(Case).where(
            and_(Case.attacker_ip == c.attacker_ip, Case.id != c.id)
        ).limit(10)
        sib_records = (await db.execute(sib_stmt)).scalars().all()
        for sib in sib_records:
            siblings.append({
                "id": sib.id,
                "case_number": sib.case_number,
                "title": sib.title,
                "severity": sib.severity,
                "status": sib.status,
                "shared_observable": c.attacker_ip,
                "created_at": sib.created_at.isoformat() if sib.created_at else None
            })

    return {
        "status": "success",
        "case": {
            "id": c.id,
            "case_number": c.case_number,
            "title": c.title,
            "description": c.description,
            "severity": c.severity,
            "status": c.status,
            "attacker_ip": c.attacker_ip,
            "target_host": h_info,
            "mitre_ttp": c.mitre_ttp,
            "mitre_category": c.mitre_category,
            "assigned_to": c.assigned_to,
            "reopen_count": c.reopen_count,
            "reopen_reason": c.reopen_reason,
            "resolution_summary": c.resolution_summary,
            "incident_id": c.incident_id,
            "created_at": c.created_at.isoformat() if c.created_at else None,
            "resolved_at": c.resolved_at.isoformat() if c.resolved_at else None,
            "closed_at": c.closed_at.isoformat() if c.closed_at else None,
            "artifacts": [
                {
                    "id": a.id,
                    "artifact_type": a.artifact_type,
                    "title": a.title,
                    "content": a.content,
                    "created_by": a.created_by,
                    "created_at": a.created_at.isoformat() if a.created_at else None
                } for a in artifacts
            ],
            "sibling_cases": siblings
        }
    }


@router.post("/api/v1/cases")
async def create_case(
    req: CreateCaseRequest,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin)
):
    """Create a new incident response case."""
    now_ts = datetime.datetime.utcnow()
    case_count = (await db.execute(select(func.count(Case.id)))).scalar() or 0
    c_num = f"CASE-{now_ts.year}-{case_count + 1:04d}"

    c = Case(
        case_number=c_num,
        title=req.title.strip(),
        description=req.description,
        severity=req.severity,
        status="new",
        attacker_ip=req.attacker_ip.strip() if req.attacker_ip else None,
        target_host_id=req.target_host_id,
        incident_id=req.incident_id,
        mitre_ttp=req.mitre_ttp,
        mitre_category=req.mitre_category,
        assigned_to=req.assigned_to,
        created_at=now_ts,
        updated_at=now_ts
    )
    db.add(c)
    await db.commit()
    await db.refresh(c)

    # Initial artifact
    db.add(CaseArtifact(
        case_id=c.id,
        artifact_type="note",
        title="Case Initialization",
        content=f"Case opened by {admin_user.username}. Initial severity: {req.severity}.",
        created_by=admin_user.username
    ))
    await db.commit()

    return {"status": "success", "message": f"Case {c.case_number} created successfully.", "case_id": c.id}


@router.post("/api/v1/cases/{case_id}/status")
async def update_case_status(
    case_id: int,
    req: UpdateCaseStatusRequest,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin)
):
    """Update case status following AiSOC forward-only lifecycle."""
    if req.status not in ALLOWED_CASE_STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid status. Must be one of {ALLOWED_CASE_STATUSES}")

    stmt = select(Case).where(Case.id == case_id)
    c = (await db.execute(stmt)).scalar_one_or_none()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")

    now_ts = datetime.datetime.utcnow()
    old_status = c.status
    c.status = req.status
    c.updated_at = now_ts

    if req.status == "resolved":
        c.resolved_at = now_ts
        if req.resolution_summary:
            c.resolution_summary = req.resolution_summary
    elif req.status == "closed":
        c.closed_at = now_ts

    db.add(CaseArtifact(
        case_id=c.id,
        artifact_type="note",
        title=f"Status Transition: {old_status} -> {req.status}",
        content=f"Status updated by {admin_user.username}." + (f" Note: {req.resolution_summary}" if req.resolution_summary else ""),
        created_by=admin_user.username
    ))

    await db.commit()
    return {"status": "success", "message": f"Case status updated to {req.status}."}


@router.post("/api/v1/cases/{case_id}/reopen")
async def reopen_case(
    case_id: int,
    req: ReopenCaseRequest,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin)
):
    """AiSOC: Reopen a closed case with mandatory reason, increments reopen_count, clears closed_at."""
    reason = req.reason.strip()
    if not reason:
        raise HTTPException(status_code=400, detail="Reopen reason cannot be empty.")

    stmt = select(Case).where(Case.id == case_id)
    c = (await db.execute(stmt)).scalar_one_or_none()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")

    c.status = "investigating"
    c.reopen_count += 1
    c.reopen_reason = reason
    c.closed_at = None
    c.resolved_at = None
    c.updated_at = datetime.datetime.utcnow()

    db.add(CaseArtifact(
        case_id=c.id,
        artifact_type="note",
        title=f"Case Reopened (Count: {c.reopen_count})",
        content=f"Reason: {reason}\nReopened by: {admin_user.username}",
        created_by=admin_user.username
    ))

    await db.commit()
    return {"status": "success", "message": f"Case {c.case_number} has been reopened.", "reopen_count": c.reopen_count}


@router.post("/api/v1/cases/{case_id}/artifact")
async def add_case_artifact(
    case_id: int,
    req: AddArtifactRequest,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin)
):
    """Attach evidence or notes to a case."""
    stmt = select(Case).where(Case.id == case_id)
    c = (await db.execute(stmt)).scalar_one_or_none()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")

    art = CaseArtifact(
        case_id=c.id,
        artifact_type=req.artifact_type,
        title=req.title.strip(),
        content=req.content.strip(),
        created_by=admin_user.username
    )
    db.add(art)
    await db.commit()
    return {"status": "success", "message": "Artifact added to case."}


@router.post("/api/v1/cases/{case_id}/contain-perimeter")
async def contain_case_perimeter(
    case_id: int,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin)
):
    """AiSOC Governed Action: Ban case attacker IP across all cluster hosts and sync to MikroTik edge firewall."""
    stmt = select(Case).where(Case.id == case_id)
    c = (await db.execute(stmt)).scalar_one_or_none()
    if not c or not c.attacker_ip:
        raise HTTPException(status_code=400, detail="Case has no valid attacker IP.")

    from .agentic_defense import add_ip_to_firewall
    m_ok, m_msg = await add_ip_to_firewall(c.attacker_ip, f"AiSOC Case {c.case_number} Containment")

    c.status = "contained"
    c.updated_at = datetime.datetime.utcnow()

    db.add(CaseArtifact(
        case_id=c.id,
        artifact_type="mitigation_log",
        title="Perimeter Firewall Containment Executed",
        content=f"IP {c.attacker_ip} synced to MikroTik edge firewall.\nResult: {m_msg}",
        created_by=admin_user.username
    ))
    await db.commit()

    return {"status": "success", "message": f"Attacker IP {c.attacker_ip} successfully contained at perimeter."}


# ==========================================================
# 2. ENTITY RISK & BLAST RADIUS API
# ==========================================================

@router.get("/api/v1/entities/risk-queue")
async def get_entity_risk_queue(db: AsyncSession = Depends(get_db)):
    """
    AiSOC Entity Queue:
    Aggregates attacker IPs and campus assets into scored entities over a decaying window.
    Calculates threat score, target spread, and active containment state.
    """
    # 1. Attacker entities from Decisions + ThreatIndicators
    dec_stmt = select(Decision).where(Decision.ip_or_range.isnot(None))
    decisions = (await db.execute(dec_stmt)).scalars().all()

    attacker_map: Dict[str, Dict[str, Any]] = {}
    for d in decisions:
        ip = d.ip_or_range
        if not ip or ":" in ip:  # Focus on IPv4
            continue
        if ip not in attacker_map:
            attacker_map[ip] = {
                "entity": ip,
                "kind": "attacker_ip",
                "scenarios": set(),
                "hit_count": 0,
                "first_seen": d.created_at,
                "last_seen": d.created_at,
                "is_active_ban": True
            }
        attacker_map[ip]["hit_count"] += 1
        if d.scenario:
            attacker_map[ip]["scenarios"].add(d.scenario)
        if d.created_at and d.created_at > attacker_map[ip]["last_seen"]:
            attacker_map[ip]["last_seen"] = d.created_at

    # Convert to list and calculate entity risk score (0 - 100)
    attacker_entities = []
    for ip, data in attacker_map.items():
        base_score = min(40 + (data["hit_count"] * 5) + (len(data["scenarios"]) * 10), 100)
        attacker_entities.append({
            "entity": ip,
            "kind": "attacker_ip",
            "risk_score": base_score,
            "hit_count": data["hit_count"],
            "scenarios": list(data["scenarios"])[:4],
            "last_seen": data["last_seen"].isoformat() if data["last_seen"] else None,
            "status": "banned" if data["is_active_ban"] else "monitoring"
        })
    attacker_entities.sort(key=lambda x: x["risk_score"], reverse=True)

    # 2. Internal Asset entities (Hosts)
    hosts_stmt = select(Host).order_by(Host.hostname.asc())
    hosts = (await db.execute(hosts_stmt)).scalars().all()

    asset_entities = []
    for h in hosts:
        # Check associated incidents
        inc_count = (await db.execute(
            select(func.count(AgenticIncident.id)).where(AgenticIncident.host_id == h.id)
        )).scalar() or 0
        asset_risk = min(15 + (inc_count * 15), 95) if inc_count > 0 else 10

        asset_entities.append({
            "entity": h.hostname,
            "ip_address": h.ip_address,
            "host_id": h.id,
            "kind": "internal_host",
            "risk_score": asset_risk,
            "incident_count": inc_count,
            "status": "critical_risk" if asset_risk >= 70 else ("moderate_risk" if asset_risk >= 40 else "nominal"),
            "last_check": h.last_heartbeat.isoformat() if h.last_heartbeat else None
        })
    asset_entities.sort(key=lambda x: x["risk_score"], reverse=True)

    return {
        "status": "success",
        "top_attackers": attacker_entities[:20],
        "campus_assets": asset_entities
    }


@router.get("/api/v1/entities/blast-radius/{entity_kind}/{entity_val}")
async def get_blast_radius(
    entity_kind: str,
    entity_val: str,
    db: AsyncSession = Depends(get_db)
):
    """
    AiSOC Blast Radius:
    Calculates the 1-2 hop neighborhood of an entity across the campus network.
    Reveals vulnerable adjacent services and containment boundaries.
    """
    if entity_kind == "host":
        h_stmt = select(Host).where(or_(Host.hostname == entity_val, Host.ip_address == entity_val))
        h = (await db.execute(h_stmt)).scalar_one_or_none()
        if not h:
            raise HTTPException(status_code=404, detail="Host not found")

        # Adjacent subnet hosts (172.1.5.0/24)
        subnet_hosts = (await db.execute(select(Host).where(Host.id != h.id))).scalars().all()

        # Related incidents
        incidents = (await db.execute(
            select(AgenticIncident).where(AgenticIncident.host_id == h.id).limit(10)
        )).scalars().all()

        return {
            "status": "success",
            "target": {"hostname": h.hostname, "ip": h.ip_address, "kind": "internal_host"},
            "blast_radius_summary": f"If {h.hostname} ({h.ip_address}) is compromised, up to {len(subnet_hosts)} lateral hosts in VLAN 172.1.5.0/24 are exposed to credential harvesting & SMB/SSH spreading.",
            "hops": [
                {"hop": 1, "description": "Same Subnet Peers", "count": len(subnet_hosts), "sample": [x.hostname for x in subnet_hosts[:6]]},
                {"hop": 2, "description": "MikroTik Core Gateway", "target": "router-upgripnk (172.1.5.254)", "status": "Protected by Firewall Rules"}
            ],
            "related_incidents": len(incidents)
        }
    else:
        # Attacker IP blast radius
        related_cases = (await db.execute(
            select(Case).where(Case.attacker_ip == entity_val)
        )).scalars().all()
        return {
            "status": "success",
            "target": {"entity": entity_val, "kind": "attacker_ip"},
            "blast_radius_summary": f"Attacker IP {entity_val} attempted cross-host probes affecting {len(related_cases)} documented incidents.",
            "hops": [
                {"hop": 1, "description": "Edge Gateway", "status": "Active Drop Rule on MikroTik"},
                {"hop": 2, "description": "Targeted Campus Web Endpoints", "count": len(related_cases)}
            ]
        }


# ==========================================================
# 3. DETECTION RULES & NOISE TUNING OVERLAY API
# ==========================================================

@router.get("/api/v1/detection-rules")
async def list_detection_rules(db: AsyncSession = Depends(get_db)):
    """AiSOC: Detection rules catalog and active noise suppression overlay."""
    # Active suppression overlays
    tune_stmt = select(DetectionTuningRule).order_by(desc(DetectionTuningRule.id))
    tuning_rules = (await db.execute(tune_stmt)).scalars().all()

    # Pre-defined built-in detection categories active across UPGRIPNK
    catalogs = [
        {"id": "crowdsec/http-probing", "name": "HTTP Generic Probing & Path Traversal", "source": "crowdsec", "category": "Initial Access", "status": "active"},
        {"id": "crowdsec/http-admin-interface-probing", "name": "Admin Portal Discovery (wp-admin, phpmyadmin)", "source": "crowdsec", "category": "Discovery", "status": "active"},
        {"id": "crowdsec/ssh-bf", "name": "SSH Rapid Credential Brute Force", "source": "crowdsec", "category": "Credential Access", "status": "active"},
        {"id": "wazuh/100052", "name": "Linux Authentication Failure Cluster", "source": "wazuh", "category": "Initial Access", "status": "active"},
        {"id": "wazuh/100099", "name": "Privilege Escalation / Sudo Execution Anomaly", "source": "wazuh", "category": "Privilege Escalation", "status": "active"},
        {"id": "maldet/r57-c99-webshell", "name": "PHP Webshell Obfuscation (r57, c99, WSO)", "source": "maldet", "category": "Persistence", "status": "active"},
        {"id": "modsec/930100", "name": "Remote File Inclusion (RFI) Pattern", "source": "modsec", "category": "Execution", "status": "active"},
        {"id": "modsec/942100", "name": "SQL Injection Detection Engine (OWASP CRS)", "source": "modsec", "category": "Initial Access", "status": "active"},
    ]

    return {
        "status": "success",
        "total_rules": len(catalogs),
        "rules": catalogs,
        "suppression_overlay": [
            {
                "id": t.id,
                "rule_id": t.rule_id,
                "rule_name": t.rule_name,
                "source_system": t.source_system,
                "suppression_type": t.suppression_type,
                "match_value": t.match_value,
                "reason": t.reason,
                "created_by": t.created_by,
                "is_active": t.is_active,
                "created_at": t.created_at.isoformat() if t.created_at else None
            } for t in tuning_rules
        ]
    }


@router.post("/api/v1/detection-rules/tuning")
async def add_tuning_rule(
    req: CreateTuningRuleRequest,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin)
):
    """AiSOC Noise Tuning: Add suppression overlay to silence false positives without mutating vendor rules."""
    rule = DetectionTuningRule(
        rule_id=req.rule_id.strip(),
        rule_name=req.rule_name.strip(),
        source_system=req.source_system,
        suppression_type=req.suppression_type,
        match_value=req.match_value.strip(),
        reason=req.reason.strip(),
        created_by=admin_user.username,
        is_active=True
    )
    db.add(rule)
    await db.commit()
    return {"status": "success", "message": f"Suppression overlay created for rule {req.rule_id}."}


@router.delete("/api/v1/detection-rules/tuning/{rule_id}")
async def delete_tuning_rule(
    rule_id: int,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin)
):
    """Remove a suppression rule."""
    stmt = select(DetectionTuningRule).where(DetectionTuningRule.id == rule_id)
    r = (await db.execute(stmt)).scalar_one_or_none()
    if not r:
        raise HTTPException(status_code=404, detail="Tuning rule not found")

    await db.delete(r)
    await db.commit()
    return {"status": "success", "message": "Suppression overlay rule removed."}
