import datetime
import hashlib
import json
import logging
import re
import jwt
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update, delete
from ..config import settings
from ..database import get_db
from ..models import Host, Decision, Alert, Bouncer, TaskQueue, AuditLog, HostCollection, MalwareDetection
from ..schemas import (
    AgentRegisterRequest, AgentRegisterResponse,
    AgentHeartbeatRequest, AgentHeartbeatResponse, AgentTaskItem,
    AgentTaskResultRequest
)
from ..services.telegram import notify_new_ban, notify_host_recovered

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/agent", tags=["agent"])

def create_agent_token(hostname: str, ip: str) -> str:
    payload = {
        "sub": hostname,
        "ip": ip,
        "created_at": datetime.datetime.utcnow().isoformat()
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm="HS256")

def verify_agent_token(token: str, hostname: str) -> bool:
    try:
        data = jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256"])
        return data.get("sub") == hostname
    except Exception:
        return False

@router.post("/register", response_model=AgentRegisterResponse)
async def register_agent(req: AgentRegisterRequest, db: AsyncSession = Depends(get_db)):
    if req.enrollment_token != settings.ENROLLMENT_TOKEN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid enrollment token."
        )

    agent_token = create_agent_token(req.hostname, req.ip_address)
    token_hash = hashlib.sha256(agent_token.encode()).hexdigest()

    # Check if host exists
    stmt = select(Host).where(Host.hostname == req.hostname)
    res = await db.execute(stmt)
    host = res.scalar_one_or_none()

    if host:
        host.ip_address = req.ip_address
        host.crowdsec_version = req.crowdsec_version
        host.os_info = req.os_info
        host.token_hash = token_hash
        host.status = "online"
        host.last_heartbeat = datetime.datetime.utcnow()
    else:
        host = Host(
            hostname=req.hostname,
            ip_address=req.ip_address,
            crowdsec_version=req.crowdsec_version,
            os_info=req.os_info,
            token_hash=token_hash,
            status="online",
            registered_at=datetime.datetime.utcnow(),
            last_heartbeat=datetime.datetime.utcnow()
        )
        db.add(host)

    audit = AuditLog(
        action="AGENT_REGISTERED",
        target_info=f"Host {req.hostname} ({req.ip_address})"
    )
    db.add(audit)

    await db.commit()
    await db.refresh(host)
    logger.info(f"Host registered successfully: {req.hostname} (ID={host.id})")

    return AgentRegisterResponse(
        status="registered",
        host_id=host.id,
        agent_token=agent_token,
        message=f"Host {req.hostname} successfully registered with Central NOC."
    )

@router.post("/heartbeat", response_model=AgentHeartbeatResponse)
async def agent_heartbeat(req: AgentHeartbeatRequest, db: AsyncSession = Depends(get_db)):
    if not verify_agent_token(req.agent_token, req.hostname):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent token")

    stmt = select(Host).where(Host.hostname == req.hostname)
    res = await db.execute(stmt)
    host = res.scalar_one_or_none()

    if not host:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Host not registered")

    was_offline = (host.status == "offline")
    host.status = "online"
    host.last_heartbeat = datetime.datetime.utcnow()
    if req.ip_address:
        host.ip_address = req.ip_address
    if req.crowdsec_version:
        host.crowdsec_version = req.crowdsec_version
    host.cpu_usage = req.cpu_usage or 0.0
    host.memory_usage = req.memory_usage or 0.0

    # Sync Wazuh status
    if req.wazuh:
        if req.wazuh.installed:
            host.wazuh_installed = True
            host.wazuh_status = req.wazuh.status or "active"
            if req.wazuh.version:
                host.wazuh_version = req.wazuh.version
            if req.wazuh.manager_ip:
                host.wazuh_manager_ip = req.wazuh.manager_ip
            if req.wazuh.agent_id:
                if req.wazuh.agent_id == "001" and host.ip_address != "172.1.5.32" and "upgripnk" not in host.hostname.lower():
                    pass
                else:
                    host.wazuh_agent_id = req.wazuh.agent_id
        elif not host.wazuh_agent_id:
            host.wazuh_installed = False
            host.wazuh_status = "not_installed"

        if req.wazuh.last_syscheck:
            try:
                host.wazuh_last_syscheck = datetime.datetime.fromisoformat(req.wazuh.last_syscheck)
            except Exception:
                pass

    # Sync Maldet + ClamAV status
    if req.maldet:
        host.maldet_installed = req.maldet.installed
        if req.maldet.version:
            host.maldet_version = req.maldet.version
        host.clamav_installed = req.maldet.clamav_installed
        if req.maldet.clamav_version:
            host.clamav_version = req.maldet.clamav_version
        host.maldet_monitor_active = req.maldet.inotify_active
        host.maldet_quarantine_count = req.maldet.quarantine_hits or 0
        if req.maldet.last_scan:
            try:
                host.maldet_last_scan = datetime.datetime.fromisoformat(req.maldet.last_scan)
            except Exception:
                try:
                    s = str(req.maldet.last_scan).strip()
                    m = re.search(r'(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):?(\d{2})?', s)
                    if m:
                        host.maldet_last_scan = datetime.datetime(
                            int(m.group(1)), int(m.group(2)), int(m.group(3)),
                            int(m.group(4)), int(m.group(5)), int(m.group(6) or 0)
                        )
                except Exception:
                    pass
        if req.maldet.web_paths:
            host.maldet_web_paths = json.dumps(req.maldet.web_paths)
        if req.maldet.recent_hits:
            hits_data = [h.model_dump() if hasattr(h, "model_dump") else h.dict() for h in req.maldet.recent_hits]
            host.maldet_recent_hits = json.dumps(hits_data)

            # Record in MalwareDetection table
            try:
                for h in req.maldet.recent_hits:
                    f_path = (h.file_path or "").strip()
                    if not f_path:
                        continue
                    stmt_chk = select(MalwareDetection).where(
                        MalwareDetection.host_id == host.id,
                        MalwareDetection.file_path == f_path
                    ).limit(1)
                    res_chk = await db.execute(stmt_chk)
                    if not res_chk.scalars().first():
                        det = MalwareDetection(
                            host_id=host.id,
                            file_path=f_path,
                            signature_name=h.signature or "Malware.Generic",
                            scanner="maldet+clamav",
                            quarantined=h.quarantined,
                            quarantine_path=h.quarantine_path,
                            attacker_ip=h.attacker_ip,
                            crowdsec_banned=bool(h.attacker_ip),
                            detected_at=datetime.datetime.utcnow()
                        )
                        db.add(det)
            except Exception as e:
                logger.error(f"Error recording malware detections for {host.hostname}: {e}")

    # Commit host heartbeat immediately to guarantee online state
    await db.commit()

    if was_offline:
        try:
            await notify_host_recovered(host.hostname, host.ip_address)
        except Exception as e:
            logger.error(f"Error in notify_host_recovered: {e}")

    # 1. Sync Decisions (Active Bans)
    current_ips = set()
    seen_in_batch = set()
    for d in req.decisions:
        ip_val = (d.value or "").strip()
        if not ip_val:
            continue

        scenario_val = (d.scenario or "custom").strip()
        batch_key = (ip_val, scenario_val)
        if batch_key in seen_in_batch:
            continue
        seen_in_batch.add(batch_key)
        current_ips.add(ip_val)

        try:
            d_stmt = select(Decision).where(
                Decision.host_id == host.id,
                Decision.ip_or_range == ip_val,
                Decision.scenario == scenario_val
            ).limit(1)
            d_res = await db.execute(d_stmt)
            existing_dec = d_res.scalars().first()

            if existing_dec:
                if not existing_dec.is_active or (d.duration and d.duration != existing_dec.duration):
                    existing_dec.is_active = True
                    existing_dec.duration = d.duration or existing_dec.duration
                    existing_dec.updated_at = datetime.datetime.utcnow()
            else:
                new_dec = Decision(
                    host_id=host.id,
                    crowdsec_decision_id=d.id,
                    ip_or_range=ip_val,
                    action=d.type or "ban",
                    origin=d.origin or "crowdsec",
                    scenario=scenario_val,
                    duration=d.duration or "4h",
                    is_active=True,
                    created_at=datetime.datetime.utcnow(),
                    updated_at=datetime.datetime.utcnow()
                )
                db.add(new_dec)
                await notify_new_ban(host.hostname, ip_val, scenario_val, d.duration or "4h")
        except Exception as e:
            logger.error(f"Error syncing decision for {ip_val} on {host.hostname}: {e}")

    try:
        # Deactivate decisions no longer reported by host (only for crowdsec-reported origin, preserving AI & manual bans)
        if current_ips:
            stmt_deact = update(Decision).where(
                Decision.host_id == host.id,
                Decision.is_active == True,
                Decision.origin == "crowdsec",
                ~Decision.ip_or_range.in_(current_ips)
            ).values(is_active=False)
            await db.execute(stmt_deact)
        else:
            stmt_deact_all = update(Decision).where(
                Decision.host_id == host.id,
                Decision.is_active == True,
                Decision.origin == "crowdsec"
            ).values(is_active=False)
            await db.execute(stmt_deact_all)
        await db.commit()
    except Exception as e:
        logger.error(f"Error deactivating old decisions: {e}")
        await db.rollback()

    # 2. Sync Bouncers
    seen_bouncers = set()
    for b in req.bouncers:
        b_name = (b.name or "").strip()
        if not b_name or b_name in seen_bouncers:
            continue
        seen_bouncers.add(b_name)

        try:
            b_stmt = select(Bouncer).where(Bouncer.host_id == host.id, Bouncer.name == b_name).limit(1)
            b_res = await db.execute(b_stmt)
            bouncer = b_res.scalars().first()
            if bouncer:
                bouncer.bouncer_type = b.type or bouncer.bouncer_type
                bouncer.ip_address = b.ip_address or bouncer.ip_address
                bouncer.is_revoked = b.revoked
                bouncer.status = "healthy" if not b.revoked else "revoked"
                bouncer.last_pull = datetime.datetime.utcnow()
            else:
                bouncer = Bouncer(
                    host_id=host.id,
                    name=b_name,
                    bouncer_type=b.type or "custom",
                    ip_address=b.ip_address,
                    is_revoked=b.revoked,
                    status="healthy",
                    last_pull=datetime.datetime.utcnow()
                )
                db.add(bouncer)
            await db.commit()
        except Exception as e:
            logger.error(f"Error syncing bouncer {b_name}: {e}")
            await db.rollback()

    # 3. Sync Collections
    if req.collections:
        seen_collections = set()
        for col in req.collections:
            raw_name = (col.name or "").strip()
            if not raw_name:
                continue
            col_name = raw_name
            if col_name.endswith(".yaml") or col_name.endswith(".yml"):
                col_name = col_name.rsplit(".", 1)[0]
            if "/" not in col_name:
                col_name = f"crowdsecurity/{col_name}"
            if col_name in seen_collections:
                continue
            seen_collections.add(col_name)
            try:
                c_stmt = select(HostCollection).where(
                    HostCollection.host_id == host.id,
                    HostCollection.name == col_name
                ).limit(1)
                c_res = await db.execute(c_stmt)
                hc = c_res.scalars().first()
                if hc:
                    hc.status = col.status or "enabled"
                    if col.version:
                        hc.version = col.version
                    if col.description:
                        hc.description = col.description
                    hc.updated_at = datetime.datetime.utcnow()
                else:
                    hc = HostCollection(
                        host_id=host.id,
                        name=col_name,
                        status=col.status or "enabled",
                        version=col.version or "",
                        description=col.description or "",
                        installed_at=datetime.datetime.utcnow(),
                        updated_at=datetime.datetime.utcnow()
                    )
                    db.add(hc)
                await db.commit()
            except Exception as e:
                logger.error(f"Error syncing collection {col_name}: {e}")
                await db.rollback()

        # Remove collections that were uninstalled
        if seen_collections:
            try:
                del_stmt = delete(HostCollection).where(
                    HostCollection.host_id == host.id,
                    ~HostCollection.name.in_(seen_collections)
                )
                await db.execute(del_stmt)
                await db.commit()
            except Exception as e:
                logger.error(f"Error cleaning uninstalled collections: {e}")
                await db.rollback()

    # 4. Process Pending Tasks for this Agent
    t_stmt = select(TaskQueue).where(
        TaskQueue.host_id == host.id,
        TaskQueue.status == "pending"
    ).order_by(TaskQueue.created_at.asc())
    t_res = await db.execute(t_stmt)
    pending_tasks = t_res.scalars().all()

    tasks_to_send = []
    for t in pending_tasks:
        t.status = "in_progress"
        t.updated_at = datetime.datetime.utcnow()
        try:
            p_dict = json.loads(t.payload)
        except Exception:
            p_dict = {}
        tasks_to_send.append(AgentTaskItem(
            id=t.id,
            task_type=t.task_type,
            payload=p_dict
        ))

    await db.commit()

    return AgentHeartbeatResponse(
        status="ok",
        pending_tasks=tasks_to_send
    )

@router.post("/task-result")
async def report_task_result(req: AgentTaskResultRequest, db: AsyncSession = Depends(get_db)):
    stmt = select(TaskQueue).where(TaskQueue.id == req.task_id)
    res = await db.execute(stmt)
    task = res.scalar_one_or_none()

    if not task:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found")

    task.status = req.status
    task.result = req.result
    task.updated_at = datetime.datetime.utcnow()

    # If unban was successful, mark decision inactive locally immediately
    if task.task_type == "unban_ip" and req.status == "completed":
        try:
            payload = json.loads(task.payload)
            target_ip = payload.get("ip")
            if target_ip:
                stmt_dec = update(Decision).where(
                    Decision.host_id == task.host_id,
                    Decision.ip_or_range == target_ip
                ).values(is_active=False)
                await db.execute(stmt_dec)
        except Exception as e:
            logger.error(f"Error updating local decision on unban: {e}")

    # If maldet_scan completed, update host last_scan timestamp
    if task.task_type == "maldet_scan":
        try:
            stmt_h = update(Host).where(Host.id == task.host_id).values(
                maldet_last_scan=datetime.datetime.now()
            )
            await db.execute(stmt_h)
        except Exception as e:
            logger.error(f"Error updating host maldet_last_scan: {e}")

    await db.commit()
    logger.info(f"Task {req.task_id} marked as {req.status} with result: {req.result}")
    return {"status": "ok", "message": f"Task {req.task_id} updated"}
