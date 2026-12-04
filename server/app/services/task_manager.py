import json
import logging
from typing import Optional, List
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from ..models import TaskQueue, Host, AuditLog

logger = logging.getLogger(__name__)

async def queue_task(db: AsyncSession, host_id: int, task_type: str, payload: dict, username: str = "admin") -> TaskQueue:
    task = TaskQueue(
        host_id=host_id,
        task_type=task_type,
        payload=json.dumps(payload),
        status="pending"
    )
    db.add(task)
    
    # Audit log
    audit = AuditLog(
        username=username,
        action=f"QUEUE_TASK_{task_type.upper()}",
        target_info=f"Host ID {host_id} with payload {payload}"
    )
    db.add(audit)
    
    await db.commit()
    await db.refresh(task)
    logger.info(f"Queued task {task_type} (id={task.id}) for host {host_id}")
    return task

async def queue_unban(db: AsyncSession, ip: str, host_id: Optional[int] = None, username: str = "admin") -> List[TaskQueue]:
    tasks = []
    if host_id:
        target_hosts = [host_id]
    else:
        # Unban on all active hosts
        stmt = select(Host.id).where(Host.status != "offline")
        res = await db.execute(stmt)
        target_hosts = res.scalars().all()

    for h_id in target_hosts:
        t = await queue_task(db, h_id, "unban_ip", {"ip": ip}, username=username)
        tasks.append(t)
    return tasks

async def queue_manual_ban(db: AsyncSession, ip: str, duration: str = "4h", reason: str = "Manual ban by NOC", host_id: Optional[int] = None, username: str = "admin") -> List[TaskQueue]:
    tasks = []
    if host_id:
        target_hosts = [host_id]
    else:
        stmt = select(Host.id).where(Host.status != "offline")
        res = await db.execute(stmt)
        target_hosts = res.scalars().all()

    for h_id in target_hosts:
        t = await queue_task(db, h_id, "ban_ip", {"ip": ip, "duration": duration, "reason": reason}, username=username)
        tasks.append(t)
    return tasks

async def queue_install_collection(db: AsyncSession, host_id: int, collection_name: str, username: str = "admin") -> TaskQueue:
    return await queue_task(
        db, host_id, "install_collection",
        {"collection": collection_name},
        username=username
    )

async def queue_remove_collection(db: AsyncSession, host_id: int, collection_name: str, username: str = "admin") -> TaskQueue:
    return await queue_task(
        db, host_id, "remove_collection",
        {"collection": collection_name},
        username=username
    )

async def queue_upgrade_collection(db: AsyncSession, host_id: int, collection_name: str, username: str = "admin") -> TaskQueue:
    return await queue_task(
        db, host_id, "upgrade_collection",
        {"collection": collection_name},
        username=username
    )

async def queue_wazuh_action(db: AsyncSession, host_id: int, action: str, manager_ip: Optional[str] = None, username: str = "admin") -> TaskQueue:
    task_type_map = {
        "install": "wazuh_install",
        "wazuh_install": "wazuh_install",
        "restart": "wazuh_restart",
        "wazuh_restart": "wazuh_restart",
        "fim_scan": "wazuh_fim_scan",
        "wazuh_fim_scan": "wazuh_fim_scan",
        "sync_crowdsec": "wazuh_sync_crowdsec",
        "wazuh_sync_crowdsec": "wazuh_sync_crowdsec"
    }
    task_type = task_type_map.get(action, action if action.startswith("wazuh_") else f"wazuh_{action}")
    payload = {"manager_ip": manager_ip} if manager_ip else {}
    return await queue_task(
        db, host_id, task_type,
        payload,
        username=username
    )
