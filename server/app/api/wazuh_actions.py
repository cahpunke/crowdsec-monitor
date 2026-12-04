from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from ..database import get_db
from ..models import Host, AuditLog
from ..services.task_manager import queue_task

router = APIRouter(prefix="/api/v1/wazuh-actions", tags=["wazuh_actions"])

class FileActionRequest(BaseModel):
    host_id: int
    file_path: str

class HostIsolationRequest(BaseModel):
    host_id: int
    reason: Optional[str] = "Emergency containment by NOC"

@router.post("/quarantine-file")
async def api_quarantine_file(req: FileActionRequest, db: AsyncSession = Depends(get_db)):
    """Mengarantina file berbahaya (misal webshell PHP) dengan mengubah izin menjadi 0000 dan memindahkannya ke safe quarantine."""
    clean_path = req.file_path.strip()
    if not clean_path:
        raise HTTPException(status_code=400, detail="Path file tidak boleh kosong.")

    payload = {"file_path": clean_path}
    task = await queue_task(db, req.host_id, "quarantine_file", payload)

    audit = AuditLog(
        action="wazuh_quarantine_file",
        target_info=f"Host ID {req.host_id}: File {clean_path}",
        username="admin"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "message": f"Instruksi karantina file {clean_path} telah dikirim ke host (Task #{task.id}).",
        "task_id": task.id
    }

@router.post("/delete-file")
async def api_delete_file(req: FileActionRequest, db: AsyncSession = Depends(get_db)):
    """Menghapus permanen file webshell atau malware yang terkonfirmasi berbahaya."""
    clean_path = req.file_path.strip()
    if not clean_path:
        raise HTTPException(status_code=400, detail="Path file tidak boleh kosong.")

    payload = {"file_path": clean_path}
    task = await queue_task(db, req.host_id, "delete_file", payload)

    audit = AuditLog(
        action="wazuh_delete_file",
        target_info=f"Host ID {req.host_id}: Delete File {clean_path}",
        username="admin"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "message": f"Instruksi penghapusan file {clean_path} telah dikirim ke host (Task #{task.id}).",
        "task_id": task.id
    }

@router.post("/isolate-host")
async def api_isolate_host(req: HostIsolationRequest, db: AsyncSession = Depends(get_db)):
    """Mengisolasi server dari jaringan (Emergency Containment) saat terjadi infeksi aktif."""
    payload = {"reason": req.reason}
    task = await queue_task(db, req.host_id, "isolate_host", payload)

    audit = AuditLog(
        action="wazuh_isolate_host",
        target_info=f"Isolate Host ID {req.host_id} (Reason: {req.reason})",
        username="admin"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "message": f"Instruksi isolasi darurat telah dikirim ke Host ID {req.host_id} (Task #{task.id}).",
        "task_id": task.id
    }

@router.post("/unisolate-host")
async def api_unisolate_host(req: HostIsolationRequest, db: AsyncSession = Depends(get_db)):
    """Memulihkan kembali koneksi normal server setelah ancaman dinetralisir."""
    payload = {}
    task = await queue_task(db, req.host_id, "unisolate_host", payload)

    audit = AuditLog(
        action="wazuh_unisolate_host",
        target_info=f"Unisolate Host ID {req.host_id}",
        username="admin"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "message": f"Instruksi pemulihan jaringan telah dikirim ke Host ID {req.host_id} (Task #{task.id}).",
        "task_id": task.id
    }

