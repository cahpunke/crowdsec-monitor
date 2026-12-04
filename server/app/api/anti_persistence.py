import logging
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from concurrent.futures import ThreadPoolExecutor

from ..database import get_db
from ..models import Host, AuditLog
import sys
import os

# Import core audit & remediation logic from the central sentinel engine
sys.path.append("/home/noc/rektorat")
import anti_persistence_sentinel as sentinel

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/anti-persistence", tags=["anti-persistence"])

class RemediateRequest(BaseModel):
    host_id: Optional[int] = None
    ip_address: Optional[str] = None
    remediate_all: Optional[bool] = False

class ScanRequest(BaseModel):
    host_id: Optional[int] = None
    ip_address: Optional[str] = None

class IndicatorRequest(BaseModel):
    type: str  # 'ip' atau 'domain'
    value: str

@router.get("/indicators")
async def get_threat_indicators():
    """Mengambil daftar seluruh IP dan domain C2 yang dicurigai."""
    try:
        data = sentinel.load_threat_indicators()
        return {"status": "success", "indicators": data}
    except Exception as e:
        logger.error(f"Error loading indicators: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/indicators")
async def add_indicator(req: IndicatorRequest, db: AsyncSession = Depends(get_db)):
    """Menambahkan IP atau Domain C2 baru yang dicurigai secara manual."""
    try:
        ok, msg = sentinel.add_threat_indicator(req.type, req.value)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)

        audit = AuditLog(
            username="admin",
            action="ADD_C2_INDICATOR",
            target_info=f"Added {req.type.upper()}: {req.value} to C2 Threat Indicators"
        )
        db.add(audit)
        await db.commit()

        data = sentinel.load_threat_indicators()
        return {"status": "success", "message": msg, "indicators": data}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error adding indicator: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@router.delete("/indicators")
async def remove_indicator(req: IndicatorRequest, db: AsyncSession = Depends(get_db)):
    """Menghapus IP atau Domain C2 dari daftar pantauan."""
    try:
        ok, msg = sentinel.remove_threat_indicator(req.type, req.value)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)

        audit = AuditLog(
            username="admin",
            action="REMOVE_C2_INDICATOR",
            target_info=f"Removed {req.type.upper()}: {req.value} from C2 Threat Indicators"
        )
        db.add(audit)
        await db.commit()

        data = sentinel.load_threat_indicators()
        return {"status": "success", "message": msg, "indicators": data}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error removing indicator: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/status")
async def get_all_hosts_status(db: AsyncSession = Depends(get_db)):
    """Menampilkan audit ringkas persistensi malware pada seluruh host terdaftar."""
    try:
        hosts_data = sentinel.get_db_hosts()
        indicators = sentinel.load_threat_indicators()
        results = []
        with ThreadPoolExecutor(max_workers=6) as ex:
            futures = [ex.submit(sentinel.audit_host, h, indicators) for h in hosts_data]
            for f in futures:
                results.append(f.result())

        total = len(results)
        clean_count = sum(1 for r in results if r["status"] == "CLEAN")
        infected_count = sum(1 for r in results if r["status"] == "INFECTED")
        error_count = total - clean_count - infected_count

        return {
            "status": "success",
            "summary": {
                "total": total,
                "clean": clean_count,
                "infected": infected_count,
                "error": error_count
            },
            "indicators": indicators,
            "hosts": results
        }
    except Exception as e:
        logger.error(f"Error checking anti-persistence status: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/scan")
async def scan_hosts(req: ScanRequest, db: AsyncSession = Depends(get_db)):
    """Menjalankan scan audit mendalam pada host tertentu atau seluruh host."""
    try:
        all_hosts = sentinel.get_db_hosts()
        indicators = sentinel.load_threat_indicators()
        target_hosts = []
        for h in all_hosts:
            if req.ip_address and h[2] != req.ip_address:
                continue
            if req.host_id and h[0] != req.host_id:
                continue
            target_hosts.append(h)

        if not target_hosts:
            raise HTTPException(status_code=404, detail="Host target tidak ditemukan.")

        results = []
        with ThreadPoolExecutor(max_workers=5) as ex:
            futures = [ex.submit(sentinel.audit_host, h, indicators) for h in target_hosts]
            for f in futures:
                results.append(f.result())

        return {
            "status": "success",
            "count": len(results),
            "results": results
        }
    except Exception as e:
        logger.error(f"Error in scan_hosts: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/remediate")
async def remediate_hosts(req: RemediateRequest, db: AsyncSession = Depends(get_db)):
    """Mengeksekusi pembasmian otomatis persistensi malware (.bashrc, cron, systemd, biner)."""
    try:
        all_hosts = sentinel.get_db_hosts()
        target_hosts = []
        for h in all_hosts:
            if not req.remediate_all:
                if req.ip_address and h[2] != req.ip_address:
                    continue
                if req.host_id and h[0] != req.host_id:
                    continue
            target_hosts.append(h)

        if not target_hosts:
            raise HTTPException(status_code=404, detail="Tidak ada host target untuk diremediasi.")

        cleanup_script = sentinel.generate_bash_cleanup_script()
        results = []
        with ThreadPoolExecutor(max_workers=4) as ex:
            futures = [ex.submit(sentinel.remediate_host, h, cleanup_script) for h in target_hosts]
            for f in futures:
                results.append(f.result())

        audit = AuditLog(
            username="admin",
            action="ANTI_PERSISTENCE_REMEDIATE",
            target_info=f"Remediated {len(results)} hosts (remediate_all={req.remediate_all}, target={req.ip_address or req.host_id})"
        )
        db.add(audit)
        await db.commit()

        return {
            "status": "success",
            "message": f"Remediasi tuntas dijalankan pada {len(results)} host.",
            "results": results
        }
    except Exception as e:
        logger.error(f"Error in remediate_hosts: {e}")
        raise HTTPException(status_code=500, detail=str(e))
