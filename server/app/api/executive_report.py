import datetime
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc, and_

from ..database import get_db
from ..models import Host, Decision, WazuhAlert, Bouncer, TaskQueue
from ..services.attack_taxonomy import classify_scenario

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])

@router.get("/executive")
async def api_executive_report_data(db: AsyncSession = Depends(get_db)):
    """Menyediakan dataset komprehensif untuk Laporan Eksekutif Keamanan Siber Rektorat."""
    # 1. Host Health & Uptime
    hosts_res = await db.execute(select(Host).order_by(Host.id))
    hosts = hosts_res.scalars().all()
    total_hosts = len(hosts)
    online_hosts = sum(1 for h in hosts if h.status == "online")

    # 2. CrowdSec Bans
    active_bans_count = (await db.execute(
        select(func.count(Decision.id)).where(Decision.is_active == True)
    )).scalar() or 0

    total_bans_recorded = (await db.execute(
        select(func.count(Decision.id))
    )).scalar() or 0

    # 3. Top Scenarios
    sc_stmt = (
        select(Decision.scenario, func.count(Decision.id))
        .where(Decision.is_active == True)
        .group_by(Decision.scenario)
        .order_by(desc(func.count(Decision.id)))
        .limit(6)
    )
    sc_res = await db.execute(sc_stmt)
    top_scenarios = [{"scenario": row[0], "count": row[1]} for row in sc_res.fetchall()]

    # 4. Top Targeted Hosts
    target_stmt = (
        select(Host.hostname, func.count(Decision.id))
        .join(Decision, Decision.host_id == Host.id)
        .where(Decision.is_active == True)
        .group_by(Host.hostname)
        .order_by(desc(func.count(Decision.id)))
        .limit(5)
    )
    tgt_res = await db.execute(target_stmt)
    top_targeted_hosts = [{"hostname": row[0], "bans_count": row[1]} for row in tgt_res.fetchall()]

    # 5. Wazuh Alerts Breakdown
    wazuh_total = (await db.execute(select(func.count(WazuhAlert.id)))).scalar() or 0
    wazuh_crit = (await db.execute(select(func.count(WazuhAlert.id)).where(WazuhAlert.level >= 12))).scalar() or 0
    wazuh_high = (await db.execute(select(func.count(WazuhAlert.id)).where(and_(WazuhAlert.level >= 10, WazuhAlert.level < 12)))).scalar() or 0

    # 6. Bouncers
    bouncers_res = await db.execute(select(Bouncer))
    bouncers = bouncers_res.scalars().all()
    healthy_bouncers = sum(1 for b in bouncers if b.status == "healthy")

    # 7. Generated timestamp
    now = datetime.datetime.now()

    return {
        "status": "ok",
        "generated_at": now.strftime("%d %B %Y %H:%M WIB"),
        "period": "Bulan Berjalan (Real-time Snapshot)",
        "executive_summary": {
            "total_hosts": total_hosts,
            "online_hosts": online_hosts,
            "health_percentage": round((online_hosts / total_hosts * 100), 1) if total_hosts else 0,
            "active_perimeter_bans": active_bans_count,
            "total_historic_attacks_blocked": total_bans_recorded,
            "bouncers_active": healthy_bouncers,
            "wazuh_threats_analyzed": wazuh_total,
            "critical_incidents": wazuh_crit,
            "high_severity_alerts": wazuh_high
        },
        "top_scenarios": top_scenarios,
        "top_targeted_services": top_targeted_hosts,
        "key_recommendations": [
            "Pertahankan sinkronisasi otomatis daftar blokir CrowdSec ke Router Edge MikroTik untuk menghemat bandwidth.",
            "Terapkan profil pengecualian aturan CRS ModSecurity pada modul OJS dan SPMB guna mencegah false-positive mahasiswa.",
            "Lakukan review berkala terhadap alert Wazuh Level 12 (File Integrity Monitoring) untuk mendeteksi potensi web shell sedini mungkin."
        ]
    }

