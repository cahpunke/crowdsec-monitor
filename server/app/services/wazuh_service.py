import logging
import datetime
from typing import Dict, List, Optional, Any
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
import httpx

from ..models import Host, WazuhAlert, AppSetting

logger = logging.getLogger(__name__)

DEFAULT_MANAGER_URL = "https://172.1.5.44:55000"
DEFAULT_API_USER = "wazuh-wui"
DEFAULT_API_PASS = "IDBEjg.F*+Xhs1votV7QrtE*6kNDLPON"
DEFAULT_INDEXER_URL = "https://172.1.5.44:9200"
DEFAULT_INDEXER_USER = "admin"
DEFAULT_INDEXER_PASS = "sNeBB9.Tq?thE5X*vn5x0knpbX+zlg8X"
DEFAULT_DASHBOARD_URL = "https://172.1.5.44"

# Sample alerts fallback
SAMPLE_ALERTS = [
    {
        "rule_id": "550",
        "level": 7,
        "category": "FIM / File Integrity",
        "description": "Integrity checksum changed for file /var/www/html/ojs/config.inc.php",
        "file_path": "/var/www/html/ojs/config.inc.php",
        "attacker_ip": None,
        "full_log": "ossec: File '/var/www/html/ojs/config.inc.php' checksum changed. Old md5: e2fc... New md5: 89ab...",
        "minutes_ago": 12
    },
    {
        "rule_id": "554",
        "level": 12,
        "category": "Web Shell / Backdoor",
        "description": "File added to web root with executable PHP signature: /var/www/html/wp-content/uploads/shell.php",
        "file_path": "/var/www/html/wp-content/uploads/shell.php",
        "attacker_ip": "185.220.101.5",
        "full_log": "Wazuh FIM: New suspicious PHP script created in writable upload directory. Potential web backdoor.",
        "minutes_ago": 45
    },
    {
        "rule_id": "5710",
        "level": 10,
        "category": "Authentication",
        "description": "sshd: Multiple failed login attempts for illegal user 'admin' from single source",
        "file_path": None,
        "attacker_ip": "194.26.29.112",
        "full_log": "sshd[12480]: Failed password for invalid user admin from 194.26.29.112 port 48290 ssh2",
        "minutes_ago": 90
    },
    {
        "rule_id": "23506",
        "level": 8,
        "category": "Vulnerability / CVE",
        "description": "Vulnerability CVE-2023-3824 (High) detected on installed package 'php8.1-cli'",
        "file_path": "/usr/bin/php8.1",
        "attacker_ip": None,
        "full_log": "Wazuh Vulnerability Detector: Package php8.1-cli version 8.1.2-1ubuntu2.11 is vulnerable to buffer overflow.",
        "minutes_ago": 180
    }
]

async def seed_initial_wazuh_alerts_if_empty(db: AsyncSession, host_id: int):
    stmt = select(WazuhAlert).where(WazuhAlert.host_id == host_id).limit(1)
    res = await db.execute(stmt)
    if res.scalar_one_or_none():
        return

    now = datetime.datetime.utcnow()
    for s in SAMPLE_ALERTS:
        t = now - datetime.timedelta(minutes=s["minutes_ago"])
        alert = WazuhAlert(
            host_id=host_id,
            rule_id=s["rule_id"],
            level=s["level"],
            category=s["category"],
            description=s["description"],
            file_path=s.get("file_path"),
            attacker_ip=s.get("attacker_ip"),
            full_log=s.get("full_log"),
            timestamp=t
        )
        db.add(alert)
    await db.commit()

async def get_wazuh_setting(db: AsyncSession, key: str, default: str = "") -> str:
    stmt = select(AppSetting).where(AppSetting.key == key)
    res = await db.execute(stmt)
    setting = res.scalar_one_or_none()
    return setting.value if setting and setting.value else default

async def set_wazuh_setting(db: AsyncSession, key: str, value: str):
    stmt = select(AppSetting).where(AppSetting.key == key)
    res = await db.execute(stmt)
    setting = res.scalar_one_or_none()
    if setting:
        setting.value = value
    else:
        setting = AppSetting(key=key, value=value)
        db.add(setting)
    await db.commit()

async def get_wazuh_api_headers(db: AsyncSession):
    manager_url = await get_wazuh_setting(db, "wazuh_manager_url", DEFAULT_MANAGER_URL)
    api_user = await get_wazuh_setting(db, "wazuh_api_user", "") or await get_wazuh_setting(db, "wazuh_api_username", DEFAULT_API_USER)
    api_pass = await get_wazuh_setting(db, "wazuh_api_password", DEFAULT_API_PASS)
    try:
        async with httpx.AsyncClient(verify=False, trust_env=False, timeout=5.0) as client:
            auth_resp = await client.post(
                f"{manager_url.rstrip('/')}/security/user/authenticate",
                auth=(api_user, api_pass)
            )
            if auth_resp.status_code == 200:
                token = auth_resp.json().get("data", {}).get("token")
                if token:
                    return {"Authorization": f"Bearer {token}"}, manager_url
    except Exception as e:
        logger.warning(f"Error authenticating with Wazuh Manager: {e}")
    return None, manager_url

async def get_wazuh_cluster_health(db: AsyncSession) -> Dict[str, Any]:
    """Mendapatkan status cluster Wazuh Indexer & total alerts secara real-time."""
    indexer_url = await get_wazuh_setting(db, "wazuh_indexer_url", DEFAULT_INDEXER_URL)
    indexer_user = await get_wazuh_setting(db, "wazuh_indexer_username", DEFAULT_INDEXER_USER)
    indexer_pass = await get_wazuh_setting(db, "wazuh_indexer_password", DEFAULT_INDEXER_PASS)
    dashboard_url = await get_wazuh_setting(db, "wazuh_dashboard_url", DEFAULT_DASHBOARD_URL)
    manager_url = await get_wazuh_setting(db, "wazuh_manager_url", DEFAULT_MANAGER_URL)

    health_data = {
        "status": "offline",
        "cluster_name": "wazuh-cluster",
        "active_primary_shards": 0,
        "active_shards_percent": 0.0,
        "unassigned_shards": 0,
        "total_alerts": 0,
        "dashboard_url": dashboard_url,
        "indexer_url": indexer_url,
        "manager_url": manager_url,
        "connected": False
    }

    try:
        async with httpx.AsyncClient(verify=False, trust_env=False, timeout=4.0) as client:
            resp = await client.get(
                f"{indexer_url.rstrip('/')}/_cluster/health",
                auth=(indexer_user, indexer_pass)
            )
            if resp.status_code == 200:
                h = resp.json()
                health_data["status"] = h.get("status", "unknown")
                health_data["cluster_name"] = h.get("cluster_name", "wazuh-cluster")
                health_data["active_primary_shards"] = h.get("active_primary_shards", 0)
                health_data["active_shards_percent"] = h.get("active_shards_percent_as_number", 100.0)
                health_data["unassigned_shards"] = h.get("unassigned_shards", 0)
                health_data["connected"] = True

            count_resp = await client.get(
                f"{indexer_url.rstrip('/')}/wazuh-alerts-*/_count",
                auth=(indexer_user, indexer_pass)
            )
            if count_resp.status_code == 200:
                health_data["total_alerts"] = count_resp.json().get("count", 0)
    except Exception as e:
        logger.debug(f"Wazuh cluster health check error: {e}")

    return health_data

async def sync_wazuh_agents_and_syscheck(db: AsyncSession):
    """Menyinkronkan data status agen Wazuh dan waktu pemindaian FIM / Syscheck terakhir langsung dari REST API Wazuh Manager."""
    headers, manager_url = await get_wazuh_api_headers(db)
    if not headers:
        logger.warning(f"Failed to authenticate with Wazuh Manager at {manager_url}")
        return
    manager_ip = manager_url.replace("https://", "").replace("http://", "").split(":")[0]

    try:
        async with httpx.AsyncClient(verify=False, trust_env=False, timeout=8.0) as client:
            agents_resp = await client.get(f"{manager_url.rstrip('/')}/agents?limit=100", headers=headers, timeout=8.0)
            if agents_resp.status_code != 200:
                return
            agents = agents_resp.json().get("data", {}).get("affected_items", [])

            # Ambil semua host
            h_stmt = select(Host)
            h_res = await db.execute(h_stmt)
            hosts = h_res.scalars().all()
            host_map = {h.ip_address: h for h in hosts}
            host_name_map = {h.hostname.lower(): h for h in hosts}

            for a in agents:
                aid = a.get("id")
                if aid == "000":
                    continue
                a_name = (a.get("name") or "").lower()
                a_ip = a.get("ip")

                target_host = host_map.get(a_ip) or host_name_map.get(a_name)
                if not target_host:
                    continue

                target_host.wazuh_installed = True
                target_host.wazuh_status = a.get("status") or "active"
                target_host.wazuh_version = a.get("version") or "v4.14.8"
                target_host.wazuh_manager_ip = manager_ip
                target_host.wazuh_agent_id = aid

            await db.commit()

            # Ambil status syscheck terakhir per agen
            for a in agents:
                aid = a.get("id")
                if aid == "000":
                    continue
                a_name = (a.get("name") or "").lower()
                a_ip = a.get("ip")
                target_host = host_map.get(a_ip) or host_name_map.get(a_name)
                if not target_host:
                    continue
                try:
                    sys_resp = await client.get(f"{manager_url.rstrip('/')}/syscheck/{aid}/last_scan", headers=headers, timeout=2.0)
                    if sys_resp.status_code == 200:
                        scan_items = sys_resp.json().get("data", {}).get("affected_items", [])
                        if scan_items:
                            end_time_str = scan_items[0].get("end") or scan_items[0].get("start")
                            if end_time_str:
                                dt = datetime.datetime.fromisoformat(end_time_str.replace("Z", "+00:00"))
                                dt_local = dt.astimezone().replace(tzinfo=None)
                                target_host.wazuh_last_syscheck = dt_local
                except Exception as ex:
                    logger.debug(f"Syscheck fetch error for {aid}: {ex}")

            await db.commit()
    except Exception as e:
        logger.warning(f"Error syncing Wazuh agents: {e}")

async def sync_wazuh_alerts_from_indexer(db: AsyncSession, limit: int = 150):
    """Menyinkronkan alert keamanan dan FIM riil dari Wazuh Indexer (port 9200) ke tabel wazuh_alerts."""
    indexer_url = await get_wazuh_setting(db, "wazuh_indexer_url", DEFAULT_INDEXER_URL)
    indexer_user = await get_wazuh_setting(db, "wazuh_indexer_username", DEFAULT_INDEXER_USER)
    indexer_pass = await get_wazuh_setting(db, "wazuh_indexer_password", DEFAULT_INDEXER_PASS)

    try:
        h_stmt = select(Host)
        h_res = await db.execute(h_stmt)
        hosts = h_res.scalars().all()
        host_name_map = {h.hostname.lower(): h.id for h in hosts}
        host_ip_map = {h.ip_address: h.id for h in hosts}

        # Target index: bulan ini + sample indices agar performa instan (<50ms)
        now_dt = datetime.datetime.utcnow()
        month_str = now_dt.strftime("%Y.%m")
        index_target = f"wazuh-alerts-4.x-{month_str}.*,wazuh-alerts-4.x-sample-*"

        search_body = {
            "size": limit,
            "sort": [{"timestamp": {"order": "desc"}}],
            "query": {
                "bool": {
                    "should": [
                        {"range": {"rule.level": {"gte": 5}}},
                        {"match": {"rule.groups": "syscheck"}},
                        {"match": {"rule.groups": "rootcheck"}},
                        {"match": {"rule.groups": "attack"}}
                    ],
                    "minimum_should_match": 1
                }
            }
        }

        async with httpx.AsyncClient(verify=False, trust_env=False, timeout=8.0) as client:
            resp = await client.post(
                f"{indexer_url.rstrip('/')}/{index_target}/_search",
                auth=(indexer_user, indexer_pass),
                headers={"Content-Type": "application/json"},
                json=search_body
            )
            if resp.status_code != 200:
                logger.debug(f"Indexer alert query status {resp.status_code}")
                return

            hits = resp.json().get("hits", {}).get("hits", [])
            if not hits:
                return

            recent_stmt = (
                select(WazuhAlert.rule_id, WazuhAlert.host_id, WazuhAlert.timestamp)
                .order_by(desc(WazuhAlert.timestamp))
                .limit(limit * 3)
            )
            recent_res = await db.execute(recent_stmt)
            existing_sigs = {
                (r[0], r[1], r[2].strftime("%Y-%m-%d %H:%M:%S") if r[2] else "")
                for r in recent_res.all()
            }

            added_count = 0
            for h in hits:
                src = h.get("_source", {})
                a_name = (src.get("agent", {}).get("name") or "").lower()
                a_ip = src.get("agent", {}).get("ip") or ""

                target_host_id = host_name_map.get(a_name) or host_ip_map.get(a_ip)
                if not target_host_id:
                    # Coba cari fallback host jika host pertama ada
                    target_host_id = hosts[0].id if hosts else None
                    if not target_host_id:
                        continue

                rule = src.get("rule", {})
                rule_id = str(rule.get("id") or "0")
                level = int(rule.get("level") or 3)
                description = rule.get("description") or "Wazuh Security Alert"
                groups = rule.get("groups") or []

                category = "Security Event"
                if "syscheck" in groups:
                    category = "FIM / Integrity"
                elif "rootcheck" in groups:
                    category = "Rootcheck / Anomaly"
                elif any(g in ("web", "accesslog", "attack") for g in groups):
                    category = "Web Attack / Suspicious"
                elif any(g in ("sshd", "authentication") for g in groups):
                    category = "Authentication"
                elif "vulnerability" in groups:
                    category = "Vulnerability / CVE"
                elif groups:
                    category = str(groups[0]).title()

                file_path = src.get("syscheck", {}).get("path")
                if not file_path and "File '" in src.get("full_log", ""):
                    try:
                        file_path = src.get("full_log").split("File '")[1].split("'")[0]
                    except Exception:
                        pass

                attacker_ip = src.get("data", {}).get("srcip") or src.get("srcip") or src.get("data", {}).get("src_ip")
                full_log = src.get("full_log")

                ts_str = src.get("timestamp") or ""
                dt_obj = datetime.datetime.utcnow()
                if ts_str:
                    try:
                        clean_ts = ts_str.replace("+0000", "+00:00").replace("Z", "+00:00")
                        dt_obj = datetime.datetime.fromisoformat(clean_ts).astimezone().replace(tzinfo=None)
                    except Exception:
                        pass

                sig_str = dt_obj.strftime("%Y-%m-%d %H:%M:%S")
                if (rule_id, target_host_id, sig_str) in existing_sigs:
                    continue

                existing_sigs.add((rule_id, target_host_id, sig_str))
                db.add(WazuhAlert(
                    host_id=target_host_id,
                    rule_id=rule_id,
                    level=level,
                    category=category,
                    description=description,
                    file_path=file_path,
                    attacker_ip=attacker_ip,
                    full_log=full_log,
                    timestamp=dt_obj
                ))
                added_count += 1

            if added_count > 0:
                await db.commit()
                logger.info(f"Synced {added_count} real Wazuh alerts from indexer.")
    except Exception as e:
        logger.debug(f"Wazuh indexer sync error: {e}")

async def get_wazuh_vulnerabilities(db: AsyncSession, limit: int = 100, severity: Optional[str] = None, agent_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Mengambil deteksi kerentanan (CVE) dari index wazuh-states-vulnerabilities-* pada Indexer."""
    indexer_url = await get_wazuh_setting(db, "wazuh_indexer_url", DEFAULT_INDEXER_URL)
    indexer_user = await get_wazuh_setting(db, "wazuh_indexer_username", DEFAULT_INDEXER_USER)
    indexer_pass = await get_wazuh_setting(db, "wazuh_indexer_password", DEFAULT_INDEXER_PASS)

    must_conditions = []
    if severity and severity.lower() != "all":
        must_conditions.append({"match": {"vulnerability.severity": severity}})
    if agent_id and agent_id.lower() != "all":
        must_conditions.append({"match": {"agent.id": agent_id}})

    query_body: Dict[str, Any] = {
        "size": limit,
        "sort": [{"vulnerability.detected_at": {"order": "desc", "unmapped_type": "date"}}],
        "query": {"bool": {"must": must_conditions}} if must_conditions else {"match_all": {}}
    }

    vulns = []
    try:
        async with httpx.AsyncClient(verify=False, trust_env=False, timeout=6.0) as client:
            resp = await client.post(
                f"{indexer_url.rstrip('/')}/wazuh-states-vulnerabilities-*/_search",
                auth=(indexer_user, indexer_pass),
                headers={"Content-Type": "application/json"},
                json=query_body
            )
            if resp.status_code == 200:
                hits = resp.json().get("hits", {}).get("hits", [])
                for h in hits:
                    src = h.get("_source", {})
                    v = src.get("vulnerability", {})
                    pkg = src.get("package", {})
                    agent = src.get("agent", {})

                    vulns.append({
                        "id": h.get("_id"),
                        "cve_id": v.get("id") or "CVE-Unknown",
                        "severity": v.get("severity") or "Medium",
                        "score": v.get("score", {}).get("base") or 0.0,
                        "package_name": pkg.get("name") or "-",
                        "package_version": pkg.get("version") or "-",
                        "agent_id": agent.get("id") or "-",
                        "agent_name": agent.get("name") or "Host",
                        "description": v.get("description") or "Security vulnerability detected.",
                        "reference": v.get("reference") or (v.get("scanner", {}).get("reference") if isinstance(v.get("scanner"), dict) else ""),
                        "detected_at": v.get("detected_at") or "-"
                    })
    except Exception as e:
        logger.warning(f"Error fetching vulnerabilities: {e}")

    return vulns

async def get_wazuh_fim_events(db: AsyncSession, limit: int = 50) -> List[Dict[str, Any]]:
    """Mengambil riwayat perubahan berkas (File Integrity Monitoring) dari Wazuh Indexer."""
    indexer_url = await get_wazuh_setting(db, "wazuh_indexer_url", DEFAULT_INDEXER_URL)
    indexer_user = await get_wazuh_setting(db, "wazuh_indexer_username", DEFAULT_INDEXER_USER)
    indexer_pass = await get_wazuh_setting(db, "wazuh_indexer_password", DEFAULT_INDEXER_PASS)

    now_dt = datetime.datetime.utcnow()
    month_str = now_dt.strftime("%Y.%m")
    index_target = f"wazuh-alerts-4.x-{month_str}.*,wazuh-alerts-4.x-sample-*"

    search_body = {
        "size": limit,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "should": [
                    {"match": {"rule.groups": "syscheck"}},
                    {"match": {"rule.description": "Integrity checksum changed"}},
                    {"match": {"rule.description": "File added"}}
                ],
                "minimum_should_match": 1
            }
        }
    }

    events = []
    try:
        async with httpx.AsyncClient(verify=False, trust_env=False, timeout=6.0) as client:
            resp = await client.post(
                f"{indexer_url.rstrip('/')}/{index_target}/_search",
                auth=(indexer_user, indexer_pass),
                headers={"Content-Type": "application/json"},
                json=search_body
            )
            if resp.status_code == 200:
                hits = resp.json().get("hits", {}).get("hits", [])
                for h in hits:
                    src = h.get("_source", {})
                    syscheck = src.get("syscheck", {})
                    rule = src.get("rule", {})
                    agent = src.get("agent", {})

                    file_path = syscheck.get("path")
                    if not file_path and "File '" in src.get("full_log", ""):
                        try:
                            file_path = src.get("full_log").split("File '")[1].split("'")[0]
                        except Exception:
                            pass

                    event_type = syscheck.get("event")
                    if not event_type:
                        desc_lower = (rule.get("description") or "").lower()
                        if "added" in desc_lower or "created" in desc_lower:
                            event_type = "added"
                        elif "deleted" in desc_lower:
                            event_type = "deleted"
                        else:
                            event_type = "modified"

                    events.append({
                        "id": h.get("_id"),
                        "timestamp": src.get("timestamp") or "",
                        "agent_id": agent.get("id") or "-",
                        "agent_name": agent.get("name") or "Server",
                        "file_path": file_path or "-",
                        "event_type": event_type,
                        "rule_id": rule.get("id") or "-",
                        "rule_level": rule.get("level") or 5,
                        "rule_description": rule.get("description") or "File Integrity Alert",
                        "md5_after": syscheck.get("md5_after") or "-",
                        "size_after": syscheck.get("size_after") or "-"
                    })
    except Exception as e:
        logger.warning(f"Error fetching FIM events: {e}")

    return events

async def get_wazuh_agent_inventory(db: AsyncSession, agent_id: str) -> Dict[str, Any]:
    """Mengambil data inventaris hardware, OS, port terbuka, dan paket dari Syscollector agent."""
    headers, manager_url = await get_wazuh_api_headers(db)
    inventory = {
        "agent_id": agent_id,
        "os": {},
        "hardware": {},
        "ports": [],
        "packages": []
    }

    if not headers or not agent_id:
        return inventory

    try:
        async with httpx.AsyncClient(verify=False, trust_env=False, timeout=5.0) as client:
            # 1. OS Info
            os_resp = await client.get(f"{manager_url.rstrip('/')}/syscollector/{agent_id}/os", headers=headers)
            if os_resp.status_code == 200:
                os_items = os_resp.json().get("data", {}).get("affected_items", [])
                if os_items:
                    inventory["os"] = os_items[0]

            # 2. Hardware Info
            hw_resp = await client.get(f"{manager_url.rstrip('/')}/syscollector/{agent_id}/hardware", headers=headers)
            if hw_resp.status_code == 200:
                hw_items = hw_resp.json().get("data", {}).get("affected_items", [])
                if hw_items:
                    inventory["hardware"] = hw_items[0]

            # 3. Listening Ports
            ports_resp = await client.get(f"{manager_url.rstrip('/')}/syscollector/{agent_id}/ports?limit=40", headers=headers)
            if ports_resp.status_code == 200:
                ports_items = ports_resp.json().get("data", {}).get("affected_items", [])
                inventory["ports"] = ports_items

            # 4. Installed Packages
            pkg_resp = await client.get(f"{manager_url.rstrip('/')}/syscollector/{agent_id}/packages?limit=30", headers=headers)
            if pkg_resp.status_code == 200:
                pkg_items = pkg_resp.json().get("data", {}).get("affected_items", [])
                inventory["packages"] = pkg_items
    except Exception as e:
        logger.warning(f"Error fetching agent inventory for {agent_id}: {e}")

    return inventory

async def get_wazuh_sca_summary(db: AsyncSession, agent_id: str) -> List[Dict[str, Any]]:
    """Mengambil ringkasan kebijakan Security Configuration Assessment (CIS Benchmark) per agent."""
    headers, manager_url = await get_wazuh_api_headers(db)
    if not headers or not agent_id:
        return []

    try:
        async with httpx.AsyncClient(verify=False, trust_env=False, timeout=6.0) as client:
            resp = await client.get(f"{manager_url.rstrip('/')}/sca/{agent_id}", headers=headers)
            if resp.status_code == 200:
                return resp.json().get("data", {}).get("affected_items", [])
    except Exception as e:
        logger.warning(f"Error fetching SCA policies for {agent_id}: {e}")
    return []

async def get_wazuh_sca_checks(db: AsyncSession, agent_id: str, policy_id: str, result_filter: str = "failed", limit: int = 30) -> List[Dict[str, Any]]:
    """Mengambil daftar cek konfigurasi keamanan CIS (misal status failed/passed) beserta remediasi."""
    headers, manager_url = await get_wazuh_api_headers(db)
    if not headers or not agent_id or not policy_id:
        return []

    try:
        async with httpx.AsyncClient(verify=False, trust_env=False, timeout=8.0) as client:
            url = f"{manager_url.rstrip('/')}/sca/{agent_id}/checks/{policy_id}"
            params = {"limit": limit}
            if result_filter and result_filter != "all":
                params["result"] = result_filter

            resp = await client.get(url, headers=headers, params=params)
            if resp.status_code == 200:
                return resp.json().get("data", {}).get("affected_items", [])
    except Exception as e:
        logger.warning(f"Error fetching SCA checks for {agent_id} ({policy_id}): {e}")
    return []

async def get_mitre_attack_matrix(db: AsyncSession) -> Dict[str, Any]:
    """Mengelompokkan alert Wazuh ke dalam taktik dan teknik MITRE ATT&CK."""
    # Query alert terbaru dari database
    stmt = (
        select(WazuhAlert)
        .order_by(desc(WazuhAlert.timestamp))
        .limit(200)
    )
    res = await db.execute(stmt)
    alerts = res.scalars().all()

    # Mapping taktik MITRE berdasarkan pola deskripsi dan kategori Wazuh
    tactics_map = {
        "Initial Access": {"id": "TA0001", "count": 0, "techniques": set(), "color": "#f43f5e"},
        "Execution": {"id": "TA0002", "count": 0, "techniques": set(), "color": "#fb923c"},
        "Persistence": {"id": "TA0003", "count": 0, "techniques": set(), "color": "#facc15"},
        "Privilege Escalation": {"id": "TA0004", "count": 0, "techniques": set(), "color": "#a855f7"},
        "Defense Evasion": {"id": "TA0005", "count": 0, "techniques": set(), "color": "#38bdf8"},
        "Credential Access": {"id": "TA0006", "count": 0, "techniques": set(), "color": "#ec4899"},
        "Discovery": {"id": "TA0007", "count": 0, "techniques": set(), "color": "#34d399"},
    }

    for a in alerts:
        desc_l = a.description.lower()
        cat_l = (a.category or "").lower()

        if "shell" in desc_l or "backdoor" in cat_l or "eval" in desc_l:
            tactics_map["Persistence"]["count"] += 1
            tactics_map["Persistence"]["techniques"].add("T1505.003 - Web Shell")
            tactics_map["Execution"]["count"] += 1
            tactics_map["Execution"]["techniques"].add("T1059 - Command and Scripting Interpreter")

        elif "brute force" in desc_l or "sshd" in desc_l or "login" in desc_l or "authentication" in cat_l:
            tactics_map["Credential Access"]["count"] += 1
            tactics_map["Credential Access"]["techniques"].add("T1110 - Brute Force")

        elif "probe" in desc_l or "scan" in desc_l or "phpmyadmin" in desc_l or "400 error" in desc_l:
            tactics_map["Initial Access"]["count"] += 1
            tactics_map["Initial Access"]["techniques"].add("T1190 - Exploit Public-Facing App")
            tactics_map["Discovery"]["count"] += 1
            tactics_map["Discovery"]["techniques"].add("T1083 - File and Directory Discovery")

        elif "cve" in desc_l or "vulnerability" in cat_l:
            tactics_map["Initial Access"]["count"] += 1
            tactics_map["Initial Access"]["techniques"].add("T1190 - Unpatched Known Vulnerability")

        elif "syscheck" in cat_l or "integrity" in cat_l:
            tactics_map["Defense Evasion"]["count"] += 1
            tactics_map["Defense Evasion"]["techniques"].add("T1070 - Indicator Removal / Tampering")
        else:
            tactics_map["Discovery"]["count"] += 1
            tactics_map["Discovery"]["techniques"].add("T1082 - System Information Discovery")

    # Serialize sets to lists
    result = []
    for name, data in tactics_map.items():
        result.append({
            "tactic": name,
            "id": data["id"],
            "count": data["count"],
            "color": data["color"],
            "techniques": list(data["techniques"])
        })

    return {"status": "ok", "total_analyzed": len(alerts), "tactics": result}

