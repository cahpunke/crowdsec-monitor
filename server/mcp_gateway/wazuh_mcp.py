import os
import re
import json
import logging
from typing import Dict, List, Optional, Any
import requests
import urllib3
from mcp.server.fastmcp import FastMCP

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
logger = logging.getLogger("mcp.wazuh")

mcp = FastMCP("Wazuh-Security-Inspector")

WAZUH_API_URL = os.getenv("WAZUH_API_URL", "https://172.1.5.44:55000")
WAZUH_USER = os.getenv("WAZUH_API_USER", "wazuh-wui")
WAZUH_PASS = os.getenv("WAZUH_API_PASS", "IDBEjg.F*+Xhs1votV7QrtE*6kNDLPON")
INDEXER_URL = os.getenv("WAZUH_INDEXER_URL", "https://172.1.5.44:9200")
INDEXER_USER = os.getenv("WAZUH_INDEXER_USER", "admin")
INDEXER_PASS = os.getenv("WAZUH_INDEXER_PASS", "sNeBB9.Tq?thE5X*vn5x0knpbX+zlg8X")

def get_wazuh_token() -> str:
    """Mengambil JWT Bearer Token dari Wazuh Manager REST API."""
    res = requests.post(
        f"{WAZUH_API_URL}/security/user/authenticate",
        auth=(WAZUH_USER, WAZUH_PASS),
        verify=False,
        timeout=10
    )
    res.raise_for_status()
    return res.json()["data"]["token"]

@mcp.tool()
def list_agents_status() -> str:
    """Mengambil status semua agent Wazuh yang terdaftar di sistem (Active, Disconnected, IP, OS)."""
    try:
        token = get_wazuh_token()
        headers = {"Authorization": f"Bearer {token}"}
        res = requests.get(
            f"{WAZUH_API_URL}/agents",
            headers=headers,
            params={"limit": 50, "select": "id,name,ip,status,os.name,os.version,version"},
            verify=False,
            timeout=10
        )
        if res.status_code == 200:
            items = res.json().get("data", {}).get("affected_items", [])
            lines = [f"Total Host Terdaftar: {len(items)}"]
            for a in items:
                lines.append(
                    f"- Agent [{a.get('id')}]: {a.get('name')} ({a.get('ip')}) | "
                    f"Status: {a.get('status').upper()} | OS: {a.get('os', {}).get('name', '')} | "
                    f"Wazuh: {a.get('version', '-')}"
                )
            return "\n".join(lines)
        return f"Error mengambil daftar agent: HTTP {res.status_code}"
    except Exception as e:
        return f"Wazuh API Exception: {str(e)}"

@mcp.tool()
def get_agent_vulnerabilities(agent_id: str = "016", limit: int = 10) -> str:
    """Mengambil daftar CVE dan kerentanan software aktif dari server/agent tertentu via Wazuh Indexer."""
    clean_id = str(agent_id).strip()
    if not re.match(r"^[0-9a-zA-Z_-]+$", clean_id):
        return "ID Agent tidak valid."

    # 1. Query ke Wazuh Indexer OpenSearch (Wazuh v4.8+ Vulnerability States)
    try:
        query_payload = {
            "query": {
                "bool": {
                    "must": [
                        {"term": {"agent.id": clean_id}}
                    ]
                }
            },
            "sort": [{"vulnerability.severity": {"order": "desc", "unmapped_type": "keyword"}}],
            "size": min(limit, 50)
        }
        res = requests.post(
            f"{INDEXER_URL}/wazuh-states-vulnerabilities-*/_search",
            auth=(INDEXER_USER, INDEXER_PASS),
            headers={"Content-Type": "application/json"},
            data=json.dumps(query_payload),
            verify=False,
            timeout=10
        )
        if res.status_code == 200:
            hits = res.json().get("hits", {}).get("hits", [])
            total_val = res.json().get("hits", {}).get("total", {}).get("value", 0)
            if hits:
                summary = [f"=== Total {total_val} CVE Terdeteksi pada Agent #{clean_id} (Menampilkan {len(hits)} Teratas) ==="]
                for h in hits:
                    src = h.get("_source", {})
                    v = src.get("vulnerability", {})
                    pkg = src.get("package", {})
                    agent = src.get("agent", {})
                    cve_id = v.get("id") or "CVE-Unknown"
                    sev = (v.get("severity") or "Medium").upper()
                    pkg_name = pkg.get("name") or "-"
                    pkg_ver = pkg.get("version") or "-"
                    score = v.get("score", {}).get("base") or "N/A"
                    title = v.get("title") or v.get("description", "")
                    if len(title) > 80:
                        title = title[:77] + "..."
                    summary.append(
                        f"• [{sev}] {cve_id} | Paket: {pkg_name} ({pkg_ver}) | Score: {score}\n"
                        f"  Detail: {title}"
                    )
                return "\n".join(summary)
            elif total_val == 0:
                return f"Tidak ada kerentanan aktif (CVE) yang terdeteksi pada Agent #{clean_id}."
    except Exception as e:
        logger.warning(f"Error querying Indexer vulnerabilities: {e}")

    # 2. Fallback ke Wazuh Manager REST API
    try:
        token = get_wazuh_token()
        headers = {"Authorization": f"Bearer {token}"}
        res = requests.get(
            f"{WAZUH_API_URL}/vulnerability/{clean_id}",
            headers=headers,
            params={"limit": min(limit, 50), "sort": "-severity"},
            verify=False,
            timeout=10
        )
        if res.status_code == 200:
            data = res.json().get("data", {}).get("affected_items", [])
            if not data:
                return f"Tidak ada kerentanan aktif (CVE) yang terdeteksi pada Agent #{clean_id}."
            summary = [f"=== CVE Terdeteksi pada Agent #{clean_id} ==="]
            for item in data:
                summary.append(
                    f"- [{item.get('severity', 'UNKNOWN').upper()}] {item.get('cve')}: "
                    f"Paket {item.get('name')} ({item.get('version')})"
                )
            return "\n".join(summary)
        return f"Gagal mengambil CVE dari Wazuh API (HTTP {res.status_code})"
    except Exception as e:
        return f"Exception saat query vulnerability: {str(e)}"

@mcp.tool()
def get_sca_misconfigurations(agent_id: str = "016", limit: int = 5) -> str:
    """Mengambil daftar audit konfigurasi keamanan server yang gagal uji (Security Configuration Assessment / CIS Benchmark)."""
    if not re.match(r"^[0-9a-zA-Z_-]+$", str(agent_id)):
        return "ID Agent tidak valid."
    try:
        token = get_wazuh_token()
        headers = {"Authorization": f"Bearer {token}"}
        res = requests.get(
            f"{WAZUH_API_URL}/sca/{agent_id}/checks/failed",
            headers=headers,
            params={"limit": min(limit, 20)},
            verify=False,
            timeout=10
        )
        if res.status_code == 200:
            items = res.json().get("data", {}).get("affected_items", [])
            if not items:
                return f"Semua pengujian SCA (CIS Benchmark) lolos pada Agent #{agent_id}."
            remediations = [f"=== Temuan SCA / Konfigurasi Lemah pada Agent #{agent_id} ==="]
            for item in items:
                remediations.append(
                    f"• [Gagal: {item.get('title')}]\n"
                    f"  Deskripsi: {item.get('description', '-')}\n"
                    f"  Remediasi yang disarankan: {item.get('remediation', '-')}\n"
                )
            return "\n".join(remediations)
        return f"Error SCA API: HTTP {res.status_code}"
    except Exception as e:
        return f"Exception saat query SCA: {str(e)}"

@mcp.tool()
def get_recent_alerts(min_level: int = 10, limit: int = 10) -> str:
    """Mengambil alert keamanan real-time dari Wazuh Indexer OpenSearch berdasarkan level keparahan (Level >= 10)."""
    try:
        query_payload = {
            "query": {
                "bool": {
                    "must": [
                        {"range": {"timestamp": {"gte": "now-24h"}}},
                        {"range": {"rule.level": {"gte": min_level}}}
                    ]
                }
            },
            "sort": [{"timestamp": {"order": "desc"}}],
            "size": min(limit, 50),
            "_source": ["timestamp", "agent.name", "agent.ip", "rule.id", "rule.level", "rule.description", "data.srcip", "full_log"]
        }
        res = requests.post(
            f"{INDEXER_URL}/wazuh-alerts-*/_search",
            auth=(INDEXER_USER, INDEXER_PASS),
            headers={"Content-Type": "application/json"},
            data=json.dumps(query_payload),
            verify=False,
            timeout=10
        )
        if res.status_code == 200:
            hits = res.json().get("hits", {}).get("hits", [])
            if not hits:
                return f"Tidak ada alert dengan level >= {min_level} dalam 24 jam terakhir."
            lines = [f"=== {len(hits)} Alert Wazuh Severity Tinggi Terakhir (Level >= {min_level}) ==="]
            for h in hits:
                src = h.get("_source", {})
                agent = src.get("agent", {})
                rule = src.get("rule", {})
                data = src.get("data", {})
                lines.append(
                    f"- [{src.get('timestamp')}] Agent '{agent.get('name')}' ({agent.get('ip')}) | "
                    f"Rule {rule.get('id')} [Level {rule.get('level')}]: {rule.get('description')}\n"
                    f"  Attacker IP: {data.get('srcip', '-')}"
                )
            return "\n".join(lines)
        return f"Error query Wazuh Indexer: HTTP {res.status_code}"
    except Exception as e:
        return f"Exception query indexer: {str(e)}"

if __name__ == "__main__":
    mcp.run()
