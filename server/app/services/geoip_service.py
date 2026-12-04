"""
Aegis Cybersecurity - GeoIP & Global Attack Surface Intelligence Service
Resolves and aggregates attacker origin countries and coordinates for live attack maps.
"""

import os
import json
import logging
import asyncio
import datetime
from typing import Dict, List, Any, Optional
import httpx
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_, desc
from ..models import Decision, Host, WazuhAlert
from .mmdb_reader import lookup_ip_full

logger = logging.getLogger("aegis_geoip")

CACHE_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "geoip_cache.json")

# Campus Target Location: UPGRIPNK Central Data Center, Pontianak, West Kalimantan, Indonesia
TARGET_LOCATION = {
    "name": "UPGRIPNK Data Center",
    "city": "Pontianak",
    "country": "Indonesia",
    "country_code": "ID",
    "flag": "🇮🇩",
    "lat": -0.0263,
    "lon": 109.3425
}

# Offline fallback dictionary for known recurring attacker subnets / cloud IP ranges
OFFLINE_GEO_MAP: Dict[str, Dict[str, Any]] = {
    "2.57.121": {"country": "United Kingdom", "country_code": "GB", "city": "London", "lat": 51.5074, "lon": -0.1278},
    "34.163": {"country": "Germany", "country_code": "DE", "city": "Frankfurt", "lat": 50.1109, "lon": 8.6821},
    "34.162": {"country": "Germany", "country_code": "DE", "city": "Frankfurt", "lat": 50.1109, "lon": 8.6821},
    "34.165": {"country": "Germany", "country_code": "DE", "city": "Frankfurt", "lat": 50.1109, "lon": 8.6821},
    "35.195": {"country": "Belgium", "country_code": "BE", "city": "Brussels", "lat": 50.8503, "lon": 4.3517},
    "35.210": {"country": "Belgium", "country_code": "BE", "city": "Brussels", "lat": 50.8503, "lon": 4.3517},
    "212.132": {"country": "Germany", "country_code": "DE", "city": "Berlin", "lat": 52.5200, "lon": 13.4050},
    "157.90": {"country": "Germany", "country_code": "DE", "city": "Falkenstein", "lat": 50.4777, "lon": 12.3649},
    "78.46": {"country": "Germany", "country_code": "DE", "city": "Nuremberg", "lat": 49.4527, "lon": 11.0783},
    "109.160": {"country": "Netherlands", "country_code": "NL", "city": "Amsterdam", "lat": 52.3676, "lon": 4.9041},
    "130.12": {"country": "Netherlands", "country_code": "NL", "city": "Amsterdam", "lat": 52.3716, "lon": 4.8883},
    "43.132": {"country": "Hong Kong", "country_code": "HK", "city": "Hong Kong", "lat": 22.3193, "lon": 114.1694},
    "43.160": {"country": "Hong Kong", "country_code": "HK", "city": "Hong Kong", "lat": 22.3193, "lon": 114.1694},
    "43.228": {"country": "Hong Kong", "country_code": "HK", "city": "Hong Kong", "lat": 22.3193, "lon": 114.1694},
    "182.11": {"country": "Indonesia", "country_code": "ID", "city": "Pontianak", "lat": -0.0297, "lon": 109.3259},
    "103.253": {"country": "Singapore", "country_code": "SG", "city": "Singapore", "lat": 1.3521, "lon": 103.8198},
    "103.168": {"country": "Indonesia", "country_code": "ID", "city": "Jakarta", "lat": -6.2088, "lon": 106.8456},
    "103.176": {"country": "Indonesia", "country_code": "ID", "city": "Jakarta", "lat": -6.2088, "lon": 106.8456},
    "202.168": {"country": "Indonesia", "country_code": "ID", "city": "Surabaya", "lat": -7.2575, "lon": 112.7521},
    "20.217": {"country": "United States", "country_code": "US", "city": "Washington", "lat": 38.9072, "lon": -77.0369},
    "20.194": {"country": "United States", "country_code": "US", "city": "Chicago", "lat": 41.8781, "lon": -87.6298},
    "20.46": {"country": "United States", "country_code": "US", "city": "Boydton", "lat": 36.6676, "lon": -78.3875},
    "40.119": {"country": "United States", "country_code": "US", "city": "Des Moines", "lat": 41.5868, "lon": -93.6250},
    "66.132": {"country": "United States", "country_code": "US", "city": "Dallas", "lat": 32.7767, "lon": -96.7970},
    "66.63": {"country": "United States", "country_code": "US", "city": "Atlanta", "lat": 33.7490, "lon": -84.3880},
    "167.94": {"country": "United States", "country_code": "US", "city": "Seattle", "lat": 47.6062, "lon": -122.3321},
    "194.26": {"country": "Russia", "country_code": "RU", "city": "Moscow", "lat": 55.7558, "lon": 37.6173},
    "176.119": {"country": "Russia", "country_code": "RU", "city": "Saint Petersburg", "lat": 59.9343, "lon": 30.3351},
    "85.239": {"country": "Poland", "country_code": "PL", "city": "Warsaw", "lat": 52.2297, "lon": 21.0122},
    "187.17": {"country": "Brazil", "country_code": "BR", "city": "Sao Paulo", "lat": -23.5505, "lon": -46.6333},
    "201.79": {"country": "Brazil", "country_code": "BR", "city": "Rio de Janeiro", "lat": -22.9068, "lon": -43.1729},
    "102.220": {"country": "South Africa", "country_code": "ZA", "city": "Johannesburg", "lat": -26.2041, "lon": 28.0473},
    "45.138": {"country": "Seychelles", "country_code": "SC", "city": "Victoria", "lat": -4.6191, "lon": 55.4513},
    "45.198": {"country": "Hong Kong", "country_code": "HK", "city": "Hong Kong", "lat": 22.3193, "lon": 114.1694},
    "152.32": {"country": "Japan", "country_code": "JP", "city": "Tokyo", "lat": 35.6762, "lon": 139.6503},
    "220.118": {"country": "South Korea", "country_code": "KR", "city": "Seoul", "lat": 37.5665, "lon": 126.9780},
    "122.51": {"country": "China", "country_code": "CN", "city": "Guangzhou", "lat": 23.1291, "lon": 113.2644}
}

def country_code_to_flag(code: str) -> str:
    """Converts 2-letter ISO country code to emoji flag."""
    if not code or len(code) != 2:
        return "🌐"
    try:
        return "".join(chr(ord(c.upper()) + 127397) for c in code)
    except Exception:
        return "🌐"

def load_geoip_cache() -> Dict[str, Dict[str, Any]]:
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            logger.warning(f"Failed to read geoip cache: {e}")
    return {}

def save_geoip_cache(cache: Dict[str, Dict[str, Any]]):
    try:
        os.makedirs(os.path.dirname(CACHE_FILE), exist_ok=True)
        with open(CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(cache, f, indent=2)
    except Exception as e:
        logger.warning(f"Failed to save geoip cache: {e}")

async def resolve_ips_batch(ips: List[str], cache: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Resolves IP addresses to geographical and ASN data using local MMDB first, with cache and fallbacks."""
    uncached = [ip for ip in ips if ip and ip not in cache]
    
    # 1. High-speed local offline MMDB lookup (MaxMind GeoLite2-City + ASN)
    still_uncached = []
    for ip in uncached:
        try:
            mmdb_res = lookup_ip_full(ip)
            if mmdb_res and mmdb_res.get("country_code") not in ("UN", "??", "") and (mmdb_res.get("lat") != 0.0 or mmdb_res.get("lon") != 0.0):
                cache[ip] = {
                    "query": ip,
                    "country": mmdb_res.get("country", "Unknown"),
                    "country_code": mmdb_res.get("country_code", "UN"),
                    "city": mmdb_res.get("city", "Unknown"),
                    "lat": mmdb_res.get("lat", 0.0),
                    "lon": mmdb_res.get("lon", 0.0),
                    "as_number": mmdb_res.get("as_number", 0),
                    "as_name": mmdb_res.get("as_name", ""),
                    "flag": country_code_to_flag(mmdb_res.get("country_code", ""))
                }
                continue
        except Exception as e:
            logger.debug(f"MMDB lookup error for {ip}: {e}")

        # 2. Offline fallback subnet dictionary
        matched = False
        parts = ip.split(".")
        if len(parts) >= 2:
            prefix2 = f"{parts[0]}.{parts[1]}"
            prefix3 = f"{parts[0]}.{parts[1]}.{parts[2]}" if len(parts) >= 3 else prefix2
            if prefix3 in OFFLINE_GEO_MAP:
                info = OFFLINE_GEO_MAP[prefix3].copy()
                info["query"] = ip
                info["flag"] = country_code_to_flag(info.get("country_code", ""))
                cache[ip] = info
                matched = True
            elif prefix2 in OFFLINE_GEO_MAP:
                info = OFFLINE_GEO_MAP[prefix2].copy()
                info["query"] = ip
                info["flag"] = country_code_to_flag(info.get("country_code", ""))
                cache[ip] = info
                matched = True
        if not matched:
            still_uncached.append(ip)

    # 3. If internet available and any IP remains unresolved, batch query up to 80 uncached IPs
    if still_uncached:
        query_batch = still_uncached[:80]
        try:
            async with httpx.AsyncClient(timeout=3.5) as client:
                resp = await client.post(
                    "http://ip-api.com/batch?fields=query,country,countryCode,city,lat,lon,as",
                    json=query_batch
                )
                if resp.status_code == 200:
                    data = resp.json()
                    for item in data:
                        q_ip = item.get("query")
                        if q_ip and item.get("countryCode"):
                            as_str = item.get("as", "")
                            cache[q_ip] = {
                                "query": q_ip,
                                "country": item.get("country", "Unknown"),
                                "country_code": item.get("countryCode", "UN"),
                                "city": item.get("city", ""),
                                "lat": item.get("lat", 0.0),
                                "lon": item.get("lon", 0.0),
                                "as_name": as_str,
                                "as_number": 0,
                                "flag": country_code_to_flag(item.get("countryCode", ""))
                            }
        except Exception as e:
            logger.debug(f"Online GeoIP batch lookup skipped: {e}")

    # 4. Fallback for anything still unknown
    for ip in still_uncached:
        if ip not in cache:
            cache[ip] = {
                "query": ip,
                "country": "External Threat Network",
                "country_code": "UN",
                "city": "Unknown",
                "lat": 30.0,
                "lon": 10.0,
                "as_number": 0,
                "as_name": "",
                "flag": "🌐"
            }

    return cache


async def get_global_attack_map_data(db: AsyncSession) -> Dict[str, Any]:
    """
    Gathers both active bans (CrowdSec) AND live WAF forbidden / access denied / rejected probes
    (ModSecurity & Wazuh), resolves geographical coordinates, and returns a unified attack surface map.
    """
    # 1. Fetch active bans joined with host info
    ban_stmt = (
        select(
            Decision.id,
            Decision.ip_or_range,
            Decision.scenario,
            Decision.created_at,
            Decision.host_id,
            Host.hostname,
            Host.ip_address.label("host_ip")
        )
        .join(Host, Decision.host_id == Host.id)
        .where(Decision.is_active == True)
        .order_by(Decision.created_at.desc())
    )
    ban_rows = (await db.execute(ban_stmt)).all()

    # 2. Fetch aggregated WAF rejections and probes for statistics and country ranking
    wazuh_stmt = (
        select(
            WazuhAlert.attacker_ip,
            WazuhAlert.description,
            WazuhAlert.rule_id,
            func.count(WazuhAlert.id).label("event_count"),
            Host.hostname,
            Host.ip_address.label("host_ip")
        )
        .join(Host, WazuhAlert.host_id == Host.id)
        .where(
            WazuhAlert.attacker_ip.isnot(None),
            WazuhAlert.attacker_ip != "",
            ~WazuhAlert.attacker_ip.startswith("127."),
            ~WazuhAlert.attacker_ip.startswith("172.1.")
        )
        .group_by(
            WazuhAlert.attacker_ip,
            WazuhAlert.description,
            WazuhAlert.rule_id,
            Host.hostname,
            Host.ip_address
        )
        .order_by(desc("event_count"))
        .limit(600)
    )
    wazuh_rows = (await db.execute(wazuh_stmt)).all()

    # 2b. Fetch most recent discrete Wazuh WAF 403 / rejections
    recent_wazuh_stmt = (
        select(
            WazuhAlert.id,
            WazuhAlert.attacker_ip,
            WazuhAlert.description,
            WazuhAlert.rule_id,
            WazuhAlert.timestamp,
            Host.hostname,
            Host.ip_address.label("host_ip")
        )
        .join(Host, WazuhAlert.host_id == Host.id)
        .where(
            WazuhAlert.attacker_ip.isnot(None),
            WazuhAlert.attacker_ip != "",
            ~WazuhAlert.attacker_ip.startswith("127."),
            ~WazuhAlert.attacker_ip.startswith("172.1."),
            WazuhAlert.rule_id == "30411"
        )
        .order_by(WazuhAlert.timestamp.desc(), WazuhAlert.id.desc())
        .limit(20)
    )
    recent_wazuh_rows = (await db.execute(recent_wazuh_stmt)).all()

    # 2c. Fetch suspicious / probing threats (web probe 400, failed auth, bot flood)
    suspicious_wazuh_stmt = (
        select(
            WazuhAlert.id,
            WazuhAlert.attacker_ip,
            WazuhAlert.description,
            WazuhAlert.rule_id,
            WazuhAlert.timestamp,
            Host.hostname,
            Host.ip_address.label("host_ip")
        )
        .join(Host, WazuhAlert.host_id == Host.id)
        .where(
            WazuhAlert.attacker_ip.isnot(None),
            WazuhAlert.attacker_ip != "",
            ~WazuhAlert.attacker_ip.startswith("127."),
            ~WazuhAlert.attacker_ip.startswith("172.1."),
            WazuhAlert.rule_id != "30411"
        )
        .order_by(WazuhAlert.timestamp.desc(), WazuhAlert.id.desc())
        .limit(30)
    )
    suspicious_wazuh_rows = (await db.execute(suspicious_wazuh_stmt)).all()

    # Collect distinct IPs from all sources
    distinct_ips_set = set()
    for r in ban_rows:
        if r[1]:
            distinct_ips_set.add(r[1])
    for w in wazuh_rows:
        if w[0]:
            distinct_ips_set.add(w[0])
    for rw in recent_wazuh_rows:
        if rw[1]:
            distinct_ips_set.add(rw[1])
    for sw in suspicious_wazuh_rows:
        if sw[1]:
            distinct_ips_set.add(sw[1])

    distinct_ips = list(distinct_ips_set)

    # Load and update GeoIP cache
    cache = load_geoip_cache()
    await resolve_ips_batch(distinct_ips, cache)
    save_geoip_cache(cache)

    # 3. Aggregate by country
    country_stats: Dict[str, Dict[str, Any]] = {}
    attack_vectors: List[Dict[str, Any]] = []

    # Process Active Bans
    total_active_bans = len(ban_rows)
    for r in ban_rows:
        ip = r[1]
        scenario = r[2] or "CrowdSec IP Ban"
        hostname = r[5] or "server"
        host_ip = r[6] or "172.1.5.x"

        geo = cache.get(ip, {})
        c_code = geo.get("country_code", "UN")
        c_name = geo.get("country", "Unknown")
        c_flag = geo.get("flag", "🌐")
        lat = geo.get("lat", 0.0)
        lon = geo.get("lon", 0.0)
        city = geo.get("city", "")

        if c_code not in country_stats:
            country_stats[c_code] = {
                "country": c_name,
                "country_code": c_code,
                "flag": c_flag,
                "city": city,
                "lat": lat,
                "lon": lon,
                "ban_count": 0,
                "waf_count": 0,
                "total_attacks": 0,
                "unique_ips": set(),
                "top_scenarios": {}
            }

        country_stats[c_code]["ban_count"] += 1
        country_stats[c_code]["total_attacks"] += 1
        country_stats[c_code]["unique_ips"].add(ip)
        sc = scenario.split(":")[0].replace("crowdsecurity/", "")
        country_stats[c_code]["top_scenarios"][sc] = country_stats[c_code]["top_scenarios"].get(sc, 0) + 1

    # Process WAF Forbidden & Access Denied events for country stats
    total_waf_forbidden = 0
    for w in wazuh_rows:
        ip = w[0]
        desc_text = w[1] or "WAF / Access Denied"
        rule_id = str(w[2] or "")
        count = w[3] or 1
        total_waf_forbidden += count

        geo = cache.get(ip, {})
        c_code = geo.get("country_code", "UN")
        c_name = geo.get("country", "Unknown")
        c_flag = geo.get("flag", "🌐")
        lat = geo.get("lat", 0.0)
        lon = geo.get("lon", 0.0)
        city = geo.get("city", "")

        if c_code not in country_stats:
            country_stats[c_code] = {
                "country": c_name,
                "country_code": c_code,
                "flag": c_flag,
                "city": city,
                "lat": lat,
                "lon": lon,
                "ban_count": 0,
                "waf_count": 0,
                "total_attacks": 0,
                "unique_ips": set(),
                "top_scenarios": {}
            }

        country_stats[c_code]["waf_count"] += count
        country_stats[c_code]["total_attacks"] += count
        country_stats[c_code]["unique_ips"].add(ip)

        # Simplify scenario label
        if rule_id == "30411" or "modsecurity" in desc_text.lower():
            label = "ModSecurity 403 Forbidden"
        elif "400" in desc_text:
            label = "Web Exploit Probe 400"
        elif "post" in desc_text.lower():
            label = "Bot POST Flood Denied"
        elif "sshd" in desc_text.lower() or "pam" in desc_text.lower():
            label = "Auth Brute-Force Denied"
        else:
            label = desc_text[:28]

        country_stats[c_code]["top_scenarios"][label] = country_stats[c_code]["top_scenarios"].get(label, 0) + count

    # Total combined attacks intercepted
    total_attacks_intercepted = total_active_bans + total_waf_forbidden

    # Format sorted countries list
    sorted_countries = []
    for c_code, data in country_stats.items():
        dominant_sc = max(data["top_scenarios"].items(), key=lambda x: x[1])[0] if data["top_scenarios"] else "Web Attacks"
        pct = round((data["total_attacks"] / total_attacks_intercepted) * 100, 1) if total_attacks_intercepted > 0 else 0

        sorted_countries.append({
            "country": data["country"],
            "country_code": c_code,
            "flag": data["flag"],
            "city": data["city"],
            "lat": data["lat"],
            "lon": data["lon"],
            "total_attacks": data["total_attacks"],
            "ban_count": data["ban_count"],
            "waf_count": data["waf_count"],
            "unique_ip_count": len(data["unique_ips"]),
            "percentage": pct,
            "primary_scenario": dominant_sc,
            "sample_ips": list(data["unique_ips"])[:3]
        })

    sorted_countries.sort(key=lambda x: x["total_attacks"], reverse=True)

    # 4. Create discrete attack vectors (Banned + Denied + Suspicious Probes)
    seen_vector_pairs = set()

    # 4a. Suspicious / Probing Threats (Loop 5-6x lalu hilang jika belum ditindak)
    for sw in suspicious_wazuh_rows:
        ip = sw[1]
        target_host = sw[5] or "server"
        pair_key = (ip, target_host)
        if pair_key in seen_vector_pairs:
            continue
        seen_vector_pairs.add(pair_key)

        wazuh_id = sw[0]
        desc_text = sw[2] or "Suspicious Probe"
        rule_id = str(sw[3] or "")
        dt = sw[4]
        epoch = dt.timestamp() if dt else 0.0
        geo = cache.get(ip, {})
        if geo and geo.get("lat") and geo.get("lon"):
            if "400" in desc_text or rule_id in ("31101", "31151"):
                label = "Web Exploit Probe 400"
            elif "post" in desc_text.lower() or rule_id == "31533":
                label = "Bot POST Flood Traffic"
            elif "sshd" in desc_text.lower() or "auth" in desc_text.lower() or rule_id in ("5760", "5710", "5712"):
                label = "Brute-Force Auth Attempt"
            else:
                label = desc_text[:35]

            attack_vectors.append({
                "event_id": f"susp_{wazuh_id}",
                "source_ip": ip,
                "country": geo.get("country", "Unknown"),
                "country_code": geo.get("country_code", "UN"),
                "flag": geo.get("flag", "🌐"),
                "city": geo.get("city", ""),
                "lat": geo.get("lat"),
                "lon": geo.get("lon"),
                "as_number": geo.get("as_number", 0),
                "as_name": geo.get("as_name", ""),
                "target_host": target_host,
                "target_ip": sw[6] or "172.1.5.x",
                "scenario": label,
                "attack_type": "suspicious",
                "badge": "⚠️ ANCAMAN MENCURIGAKAN",
                "status": "suspicious",
                "max_loops": 6,
                "timestamp": dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "",
                "created_at_epoch": epoch
            })
        if len(attack_vectors) >= 12:
            break

    # 4b. Active CrowdSec Bans (Telah di-ban)
    for r in ban_rows:
        ip = r[1]
        target_host = r[5] or "server"
        pair_key = (ip, target_host)
        if pair_key in seen_vector_pairs:
            continue
        seen_vector_pairs.add(pair_key)

        ban_id = r[0]
        dt = r[3]
        epoch = dt.timestamp() if dt else 0.0
        geo = cache.get(ip, {})
        if geo and geo.get("lat") and geo.get("lon"):
            attack_vectors.append({
                "event_id": f"ban_{ban_id}",
                "source_ip": ip,
                "country": geo.get("country", "Unknown"),
                "country_code": geo.get("country_code", "UN"),
                "flag": geo.get("flag", "🌐"),
                "city": geo.get("city", ""),
                "lat": geo.get("lat"),
                "lon": geo.get("lon"),
                "as_number": geo.get("as_number", 0),
                "as_name": geo.get("as_name", ""),
                "target_host": target_host,
                "target_ip": r[6] or "172.1.5.x",
                "scenario": r[2] or "CrowdSec IP Ban",
                "attack_type": "ban",
                "badge": "⛔ TELAH DI-BAN",
                "status": "banned",
                "max_loops": 2,
                "timestamp": dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "",
                "created_at_epoch": epoch
            })
        if len(attack_vectors) >= 24:
            break

    # 4c. WAF / ModSecurity 403 Forbidden Rejections (Telah ditolak WAF)
    for rw in recent_wazuh_rows:
        ip = rw[1]
        target_host = rw[5] or "server"
        pair_key = (ip, target_host)
        if pair_key in seen_vector_pairs:
            continue
        seen_vector_pairs.add(pair_key)

        wazuh_id = rw[0]
        dt = rw[4]
        epoch = dt.timestamp() if dt else 0.0
        geo = cache.get(ip, {})
        if geo and geo.get("lat") and geo.get("lon"):
            attack_vectors.append({
                "event_id": f"wazuh_{wazuh_id}",
                "source_ip": ip,
                "country": geo.get("country", "Unknown"),
                "country_code": geo.get("country_code", "UN"),
                "flag": geo.get("flag", "🌐"),
                "city": geo.get("city", ""),
                "lat": geo.get("lat"),
                "lon": geo.get("lon"),
                "as_number": geo.get("as_number", 0),
                "as_name": geo.get("as_name", ""),
                "target_host": target_host,
                "target_ip": rw[6] or "172.1.5.x",
                "scenario": "ModSecurity 403 Forbidden",
                "attack_type": "waf_forbidden",
                "badge": "🛡️ DITOLAK WAF 403",
                "status": "denied",
                "max_loops": 2,
                "timestamp": dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "",
                "created_at_epoch": epoch
            })
        if len(attack_vectors) >= 32:
            break

    # Sort attack_vectors by epoch descending (latest events first)
    attack_vectors.sort(key=lambda x: x.get("created_at_epoch", 0.0), reverse=True)

    return {
        "status": "success",
        "target": TARGET_LOCATION,
        "total_active_bans": total_active_bans,
        "total_waf_forbidden": total_waf_forbidden,
        "total_attacks_intercepted": total_attacks_intercepted,
        "total_unique_ips": len(distinct_ips),
        "total_countries_count": len(sorted_countries),
        "countries": sorted_countries,
        "attack_vectors": attack_vectors
    }

