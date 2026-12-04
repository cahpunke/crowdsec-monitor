import ipaddress
from typing import List, Tuple
from fastapi import HTTPException

# Subnet aman kampus yang tidak boleh diblokir otomatis oleh CrowdSec/NOC
DEFAULT_SAFE_SUBNETS = [
    "172.1.5.0/24",    # Server & Management UPGRIPNK
    "172.16.0.0/12",   # Kampus Private Segment
    "10.0.0.0/8",      # Jaringan Intranet Kampus
    "192.168.0.0/20",  # Local LAN / Laboratorium / Ruang Dosen
    "127.0.0.0/8",     # Localhost Loopback
]

def parse_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    ip_clean = ip_str.strip()
    if "/" in ip_clean:
        ip_clean = ip_clean.split("/")[0]
    return ipaddress.ip_address(ip_clean)

def is_ip_in_safe_subnet(ip_str: str, safe_subnets: List[str] = None) -> Tuple[bool, str]:
    """
    Memeriksa apakah IP berada dalam subnet aman kampus.
    Mengembalikan tuple (is_safe, subnet_match).
    """
    if not ip_str:
        return False, ""
    
    subnets = safe_subnets or DEFAULT_SAFE_SUBNETS
    try:
        target_ip = parse_ip(ip_str)
        for subnet_str in subnets:
            net = ipaddress.ip_network(subnet_str, strict=False)
            if target_ip in net:
                return True, subnet_str
        return False, ""
    except ValueError:
        return False, ""

def assert_not_safe_subnet(ip_str: str, force: bool = False, safe_subnets: List[str] = None):
    """
    Guardrail: Menolak pemblokiran jika IP merupakan bagian dari subnet aman kampus.
    Kecuali jika force=True secara eksplisit diberikan oleh admin.
    """
    is_safe, matched_subnet = is_ip_in_safe_subnet(ip_str, safe_subnets)
    if is_safe and not force:
        raise HTTPException(
            status_code=400,
            detail=f"GUARDRAIL BLOCKED: IP {ip_str} merupakan bagian dari subnet aman kampus ({matched_subnet}). "
                   f"Pemblokiran dicegah untuk menghindari insiden self-lockout layanan kampus."
        )
