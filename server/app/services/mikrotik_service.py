import os
import yaml
import logging
import paramiko
from typing import Dict, List, Any, Optional
from concurrent.futures import ThreadPoolExecutor

logger = logging.getLogger("crowdsec_monitor.mikrotik")

INVENTORY_PATH = "/home/noc/mikrotik/inventory.yaml"

def get_mikrotik_devices() -> List[Dict[str, Any]]:
    if not os.path.exists(INVENTORY_PATH):
        logger.warning(f"MikroTik inventory not found at {INVENTORY_PATH}")
        return []
    try:
        with open(INVENTORY_PATH, "r") as f:
            return yaml.safe_load(f) or []
    except Exception as e:
        logger.error(f"Error loading MikroTik inventory: {e}")
        return []

def get_device_by_title(title: str = "router-upgripnk") -> Optional[Dict[str, Any]]:
    devices = get_mikrotik_devices()
    for d in devices:
        if d.get("title") == title:
            return d
    return devices[0] if devices else None

def run_ssh_command(device: Dict[str, Any], command: str, timeout: int = 5) -> Dict[str, Any]:
    host = device.get("host")
    port = int(device.get("port", 22))
    user = device.get("username")
    pwd = device.get("password")

    # 1. Prioritaskan OpenSSH + sshpass (sangat cepat, non-blocking, support legacy ssh-rsa & ed25519)
    try:
        import subprocess
        cmd_args = [
            "sshpass", "-p", str(pwd),
            "ssh",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "HostKeyAlgorithms=+ssh-rsa,ssh-dss",
            "-o", "PubkeyAcceptedKeyTypes=+ssh-rsa",
            "-o", f"ConnectTimeout={timeout}",
            "-p", str(port),
            f"{user}@{host}",
            command
        ]
        proc = subprocess.run(cmd_args, capture_output=True, text=True, timeout=timeout)
        if proc.returncode == 0:
            clean_lines = [l for l in proc.stdout.splitlines() if not l.startswith("Warning: Permanently added")]
            return {"success": True, "output": "\n".join(clean_lines).strip(), "error": proc.stderr.strip()}
    except Exception as ssh_err:
        pass

    # 2. Fallback melalui Paramiko
    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname=host,
            port=port,
            username=user,
            password=pwd,
            timeout=timeout,
            banner_timeout=timeout,
            look_for_keys=False,
            allow_agent=False
        )
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        stdout.channel.settimeout(timeout)
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        client.close()
        return {"success": True, "output": out.strip(), "error": err.strip()}
    except Exception as paramiko_err:
        logger.warning(f"SSH failed to {device.get('title')} ({host}:{port}): {paramiko_err}")
        return {"success": False, "output": "", "error": str(paramiko_err)}

def parse_mikrotik_key_values(raw_text: str) -> Dict[str, str]:
    data = {}
    for line in raw_text.splitlines():
        line = line.strip()
        if ":" in line:
            parts = line.split(":", 1)
            key = parts[0].strip().replace(" ", "_").lower()
            val = parts[1].strip()
            data[key] = val
    return data

def get_router_status(device_title: str = "router-upgripnk") -> Dict[str, Any]:
    device = get_device_by_title(device_title)
    if not device:
        return {"status": "offline", "error": f"Device {device_title} tidak terdaftar."}

    res = run_ssh_command(device, "/system resource print; /system identity print")
    if not res["success"]:
        return {
            "title": device.get("title"),
            "host": device.get("host"),
            "port": device.get("port"),
            "description": device.get("description"),
            "status": "offline",
            "error": res["error"],
            "uptime": "-",
            "cpu_load": 0,
            "free_memory": "-",
            "total_memory": "-",
            "version": "-",
            "board_name": "-"
        }

    parsed = parse_mikrotik_key_values(res["output"])
    cpu_str = parsed.get("cpu_load", "0%").replace("%", "").strip()
    try:
        cpu_val = int(cpu_str)
    except ValueError:
        cpu_val = 0

    return {
        "title": device.get("title"),
        "host": device.get("host"),
        "port": device.get("port"),
        "description": device.get("description"),
        "status": "online",
        "identity": parsed.get("name", device.get("title")),
        "uptime": parsed.get("uptime", "unknown"),
        "cpu_load": cpu_val,
        "free_memory": parsed.get("free_memory", "-"),
        "total_memory": parsed.get("total_memory", "-"),
        "version": parsed.get("version", "-"),
        "board_name": parsed.get("board_name", "RouterBOARD")
    }

def get_blocked_address_list(device_title: str = "router-upgripnk") -> List[Dict[str, Any]]:
    device = get_device_by_title(device_title)
    if not device:
        return []

    res = run_ssh_command(device, "/ip firewall address-list print detail where list=BLOCKED_ATTACKERS")
    if not res["success"] or not res["output"]:
        return []

    items = []
    current: Dict[str, str] = {}
    for line in res["output"].splitlines():
        line = line.strip()
        if not line or line.startswith("Flags:"):
            continue
        
        # New record typically starts with index number (e.g. 0 X ;; comment or 0 address=...)
        if line[0].isdigit() and (";;" in line or "=" in line):
            if current and "address" in current:
                items.append(current)
            current = {"raw": line}
            
        for token in line.split():
            if "=" in token:
                k, v = token.split("=", 1)
                current[k] = v.strip('"')
            elif token.startswith(";;;"):
                current["comment"] = line.split(";;;", 1)[1].strip()

    if current and "address" in current:
        items.append(current)

    return items

def add_ip_to_firewall(ip: str, timeout: str = "24h", comment: str = "CrowdSec auto-sync", device_title: str = "router-upgripnk") -> Dict[str, Any]:
    device = get_device_by_title(device_title)
    if not device:
        return {"success": False, "error": f"Device {device_title} not found"}

    # Sanitize inputs
    clean_ip = ip.strip()
    safe_comment = comment.replace('"', '').replace(';', '')
    safe_timeout = timeout.strip()

    # Perintah RouterOS
    cmd = f'/ip firewall address-list add list=BLOCKED_ATTACKERS address={clean_ip} timeout={safe_timeout} comment="{safe_comment}"'
    res = run_ssh_command(device, cmd)
    return res

def remove_ip_from_firewall(ip: str, device_title: str = "router-upgripnk") -> Dict[str, Any]:
    device = get_device_by_title(device_title)
    if not device:
        return {"success": False, "error": f"Device {device_title} not found"}

    clean_ip = ip.strip()
    cmd = f'/ip firewall address-list remove [find address="{clean_ip}" and list="BLOCKED_ATTACKERS"]'
    res = run_ssh_command(device, cmd)
    return res

def ensure_drop_filter_rule(device_title: str = "router-upgripnk") -> Dict[str, Any]:
    """Memastikan filter rule DROP untuk BLOCKED_ATTACKERS ada di forward chain router"""
    device = get_device_by_title(device_title)
    if not device:
        return {"success": False, "error": f"Device {device_title} not found"}

    # Cek apakah rule sudah ada
    check_res = run_ssh_command(device, '/ip firewall filter print where src-address-list=BLOCKED_ATTACKERS')
    if "BLOCKED_ATTACKERS" in check_res.get("output", ""):
        return {"success": True, "message": "Rule DROP BLOCKED_ATTACKERS sudah aktif di forward filter."}

    # Tambahkan di posisi teratas
    add_cmd = '/ip firewall filter add chain=forward src-address-list=BLOCKED_ATTACKERS action=drop comment="CrowdSec Edge Drop - Central NOC" place-before=0'
    return run_ssh_command(device, add_cmd)

def format_bps(bps: int) -> str:
    """Format bits-per-second ke format human-readable (bps, kbps, Mbps, Gbps)."""
    if bps >= 1_000_000_000:
        return f"{bps / 1_000_000_000:.2f} Gbps"
    elif bps >= 1_000_000:
        return f"{bps / 1_000_000:.2f} Mbps"
    elif bps >= 1_000:
        return f"{bps / 1_000:.2f} kbps"
    else:
        return f"{bps} bps"

def parse_ros_as_value(raw: str) -> List[Dict[str, str]]:
    """Parse output dari perintah RouterOS :put [... as-value] menjadi list dictionary."""
    records = []
    current: Dict[str, str] = {}
    tokens = raw.replace('\r', '').replace('\n', '').split(';')
    for token in tokens:
        token = token.strip()
        if not token:
            continue
        if '=' in token:
            k, v = token.split('=', 1)
            if k == '.id' and current:
                records.append(current)
                current = {}
            current[k] = v
    if current:
        records.append(current)
    return records

def get_router_traffic(device_title: str = "router-upgripnk") -> Dict[str, Any]:
    """Mengambil throughput real-time dan statistik interface pada router MikroTik tertentu."""
    device = get_device_by_title(device_title)
    if not device:
        return {"status": "error", "error": f"Device {device_title} tidak terdaftar"}

    cmd = ":put [/interface monitor-traffic [find running=yes] once as-value]"
    res = run_ssh_command(device, cmd, timeout=5)
    if not res.get("success", False) or not res.get("output"):
        return {
            "status": "offline",
            "device": device_title,
            "description": device.get("description", "Router"),
            "host": device.get("host"),
            "error": res.get("error", "Koneksi SSH gagal"),
            "total_rx_bps": 0,
            "total_tx_bps": 0,
            "total_rx_human": "0 bps",
            "total_tx_human": "0 bps",
            "total_rx_pps": 0,
            "total_tx_pps": 0,
            "fastpath_active": False,
            "interfaces": []
        }

    parsed = parse_ros_as_value(res["output"])
    interfaces = []
    total_rx = 0
    total_tx = 0
    total_rx_pps = 0
    total_tx_pps = 0
    fastpath_active = False

    for r in parsed:
        name = r.get("name", "")
        try:
            rx_bps = int(r.get("rx-bits-per-second", 0))
            tx_bps = int(r.get("tx-bits-per-second", 0))
            rx_pps = int(r.get("rx-packets-per-second", 0))
            tx_pps = int(r.get("tx-packets-per-second", 0))
            rx_drops = int(r.get("rx-drops-per-second", 0))
            tx_drops = int(r.get("tx-drops-per-second", 0))
            rx_errors = int(r.get("rx-errors-per-second", 0))
            tx_errors = int(r.get("tx-errors-per-second", 0))
            fp_rx_bps = int(r.get("fp-rx-bits-per-second", 0))
            fp_tx_bps = int(r.get("fp-tx-bits-per-second", 0))
        except (ValueError, TypeError):
            rx_bps = tx_bps = rx_pps = tx_pps = rx_drops = tx_drops = rx_errors = tx_errors = fp_rx_bps = fp_tx_bps = 0

        if fp_rx_bps > 0 or fp_tx_bps > 0:
            fastpath_active = True

        # Penentuan peran interface
        is_wan = False
        is_bridge = "bridge" in name.lower() or name.startswith("<") or "veth" in name.lower() or name == "lo"
        
        if device_title == "router-upgripnk" and name == "ether5":
            is_wan = True
        elif "wan" in name.lower() or "indihome" in name.lower() or "isp" in name.lower():
            is_wan = True

        # Tambahkan ke total akumulasi trafik router jika merupakan link fisik utama
        if not is_bridge:
            total_rx += rx_bps
            total_tx += tx_bps
            total_rx_pps += rx_pps
            total_tx_pps += tx_pps

        interfaces.append({
            "name": name,
            "rx_bps": rx_bps,
            "tx_bps": tx_bps,
            "rx_human": format_bps(rx_bps),
            "tx_human": format_bps(tx_bps),
            "rx_pps": rx_pps,
            "tx_pps": tx_pps,
            "rx_drops": rx_drops,
            "tx_drops": tx_drops,
            "rx_errors": rx_errors,
            "tx_errors": tx_errors,
            "fp_rx_bps": fp_rx_bps,
            "fp_tx_bps": fp_tx_bps,
            "is_wan": is_wan,
            "is_bridge": is_bridge
        })

    # Sort interface: WAN di atas, kemudian berdasarkan total bandwidth
    interfaces.sort(key=lambda x: (x["is_wan"], x["rx_bps"] + x["tx_bps"]), reverse=True)

    return {
        "status": "online",
        "device": device_title,
        "description": device.get("description", "Router"),
        "host": device.get("host"),
        "port": device.get("port"),
        "total_rx_bps": total_rx,
        "total_tx_bps": total_tx,
        "total_rx_human": format_bps(total_rx),
        "total_tx_human": format_bps(total_tx),
        "total_rx_pps": total_rx_pps,
        "total_tx_pps": total_tx_pps,
        "fastpath_active": fastpath_active,
        "interfaces": interfaces
    }

def get_all_routers_traffic() -> List[Dict[str, Any]]:
    """Mengambil throughput real-time semua router secara paralel melalui ThreadPool."""
    devices = get_mikrotik_devices()
    if not devices:
        return []

    def fetch(d):
        return get_router_traffic(d.get("title", ""))

    with ThreadPoolExecutor(max_workers=len(devices)) as executor:
        results = list(executor.map(fetch, devices))
    return results

def get_router_defense_stats(device_title: str = "router-upgripnk") -> Dict[str, Any]:
    """Mengambil statistik pertahanan siber: DROP counter rule BLOCKED_ATTACKERS & total address-list"""
    device = get_device_by_title(device_title)
    if not device:
        return {"device": device_title, "dropped_packets": 0, "dropped_bytes": 0, "blocked_ips_count": 0}

    # Ambil drop stats dari filter rule CrowdSec
    drop_res = run_ssh_command(device, ':put [/ip firewall filter print stats as-value where comment~"CrowdSec"]', timeout=4)
    drop_bytes = 0
    drop_packets = 0
    if drop_res.get("success", False) and drop_res.get("output"):
        records = parse_ros_as_value(drop_res["output"])
        for rec in records:
            if rec.get("action") == "drop":
                try:
                    drop_bytes += int(rec.get("bytes", 0))
                    drop_packets += int(rec.get("packets", 0))
                except (ValueError, TypeError):
                    pass

    # Ambil jumlah IP yang sedang di-drop di BLOCKED_ATTACKERS
    count_res = run_ssh_command(device, ':put [/ip firewall address-list print count-only where list=BLOCKED_ATTACKERS]', timeout=4)
    blocked_count = 0
    if count_res.get("success", False) and count_res.get("output"):
        for l in count_res["output"].splitlines():
            l = l.strip()
            if l.isdigit():
                blocked_count = int(l)
                break

    return {
        "device": device_title,
        "dropped_packets": drop_packets,
        "dropped_bytes": drop_bytes,
        "dropped_bytes_human": format_bps(drop_bytes * 8).replace("bps", "Bytes"),
        "blocked_ips_count": blocked_count
    }

