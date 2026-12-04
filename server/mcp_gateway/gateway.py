import os
import re
import json
import logging
import datetime
from typing import Dict, List, Optional, Any, Callable
from pydantic import BaseModel, Field

# Import sub-servers
from .wazuh_mcp import (
    list_agents_status, get_agent_vulnerabilities, get_sca_misconfigurations, get_recent_alerts
)
from .crowdsec_mcp import (
    list_active_bans, check_ip_reputation, ban_attacker_ip, unban_ip, whitelist_ip
)
from .patching_mcp import (
    check_package_upgradeable, apply_package_update, restart_service
)
from .network_mcp import (
    audit_http_security_headers, scan_open_ports
)
from .hardening_mcp import (
    audit_linux_hardening, generate_config_diff, apply_config_patch
)
from .wazuh_mcp_client import call_wazuh_mcp
from .unifi_mcp_client import call_unifi_mcp, list_unifi_mcp_tools

logger = logging.getLogger("mcp.gateway")

class ToolMetadata(BaseModel):
    name: str
    server: str
    access_type: str  # READ_ONLY | REMEDIATION
    risk_level: str   # LOW | MEDIUM | HIGH
    description: str
    parameters: Dict[str, Any]
    requires_confirmation: bool = False

class ToolExecutionRequest(BaseModel):
    tool_name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    confirmed: bool = False
    caller: str = "ai_investigator"

def _make_wazuh_handler(tool_name: str, enforce_confirm: bool = False, param_remap: Optional[Dict[str, str]] = None):
    def _handler(**kwargs):
        args = dict(kwargs)
        if param_remap:
            for old_k, new_k in param_remap.items():
                if old_k in args and new_k not in args:
                    args[new_k] = args.pop(old_k)
        if "level" in args:
            args["level"] = str(args["level"])
        if enforce_confirm:
            args["confirm"] = True
        return call_wazuh_mcp(tool_name, args)
    return _handler

class MCPGateway:
    """
    MCP Security Gateway:
    - Zero-Trust Input Sanitizer
    - RBAC (Read-Only vs Controlled Remediation)
    - Human-in-the-Loop Interceptor for destructive/high-risk actions
    - Centralized Audit Logging
    """
    def __init__(self):
        self.registry: Dict[str, Dict[str, Any]] = {}
        self._register_default_tools()

    def _register_tool(
        self,
        name: str,
        server: str,
        access_type: str,
        risk_level: str,
        description: str,
        parameters: Dict[str, Any],
        handler: Callable[..., Any]
    ):
        self.registry[name] = {
            "meta": ToolMetadata(
                name=name,
                server=server,
                access_type=access_type,
                risk_level=risk_level,
                description=description,
                parameters=parameters,
                requires_confirmation=(access_type == "REMEDIATION")
            ),
            "handler": handler
        }

    def _register_default_tools(self):
        # 1. Wazuh Tools (Read-Only)
        self._register_tool(
            name="wazuh_list_agents",
            server="Wazuh-Security-Inspector",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Melihat status dan kesehatan seluruh agen Wazuh di jaringan kampus.",
            parameters={},
            handler=list_agents_status
        )
        self._register_tool(
            name="wazuh_get_vulnerabilities",
            server="Wazuh-Security-Inspector",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Mengecek CVE dan kerentanan paket pada host/agent tertentu.",
            parameters={"agent_id": {"type": "string", "default": "016", "description": "ID Agent Wazuh"}},
            handler=get_agent_vulnerabilities
        )
        self._register_tool(
            name="wazuh_get_sca_audit",
            server="Wazuh-Security-Inspector",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Mengecek konfigurasi server yang gagal uji kepatuhan CIS Benchmark / SCA.",
            parameters={"agent_id": {"type": "string", "default": "016", "description": "ID Agent Wazuh"}},
            handler=get_sca_misconfigurations
        )
        self._register_tool(
            name="wazuh_get_high_alerts",
            server="Wazuh-Security-Inspector",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Menarik log alert keamanan level tinggi (Level >= 10) dari Wazuh Indexer OpenSearch.",
            parameters={
                "min_level": {"type": "integer", "default": 10},
                "limit": {"type": "integer", "default": 10}
            },
            handler=get_recent_alerts
        )

        # Tools dari Wazuh-MCP-Server (Streamable HTTP Container Option A)
        self._register_tool(
            name="wazuh_get_alerts",
            server="Wazuh-Security-Inspector",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Menampilkan alert keamanan Wazuh terkini dengan filter agen dan level.",
            parameters={"limit": {"type": "integer", "default": 10}, "min_level": {"type": "integer", "default": 3}},
            handler=_make_wazuh_handler("get_wazuh_alerts", param_remap={"min_level": "level"})
        )
        self._register_tool(
            name="wazuh_check_agent_health",
            server="Wazuh-Security-Inspector",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Memeriksa kesehatan dan detail konektivitas agen Wazuh secara mendalam.",
            parameters={"agent_id": {"type": "string", "description": "ID Agent Wazuh"}},
            handler=_make_wazuh_handler("check_agent_health")
        )
        self._register_tool(
            name="wazuh_get_agent_processes",
            server="Wazuh-Security-Inspector",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Melihat daftar proses yang sedang berjalan pada host agen sasaran.",
            parameters={"agent_id": {"type": "string", "description": "ID Agent Wazuh"}},
            handler=_make_wazuh_handler("get_agent_processes")
        )
        self._register_tool(
            name="wazuh_get_agent_ports",
            server="Wazuh-Security-Inspector",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Melihat port terbuka dan listening di host agen sasaran.",
            parameters={"agent_id": {"type": "string", "description": "ID Agent Wazuh"}},
            handler=_make_wazuh_handler("get_agent_ports")
        )
        self._register_tool(
            name="wazuh_run_compliance",
            server="Wazuh-Security-Inspector",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Audit kepatuhan standar keamanan (ISO27001, PCI-DSS, GDPR, NIST, CIS).",
            parameters={"framework": {"type": "string", "default": "ISO27001"}, "agent_id": {"type": "string", "description": "ID Agent sasaran"}},
            handler=_make_wazuh_handler("run_compliance_check", param_remap={"standard": "framework"})
        )
        self._register_tool(
            name="wazuh_get_vulnerabilities",
            server="Wazuh-Security-Inspector",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Mendeteksi kerentanan CVE pada host agen sasaran atau seluruh lingkungan.",
            parameters={
                "agent_id": {"type": "string", "description": "ID Agent sasaran (opsional)"},
                "severity": {"type": "string", "description": "Filter severity: low, medium, high, critical"},
                "limit": {"type": "integer", "default": 20}
            },
            handler=_make_wazuh_handler("get_wazuh_vulnerabilities")
        )
        self._register_tool(
            name="wazuh_iso27001_dashboard",
            server="Wazuh-Security-Inspector",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Dashboard pemenuhan kontrol kepatuhan ISO 27001:2022 dari SIEM.",
            parameters={},
            handler=_make_wazuh_handler("get_iso27001_dashboard")
        )
        self._register_tool(
            name="wazuh_cluster_health",
            server="Wazuh-Security-Inspector",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Memeriksa kesehatan cluster Wazuh Manager dan Indexer node.",
            parameters={},
            handler=_make_wazuh_handler("get_wazuh_cluster_health")
        )

        # Wazuh Active Response & Containment (REMEDIATION - Human-in-the-Loop)
        self._register_tool(
            name="wazuh_isolate_host",
            server="Wazuh-Security-Inspector",
            access_type="REMEDIATION",
            risk_level="HIGH",
            description="Mengisolasi jaringan host agen sasaran untuk menghentikan penyebaran malware.",
            parameters={"agent_id": {"type": "string", "description": "ID Agent yang diisolasi"}},
            handler=_make_wazuh_handler("wazuh_isolate_host", enforce_confirm=True)
        )
        self._register_tool(
            name="wazuh_unisolate_host",
            server="Wazuh-Security-Inspector",
            access_type="REMEDIATION",
            risk_level="MEDIUM",
            description="Mencabut isolasi jaringan dan mengembalikan koneksi host agen (Rollback).",
            parameters={"agent_id": {"type": "string", "description": "ID Agent sasaran"}},
            handler=_make_wazuh_handler("wazuh_unisolate_host", enforce_confirm=True)
        )
        self._register_tool(
            name="wazuh_quarantine_file",
            server="Wazuh-Security-Inspector",
            access_type="REMEDIATION",
            risk_level="HIGH",
            description="Mengkarantina file berbahaya/web shell yang terdeteksi di server.",
            parameters={"agent_id": {"type": "string"}, "file_path": {"type": "string"}},
            handler=_make_wazuh_handler("wazuh_quarantine_file", enforce_confirm=True)
        )
        self._register_tool(
            name="wazuh_restore_file",
            server="Wazuh-Security-Inspector",
            access_type="REMEDIATION",
            risk_level="LOW",
            description="Mengembalikan file yang dikarantina ke lokasi asalnya (Rollback).",
            parameters={"agent_id": {"type": "string"}, "file_path": {"type": "string"}},
            handler=_make_wazuh_handler("wazuh_restore_file", enforce_confirm=True)
        )
        self._register_tool(
            name="wazuh_kill_process",
            server="Wazuh-Security-Inspector",
            access_type="REMEDIATION",
            risk_level="HIGH",
            description="Menghentikan paksa (kill) proses berbahaya yang berjalan pada agen berdasarkan PID.",
            parameters={"agent_id": {"type": "string"}, "process_id": {"type": "integer"}},
            handler=_make_wazuh_handler("wazuh_kill_process", enforce_confirm=True)
        )

        # Auto-register all official tools from Wazuh MCP Container
        try:
            from .wazuh_mcp_client import list_wazuh_mcp_tools
            container_tools = list_wazuh_mcp_tools()
            for t in container_tools:
                t_name = t.get("name")
                if not t_name:
                    continue
                desc = t.get("description", "")
                is_action = desc.startswith("[ACTION]") or any(kw in t_name for kw in ["isolate", "kill", "quarantine", "disable", "drop", "deny", "restart"])
                access_type = "REMEDIATION" if is_action else "READ_ONLY"
                risk_level = "HIGH" if is_action else "LOW"
                if any(kw in t_name for kw in ["unisolate", "restore", "allow", "enable"]):
                    risk_level = "MEDIUM"
                props = t.get("inputSchema", {}).get("properties", {})

                if t_name not in self.registry:
                    self._register_tool(
                        name=t_name,
                        server="Wazuh-Security-Inspector",
                        access_type=access_type,
                        risk_level=risk_level,
                        description=desc,
                        parameters=props,
                        handler=_make_wazuh_handler(t_name, enforce_confirm=is_action)
                    )
        except Exception as e:
            logger.warning(f"Could not load dynamic tools from Wazuh MCP container: {e}")

        # 2. CrowdSec Tools (Read-Only & Remediation)
        self._register_tool(
            name="crowdsec_list_bans",
            server="CrowdSec-IPS-Control",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Melihat seluruh IP penyerang yang sedang aktif diblokir oleh CrowdSec.",
            parameters={"limit": {"type": "integer", "default": 30}},
            handler=list_active_bans
        )
        self._register_tool(
            name="crowdsec_check_ip",
            server="CrowdSec-IPS-Control",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Memeriksa apakah suatu IP terdaftar di daftar blokir CrowdSec atau memiliki riwayat serangan.",
            parameters={"ip": {"type": "string", "description": "Alamat IPv4 yang ingin dicek"}},
            handler=check_ip_reputation
        )
        self._register_tool(
            name="crowdsec_ban_ip",
            server="CrowdSec-IPS-Control",
            access_type="REMEDIATION",
            risk_level="MEDIUM",
            description="Memblokir IP penyerang pada firewall CrowdSec & IPTables (Tindakan Remediasi).",
            parameters={
                "ip": {"type": "string", "description": "Alamat IPv4 yang akan diblokir"},
                "duration": {"type": "string", "default": "24h", "description": "Durasi pemblokiran (misal: 4h, 24h, 7d)"},
                "reason": {"type": "string", "default": "Wazuh Alert / Probing Attack", "description": "Alasan pemblokiran"}
            },
            handler=ban_attacker_ip
        )
        self._register_tool(
            name="crowdsec_unban_ip",
            server="CrowdSec-IPS-Control",
            access_type="REMEDIATION",
            risk_level="MEDIUM",
            description="Membuka pemblokiran IP atau rentang subnet yang terkena false-positive.",
            parameters={"ip": {"type": "string", "description": "Alamat IPv4 atau CIDR yang akan dibuka blokirnya"}},
            handler=unban_ip
        )
        self._register_tool(
            name="crowdsec_whitelist_ip",
            server="CrowdSec-IPS-Control",
            access_type="REMEDIATION",
            risk_level="MEDIUM",
            description="Menambahkan IP atau subnet kampus (seperti 172.1.5.0/24 atau 172.1.5.x) ke whitelist permanen dan mencabut blokir di seluruh host.",
            parameters={
                "ip_or_range": {"type": "string", "description": "Alamat IP atau CIDR (misal: 172.1.5.0/24, 172.1.5.x, 10.0.0.1)"},
                "reason": {"type": "string", "default": "NOC Trusted IP / Subnet Kampus", "description": "Alasan whitelist"}
            },
            handler=whitelist_ip
        )

        # 3. Patching & Service Control (Read-Only & Remediation)
        self._register_tool(
            name="patching_check_upgradeable",
            server="Controlled-Patching-Engine",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Memeriksa paket Linux yang memiliki pembaruan keamanan (apt list --upgradable).",
            parameters={},
            handler=check_package_upgradeable
        )
        self._register_tool(
            name="patching_apply_update",
            server="Controlled-Patching-Engine",
            access_type="REMEDIATION",
            risk_level="HIGH",
            description="Mengupdate paket Linux tertentu untuk menutup celah CVE (Tindakan Remediasi Kritis).",
            parameters={"package_name": {"type": "string", "description": "Nama paket resmi Ubuntu/Debian"}},
            handler=apply_package_update
        )
        self._register_tool(
            name="service_restart",
            server="Controlled-Patching-Engine",
            access_type="REMEDIATION",
            risk_level="MEDIUM",
            description="Merestart service keamanan (Hanya apache2, crowdsec, wazuh-agent).",
            parameters={"service_name": {"type": "string", "description": "apache2, crowdsec, atau wazuh-agent"}},
            handler=restart_service
        )

        # 4. Network & Web Security Scanner (Read-Only)
        self._register_tool(
            name="network_audit_http_headers",
            server="Network-Security-Scanner",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Mengaudit header keamanan HTTP/HTTPS (HSTS, CSP, X-Frame-Options) dan masa berlaku sertifikat SSL/TLS.",
            parameters={"target_url": {"type": "string", "description": "URL target (misal: https://172.1.5.43 atau domain kampus)"}},
            handler=audit_http_security_headers
        )
        self._register_tool(
            name="network_scan_open_ports",
            server="Network-Security-Scanner",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Memindai port terbuka dan mendeteksi eksposur service database atau port tidak aman pada host target.",
            parameters={
                "host_ip": {"type": "string", "description": "Alamat IP host target"},
                "custom_ports": {"type": "string", "default": "", "description": "Daftar port kustom dipisahkan koma (opsional)"}
            },
            handler=scan_open_ports
        )

        # 5. Linux OS & Web Server Hardening (Read-Only & Remediation)
        self._register_tool(
            name="hardening_audit_linux",
            server="System-Hardening-Engine",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Mengaudit konfigurasi keamanan OS Linux (SSH hardening, permission file kritis, kernel sysctl, status firewall).",
            parameters={},
            handler=audit_linux_hardening
        )
        self._register_tool(
            name="hardening_generate_diff",
            server="System-Hardening-Engine",
            access_type="READ_ONLY",
            risk_level="LOW",
            description="Membuat pratinjau unified diff (GitOps patch) sebelum memodifikasi file konfigurasi sistem (Apache, ModSecurity, SSH).",
            parameters={
                "target_file": {"type": "string", "description": "Path absolut file target (misal: /etc/apache2/conf-available/security.conf)"},
                "proposed_content": {"type": "string", "description": "Isi lengkap konfigurasi baru yang diusulkan"}
            },
            handler=generate_config_diff
        )
        self._register_tool(
            name="hardening_apply_patch",
            server="System-Hardening-Engine",
            access_type="REMEDIATION",
            risk_level="HIGH",
            description="Menerapkan patch konfigurasi dengan backup otomatis, uji sintaks 'apache2ctl configtest', dan proteksi auto-rollback jika gagal.",
            parameters={
                "target_file": {"type": "string", "description": "Path file target yang diizinkan (/etc/apache2/*, /etc/modsecurity/*)"},
                "new_content": {"type": "string", "description": "Isi lengkap konfigurasi baru yang telah divalidasi"}
            },
            handler=apply_config_patch
        )

        # 6. UniFi Network MCP Server (Container via HTTP 127.0.0.1:3006)
        try:
            unifi_tools = list_unifi_mcp_tools()
            for t in unifi_tools:
                t_name = t.get("name")
                if not t_name:
                    continue
                desc = t.get("description", "")
                annotations = t.get("annotations") or {}
                is_readonly = annotations.get("readOnlyHint") is True and t_name not in ("unifi_execute", "unifi_batch")
                access_type = "READ_ONLY" if is_readonly else "REMEDIATION"
                risk_level = "LOW" if is_readonly else "MEDIUM"
                props = t.get("inputSchema", {}).get("properties", {})

                if t_name not in self.registry:
                    self._register_tool(
                        name=t_name,
                        server="UniFi-Network-MCP",
                        access_type=access_type,
                        risk_level=risk_level,
                        description=desc,
                        parameters=props,
                        handler=lambda _tn=t_name, **kwargs: call_unifi_mcp(_tn, kwargs)
                    )
        except Exception as e:
            logger.warning(f"Could not load tools from UniFi MCP container: {e}")

    def list_tools(self) -> List[Dict[str, Any]]:
        """Mengembalikan manifest seluruh tools yang terdaftar di gateway."""
        return [entry["meta"].model_dump() for entry in self.registry.values()]

    def sanitize_arguments(self, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        """Sanitasi ketat untuk mencegah shell injection dan format tak valid."""
        clean_args = {}
        # Karakter shell terlarang untuk input non-file content
        dangerous_pattern = re.compile(r"[;&|`$<>]")

        # Parameter yang berisi raw content konfigurasi diperbolehkan mengandung multiline/simbol tapi diaudit
        raw_content_keys = {"proposed_content", "new_content"}

        for k, v in args.items():
            if isinstance(v, str):
                val_str = v.strip()
                if k not in raw_content_keys:
                    if dangerous_pattern.search(val_str):
                        raise ValueError(f"Input berbahaya terdeteksi pada parameter '{k}': Karakter shell tidak diizinkan.")
                clean_args[k] = val_str
            else:
                clean_args[k] = v
        return clean_args

    def execute(self, req: ToolExecutionRequest, db_session=None) -> Dict[str, Any]:
        """
        Mengeksekusi tool melalui kontrol gateway dengan proteksi Human-in-the-Loop.
        """
        tool_name = req.tool_name.strip()
        entry = self.registry.get(tool_name)
        if not entry and tool_name.startswith("wazuh_"):
            entry = self.registry.get(tool_name[6:])
        if not entry and not tool_name.startswith("wazuh_"):
            entry = self.registry.get(f"wazuh_{tool_name}")

        if not entry:
            return {
                "status": "error",
                "message": f"Tool '{tool_name}' tidak terdaftar pada MCP Gateway."
            }

        meta: ToolMetadata = entry["meta"]
        handler = entry["handler"]

        # 1. Sanitasi input
        try:
            clean_args = self.sanitize_arguments(tool_name, req.arguments)
        except ValueError as ve:
            return {
                "status": "rejected",
                "message": f"DITOLAK GATEWAY: {str(ve)}"
            }

        # 2. Evaluasi Human-in-the-Loop (Mencegat tindakan berisiko)
        if meta.access_type == "REMEDIATION" and not req.confirmed:
            preview_desc = f"Eksekusi tool remediasi '{meta.name}' dengan argumen: {json.dumps(clean_args)}"
            return {
                "status": "confirmation_required",
                "tool_name": meta.name,
                "server": meta.server,
                "access_type": meta.access_type,
                "risk_level": meta.risk_level,
                "preview": preview_desc,
                "arguments": clean_args,
                "message": (
                    f"⚠️ KONFIRMASI DIBUTUHKAN (Human-in-the-Loop):\n"
                    f"AI meminta untuk menjalankan tindakan remediasi: '{meta.name}'\n"
                    f"Parameter: {json.dumps(clean_args)}\n"
                    f"Apakah Anda menyetujui eksekusi ini?"
                )
            }

        # 3. Eksekusi Handler
        try:
            start_t = datetime.datetime.utcnow()
            result_output = handler(**clean_args)
            duration_ms = (datetime.datetime.utcnow() - start_t).total_seconds() * 1000

            logger.info(f"[MCP-GATEWAY] Executed {meta.name} by {req.caller} in {duration_ms:.1f}ms - OK")

            return {
                "status": "success",
                "tool_name": meta.name,
                "server": meta.server,
                "access_type": meta.access_type,
                "output": str(result_output)
            }
        except Exception as e:
            logger.error(f"[MCP-GATEWAY] Error executing {meta.name}: {e}")
            return {
                "status": "error",
                "tool_name": meta.name,
                "message": f"Terjadi kesalahan saat mengeksekusi tool: {str(e)}"
            }

# Global Gateway Instance
mcp_gateway = MCPGateway()
