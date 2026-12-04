from typing import List, Optional, Any, Dict
from pydantic import BaseModel, Field

# --- Agent Request & Response Schemas ---

class AgentRegisterRequest(BaseModel):
    hostname: str
    ip_address: str
    enrollment_token: str
    crowdsec_version: str = "unknown"
    os_info: str = ""

class AgentRegisterResponse(BaseModel):
    status: str
    host_id: int
    agent_token: str
    message: str

class AgentDecisionItem(BaseModel):
    id: Optional[int] = None
    value: str
    type: str = "ban"
    origin: str = "crowdsec"
    scenario: str = "custom"
    duration: str = "4h"
    until: Optional[str] = None

class AgentAlertItem(BaseModel):
    id: Optional[int] = None
    scenario: str
    source_ip: str
    country: Optional[str] = ""
    events_count: int = 1
    created_at: Optional[str] = None
    raw_json: Optional[str] = None

class AgentBouncerItem(BaseModel):
    name: str
    type: Optional[str] = "custom"
    ip_address: Optional[str] = None
    revoked: bool = False
    last_pull: Optional[str] = None

class AgentCollectionItem(BaseModel):
    name: str
    status: Optional[str] = "enabled"
    version: Optional[str] = ""
    description: Optional[str] = ""

class AgentWazuhInfo(BaseModel):
    installed: bool = False
    status: Optional[str] = "not_installed"  # active, inactive, not_installed
    version: Optional[str] = ""
    manager_ip: Optional[str] = ""
    agent_id: Optional[str] = ""
    last_syscheck: Optional[str] = None

class AgentMaldetHitItem(BaseModel):
    file_path: str
    signature: str
    quarantined: bool = True
    quarantine_path: Optional[str] = None
    attacker_ip: Optional[str] = None
    detected_at: Optional[str] = None

class AgentMaldetInfo(BaseModel):
    installed: bool = False
    version: Optional[str] = ""
    clamav_installed: bool = False
    clamav_version: Optional[str] = ""
    inotify_active: bool = False
    quarantine_hits: int = 0
    last_scan: Optional[str] = None
    monitor_paths: Optional[List[str]] = []
    web_paths: Optional[List[str]] = []
    recent_hits: Optional[List[AgentMaldetHitItem]] = []

class AgentHeartbeatRequest(BaseModel):
    agent_token: str
    hostname: str
    ip_address: Optional[str] = None
    crowdsec_version: Optional[str] = None
    cpu_usage: Optional[float] = 0.0
    memory_usage: Optional[float] = 0.0
    decisions: List[AgentDecisionItem] = []
    alerts: List[AgentAlertItem] = []
    bouncers: List[AgentBouncerItem] = []
    collections: Optional[List[AgentCollectionItem]] = []
    wazuh: Optional[AgentWazuhInfo] = None
    maldet: Optional[AgentMaldetInfo] = None

class MaldetActionRequest(BaseModel):
    host_id: Optional[int] = None
    host_ids: Optional[List[int]] = None
    target: Optional[str] = None  # "single", "uninstalled", "all"
    action: str  # install, scan, monitor_start, monitor_stop, update_sigs, restore_all, clean_all
    scan_path: Optional[str] = "/var/www"
    monitor_paths: Optional[str] = "/var/www/html,/var/www"

class MaldetRestoreRequest(BaseModel):
    host_id: int
    file_path: Optional[str] = None
    target_file: Optional[str] = None
    quarantine_file: Optional[str] = None
    detection_id: Optional[int] = None
    auto_clean: bool = True
    ai_sanitize: bool = False
    restore_all: bool = False

class MaldetAiRestoreRequest(BaseModel):
    host_id: int
    file_path: Optional[str] = None
    target_file: Optional[str] = None
    quarantine_file: Optional[str] = None

class MaldetCleanRequest(BaseModel):
    host_id: int
    file_path: Optional[str] = None
    quarantine_file: Optional[str] = None
    detection_id: Optional[int] = None


class WazuhActionRequest(BaseModel):
    host_id: int
    action: str  # install, restart, fim_scan, sync_crowdsec
    manager_ip: Optional[str] = None

class WazuhConfigRequest(BaseModel):
    manager_url: str
    api_user: Optional[str] = "wazuh-wui"
    api_password: Optional[str] = ""
    enabled: bool = True
    indexer_url: Optional[str] = "https://172.1.5.44:9200"
    indexer_username: Optional[str] = "admin"
    indexer_password: Optional[str] = ""
    dashboard_url: Optional[str] = "https://172.1.5.44"

class WazuhBanAlertIpRequest(BaseModel):
    ip: str
    host_id: Optional[int] = None
    reason: Optional[str] = "Banned based on Wazuh Security Alert"
    duration: Optional[str] = "24h"

class WazuhRemediateVulnRequest(BaseModel):
    host_id: Optional[int] = None
    agent_id: Optional[str] = None
    hostname: Optional[str] = None
    action_type: str = "patch_package"  # patch_package, harden_waf, harden_ssh, quarantine_file, custom_action
    package_name: Optional[str] = None
    cve_id: Optional[str] = None
    target_file: Optional[str] = None
    attacker_ip: Optional[str] = None
    custom_title: Optional[str] = None
    custom_command: Optional[str] = None

class AgentTaskItem(BaseModel):
    id: int
    task_type: str
    payload: Dict[str, Any]

class AgentHeartbeatResponse(BaseModel):
    status: str = "ok"
    pending_tasks: List[AgentTaskItem] = []

class AgentTaskResultRequest(BaseModel):
    agent_token: str
    task_id: int
    status: str  # completed, failed
    result: str

# --- Dashboard API Schemas ---

class UnbanRequest(BaseModel):
    host_id: Optional[int] = None  # None for all hosts
    ip: str
    reason: Optional[str] = "Admin manual unban"

class ManualBanRequest(BaseModel):
    host_id: Optional[int] = None  # None for all hosts
    ip: str
    duration: str = "4h"
    reason: str = "Manual ban by NOC"

class ServiceActionRequest(BaseModel):
    host_id: int
    action: str  # restart_crowdsec, hub_update

class TelegramTestRequest(BaseModel):
    bot_token: Optional[str] = None
    chat_id: Optional[str] = None
    message: Optional[str] = "🔔 Tes notifikasi CrowdSec Central NOC berhasil terhubung!"

class SettingUpdateRequest(BaseModel):
    key: str
    value: str

class CollectionActionRequest(BaseModel):
    host_id: Optional[int] = None
    host_ids: Optional[List[int]] = None
    target: Optional[str] = None  # "uninstalled", "all", "selected"
    collection: str
    action: str = "install"  # install, remove, upgrade
