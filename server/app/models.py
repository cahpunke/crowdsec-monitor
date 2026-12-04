import datetime
from sqlalchemy import (
    Column, Integer, String, Boolean, DateTime, Float, Text, ForeignKey, UniqueConstraint
)
from sqlalchemy.orm import relationship
from .database import Base

class Host(Base):
    __tablename__ = "hosts"

    id = Column(Integer, primary_key=True, index=True)
    hostname = Column(String(100), unique=True, index=True, nullable=False)
    ip_address = Column(String(50), nullable=False)
    crowdsec_version = Column(String(50), default="unknown")
    status = Column(String(20), default="online")  # online, degraded, offline
    os_info = Column(String(200), default="")
    token_hash = Column(String(255), nullable=False)
    registered_at = Column(DateTime, default=datetime.datetime.utcnow)
    last_heartbeat = Column(DateTime, default=datetime.datetime.utcnow)
    cpu_usage = Column(Float, default=0.0)
    memory_usage = Column(Float, default=0.0)
    wazuh_installed = Column(Boolean, default=False)
    wazuh_status = Column(String(30), default="not_installed")  # active, inactive, not_installed
    wazuh_version = Column(String(50), default="")
    wazuh_manager_ip = Column(String(100), default="")
    wazuh_agent_id = Column(String(50), default="")
    wazuh_last_syscheck = Column(DateTime, nullable=True)
    maldet_installed = Column(Boolean, default=False)
    maldet_version = Column(String(50), default="")
    clamav_installed = Column(Boolean, default=False)
    clamav_version = Column(String(50), default="")
    maldet_monitor_active = Column(Boolean, default=False)
    maldet_last_scan = Column(DateTime, nullable=True)
    maldet_quarantine_count = Column(Integer, default=0)
    maldet_recent_hits = Column(Text, nullable=True)
    maldet_web_paths = Column(Text, nullable=True)

    decisions = relationship("Decision", back_populates="host", cascade="all, delete-orphan")
    alerts = relationship("Alert", back_populates="host", cascade="all, delete-orphan")
    bouncers = relationship("Bouncer", back_populates="host", cascade="all, delete-orphan")
    tasks = relationship("TaskQueue", back_populates="host", cascade="all, delete-orphan")
    collections = relationship("HostCollection", back_populates="host", cascade="all, delete-orphan")
    wazuh_alerts = relationship("WazuhAlert", back_populates="host", cascade="all, delete-orphan")
    malware_detections = relationship("MalwareDetection", back_populates="host", cascade="all, delete-orphan")
    ssh_credential = relationship("HostSSHCredential", back_populates="host", uselist=False, cascade="all, delete-orphan")
    investigations = relationship("AIInvestigation", back_populates="host", cascade="all, delete-orphan")


class Decision(Base):
    __tablename__ = "decisions"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False)
    crowdsec_decision_id = Column(Integer, nullable=True)
    ip_or_range = Column(String(100), index=True, nullable=False)
    action = Column(String(50), default="ban")
    origin = Column(String(50), default="crowdsec")
    scenario = Column(String(150), index=True, nullable=False)
    duration = Column(String(50), default="4h0m0s")
    expires_at = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True, index=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow)

    host = relationship("Host", back_populates="decisions")
    __table_args__ = (
        UniqueConstraint('host_id', 'ip_or_range', 'scenario', name='uix_host_ip_scenario'),
    )


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False)
    crowdsec_alert_id = Column(Integer, nullable=True)
    scenario = Column(String(150), index=True, nullable=False)
    source_ip = Column(String(100), index=True, nullable=False)
    country = Column(String(10), default="")
    events_count = Column(Integer, default=1)
    detected_at = Column(DateTime, default=datetime.datetime.utcnow)
    raw_json = Column(Text, nullable=True)

    host = relationship("Host", back_populates="alerts")


class Bouncer(Base):
    __tablename__ = "bouncers"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False)
    name = Column(String(100), nullable=False)
    bouncer_type = Column(String(100), default="custom")
    ip_address = Column(String(50), nullable=True)
    is_revoked = Column(Boolean, default=False)
    last_pull = Column(DateTime, nullable=True)
    status = Column(String(20), default="healthy")  # healthy, stale, disconnected

    host = relationship("Host", back_populates="bouncers")
    __table_args__ = (
        UniqueConstraint('host_id', 'name', name='uix_host_bouncer'),
    )


class TaskQueue(Base):
    __tablename__ = "task_queue"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False)
    task_type = Column(String(50), nullable=False)  # unban_ip, ban_ip, restart_crowdsec, hub_update
    payload = Column(Text, default="{}")
    status = Column(String(20), default="pending", index=True)  # pending, in_progress, completed, failed
    result = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow)

    host = relationship("Host", back_populates="tasks")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), default="admin")
    action = Column(String(100), nullable=False)
    target_info = Column(String(255), nullable=True)
    client_ip = Column(String(50), nullable=True)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)


class AppSetting(Base):
    __tablename__ = "app_settings"

    key = Column(String(50), primary_key=True)
    value = Column(Text, nullable=False)


class HostCollection(Base):
    __tablename__ = "host_collections"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False)
    name = Column(String(150), nullable=False)
    status = Column(String(50), default="enabled")
    version = Column(String(50), nullable=True)
    description = Column(String(255), nullable=True)
    installed_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow)

    host = relationship("Host", back_populates="collections")
    __table_args__ = (
        UniqueConstraint('host_id', 'name', name='uix_host_collection'),
    )


class WazuhAlert(Base):
    __tablename__ = "wazuh_alerts"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False)
    rule_id = Column(String(50), index=True)
    level = Column(Integer, default=3)  # Severity Level 1-15
    category = Column(String(50), default="Host Security")  # FIM, Web Shell, Vulnerability, Authentication, Rootkit
    description = Column(Text, nullable=False)
    file_path = Column(String(255), nullable=True)
    attacker_ip = Column(String(100), nullable=True, index=True)
    full_log = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow, index=True)

    host = relationship("Host", back_populates="wazuh_alerts")


class MalwareDetection(Base):
    __tablename__ = "malware_detections"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False)
    file_path = Column(String(500), nullable=False)
    signature_name = Column(String(200), nullable=False)
    scanner = Column(String(50), default="maldet+clamav")
    quarantined = Column(Boolean, default=True)
    quarantine_path = Column(String(500), nullable=True)
    attacker_ip = Column(String(100), nullable=True, index=True)
    crowdsec_banned = Column(Boolean, default=False)
    detected_at = Column(DateTime, default=datetime.datetime.utcnow, index=True)

    host = relationship("Host", back_populates="malware_detections")


class HostSSHCredential(Base):
    __tablename__ = "host_ssh_credentials"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), unique=True, nullable=False)
    port = Column(Integer, default=22)
    username = Column(String(50), default="noc")
    password = Column(String(100), nullable=False)
    sudo_password = Column(String(100), nullable=False)
    sudo_type = Column(String(20), default="sudo -S")  # sudo -S, sudo -i, sudo su
    is_active = Column(Boolean, default=True)
    last_tested = Column(DateTime, nullable=True)
    status = Column(String(20), default="untested")  # ok, failed, untested
    notes = Column(String(255), default="")

    host = relationship("Host", back_populates="ssh_credential")


class AIInvestigation(Base):
    __tablename__ = "ai_investigations"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), nullable=True)
    title = Column(String(255), nullable=False)
    severity = Column(String(20), default="medium")  # critical, high, medium, low, clean
    status = Column(String(20), default="analyzed")  # analyzed, fixing, fixed, solved
    user_query = Column(Text, nullable=True)
    diagnostics_summary = Column(Text, nullable=True)
    ai_analysis = Column(Text, nullable=False)
    suggested_action = Column(Text, nullable=True)
    remediation_cmd = Column(Text, nullable=True)
    fix_output = Column(Text, nullable=True)
    solved_by = Column(String(50), nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow)

    host = relationship("Host", back_populates="investigations")


class AIChatMessage(Base):
    __tablename__ = "ai_chat_messages"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String(50), index=True, default="default")
    sender = Column(String(20), default="user")  # user, assistant, system
    host_id = Column(Integer, nullable=True)
    message = Column(Text, nullable=False)
    action_data = Column(Text, nullable=True)  # JSON with actionable buttons/remediation
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    email = Column(String(100), unique=True, index=True, nullable=True)
    password_hash = Column(String(255), nullable=False)
    full_name = Column(String(100), default="NOC Administrator")
    role = Column(String(20), default="admin")  # admin, operator, viewer
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    last_login = Column(DateTime, nullable=True)


class AgenticIncident(Base):
    __tablename__ = "agentic_incidents"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True, index=True)
    title = Column(String(255), nullable=False)
    incident_type = Column(String(100), nullable=False, index=True)  # rapid_brute_force, webshell_detected, fim_tampering, waf_sqli, service_failure
    mitre_ttp = Column(String(100), default="T1190")  # e.g. T1505.003, T1190, T1078, T1059
    mitre_category = Column(String(100), default="Initial Access")
    severity = Column(String(20), default="high", index=True)  # critical, high, medium, low
    attacker_ip = Column(String(100), nullable=True, index=True)
    target_resource = Column(String(500), nullable=True)
    ai_reasoning = Column(Text, nullable=True)
    action_plan = Column(Text, nullable=True)
    action_taken = Column(Text, nullable=True)
    auto_remediated = Column(Boolean, default=False)
    status = Column(String(50), default="detected", index=True)  # detected, auto_mitigated, resolved, dismissed
    
    # AiSOC Investigation Ledger & Multi-Agent Metadata
    evidence_raw = Column(Text, nullable=True)
    evidence_chain = Column(Text, nullable=True)  # JSON formatted evidence
    reasoning_steps = Column(Text, nullable=True)  # Step-by-step chain of thought
    triage_verdict = Column(String(50), default="true_positive", index=True)  # true_positive, false_positive, suspicious
    confidence_score = Column(Integer, default=90)  # 0 - 100
    autonomy_level = Column(String(10), default="L2", index=True)  # L0, L1, L2, L3, L4
    ledger_hash = Column(String(64), nullable=True, index=True)  # SHA-256 hash-chaining
    prev_ledger_hash = Column(String(64), nullable=True)

    created_at = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow)

    host = relationship("Host", foreign_keys=[host_id])


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(String(50), default="ip", index=True)  # ip, domain, sha256, uri_pattern, user_agent
    value = Column(String(500), nullable=False, index=True)
    adversary_name = Column(String(100), default="Automated Attack Cluster")
    threat_level = Column(String(20), default="high")  # critical, high, medium
    mitre_category = Column(String(100), default="Initial Access")
    description = Column(Text, nullable=True)
    sightings_count = Column(Integer, default=1)
    is_blocked = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.datetime.utcnow, index=True)


class ThreatHunt(Base):
    __tablename__ = "threat_hunts"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(255), nullable=False)
    hunt_type = Column(String(100), nullable=False)  # webshell, persistence, network_beacon, privilege_escalation, ssh_keys
    scope = Column(String(100), default="all_hosts")
    status = Column(String(50), default="completed")  # running, completed, failed
    findings_count = Column(Integer, default=0)
    summary = Column(Text, nullable=True)
    details_json = Column(Text, nullable=True)
    executed_by = Column(String(50), default="Agentic AI")
    started_at = Column(DateTime, default=datetime.datetime.utcnow)
    completed_at = Column(DateTime, default=datetime.datetime.utcnow)


class CrowdSecWhitelist(Base):
    __tablename__ = "crowdsec_whitelists"

    id = Column(Integer, primary_key=True, index=True)
    ip_or_cidr = Column(String(100), unique=True, nullable=False, index=True)
    description = Column(String(255), nullable=True)
    added_by = Column(String(50), default="admin")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)


# --- AiSOC Case Management & Detection Tuning Models ---

class Case(Base):
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    case_number = Column(String(50), unique=True, index=True, nullable=False)  # e.g. CASE-2026-001
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(20), default="high", index=True)  # critical, high, medium, low
    status = Column(String(50), default="new", index=True)  # new, triaged, investigating, contained, resolved, closed (forward-only)
    attacker_ip = Column(String(100), nullable=True, index=True)
    target_host_id = Column(Integer, ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True, index=True)
    incident_id = Column(Integer, ForeignKey("agentic_incidents.id", ondelete="SET NULL"), nullable=True)
    mitre_ttp = Column(String(100), default="T1190")
    mitre_category = Column(String(100), default="Initial Access")
    assigned_to = Column(String(100), default="NOC Duty Analyst")
    reopen_count = Column(Integer, default=0)
    reopen_reason = Column(Text, nullable=True)
    resolution_summary = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    resolved_at = Column(DateTime, nullable=True)
    closed_at = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow)

    host = relationship("Host", foreign_keys=[target_host_id])
    incident = relationship("AgenticIncident", foreign_keys=[incident_id])
    artifacts = relationship("CaseArtifact", back_populates="case", cascade="all, delete-orphan")


class CaseArtifact(Base):
    __tablename__ = "case_artifacts"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    artifact_type = Column(String(50), default="note")  # note, evidence, observable, command_output, mitigation_log
    title = Column(String(255), nullable=False)
    content = Column(Text, nullable=False)
    created_by = Column(String(100), default="System")
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    case = relationship("Case", back_populates="artifacts")


class DetectionTuningRule(Base):
    __tablename__ = "detection_tuning_rules"

    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(String(100), nullable=False, index=True)  # e.g. crowdsecurity/http-probing, wazuh/100052
    rule_name = Column(String(255), nullable=False)
    source_system = Column(String(50), default="crowdsec")  # crowdsec, wazuh, modsec, maldet
    suppression_type = Column(String(50), default="ip_match")  # ip_match, host_match, uri_pattern, disable_rule
    match_value = Column(String(255), nullable=False)  # IP, subnet, URI pattern
    reason = Column(Text, nullable=False)  # Analyst rationale (AiSOC style)
    created_by = Column(String(100), default="NOC Administrator")
    is_active = Column(Boolean, default=True)
    expires_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
