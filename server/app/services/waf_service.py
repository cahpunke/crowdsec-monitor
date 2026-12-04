from typing import Dict, List, Any, Optional, Tuple
import re
import random
import datetime

# Profil pengecualian aturan CRS untuk aplikasi umum kampus
WAF_PROFILES: Dict[str, Dict[str, Any]] = {
    "moodle": {
        "name": "Moodle LMS (E-Learning)",
        "description": "Pengecualian CRS untuk Moodle: rich-text editor (Atto/TinyMCE), unggah materi naskah/PDF, webservice, OAuth2 callback, dan false positive evaluasi anomali.",
        "recommended_rules": [
            {"id": "941160", "desc": "XSS InjectionChecker: HTML Injection pada summary_editor / introeditor"},
            {"id": "941100", "desc": "XSS Attack Detected via libinjection pada konten editor teks"},
            {"id": "949110", "desc": "Inbound Anomaly Score Exceeded saat simpan kursus / modul"},
            {"id": "951240", "desc": "SQL Error Information Leakage pada response JSON / view.php"},
            {"id": "920420", "desc": "Multipart request header upload tugas & materi"}
        ],
        "directives": [
            "# =========================================================",
            "# Profil Pengecualian Moodle E-Learning UPGRIPNK",
            "# =========================================================",
            "",
            "# --- 1. Pengecualian false positive OAuth2 callback Moodle ---",
            "SecRule REQUEST_FILENAME \"@endsWith /admin/oauth2callback.php\" \\",
            "    \"id:10001,phase:1,pass,nolog,ctl:ruleRemoveById=949110\"",
            "",
            "# --- 2. Pengecualian endpoint file resource Moodle ---",
            "SecRule REQUEST_FILENAME \"@rx ^/(pluginfile|draftfile|repository|webservice)/\" \\",
            "    \"id:10002,phase:2,pass,nolog,ctl:ruleRemoveById=949110\"",
            "",
            "# --- 3. Pengecualian nama file mengandung (number)(number)(number) ---",
            "SecRule REQUEST_FILENAME \"@rx \\(\\d+\\)\\(\\d+\\)\\(\\d+\\)\" \\",
            "    \"id:10003,phase:2,pass,nolog,ctl:ruleRemoveById=949110\"",
            "",
            "# --- 4. Pengecualian halaman admin settings ---",
            "SecRule REQUEST_FILENAME \"@contains /admin/settings.php\" \\",
            "    \"id:10008,phase:2,pass,nolog,ctl:ruleRemoveById=949110\"",
            "",
            "# --- 5. Pengecualian response body course view ---",
            "SecRule REQUEST_FILENAME \"@endsWith /course/view.php\" \\",
            "    \"id:10004,phase:4,pass,nolog,ctl:ruleRemoveTargetById=951240;RESPONSE_BODY\"",
            "",
            "# --- 6. Pengecualian course edit & editor teks Atto/TinyMCE ---",
            "SecRule REQUEST_URI \"@beginsWith /course/edit.php\" \\",
            "    \"id:10005,phase:2,pass,nolog,ctl:ruleRemoveById=949110,ctl:ruleRemoveById=941160,ctl:ruleRemoveById=941100\"",
            "",
            "# --- 7. Target update ARGS editor rich-text ---",
            "SecRuleUpdateTargetById 941160 \"!ARGS:summary_editor[text]\"",
            "SecRuleUpdateTargetById 941160 \"!ARGS:introeditor[text]\"",
            "SecRuleUpdateTargetById 941100 \"!ARGS:summary_editor[text]\"",
            "SecRuleUpdateTargetById 941100 \"!ARGS:introeditor[text]\""
        ]
    },
    "ojs": {
        "name": "Open Journal Systems (OJS)",
        "description": "Pengecualian CRS untuk unggah naskah/PDF, editor WYSIWYG, dan metadata artikel jurnal ilmiah.",
        "recommended_rules": [
            {"id": "942100", "desc": "SQL Injection Detection - Payload teks panjang abstrak/naskah"},
            {"id": "941100", "desc": "XSS Detection - Tag HTML editor jurnal & bibliografi"},
            {"id": "920420", "desc": "Multipart request character set & header boundary upload naskah"}
        ],
        "directives": [
            "# Profil Pengecualian OJS UPGRIPNK",
            "SecRule REQUEST_URI \"@beginsWith /index.php/\" \"id:1001,phase:1,pass,nolog,ctl:ruleRemoveById=942100\"",
            "SecRule REQUEST_URI \"@contains /workflow/\" \"id:1002,phase:1,pass,nolog,ctl:ruleRemoveById=941100\"",
            "SecRule REQUEST_URI \"@contains /api/v1/\" \"id:1003,phase:1,pass,nolog,ctl:ruleRemoveById=920420\""
        ]
    },
    "wordpress": {
        "name": "WordPress (Portal & Web Kampus)",
        "description": "Pengecualian CRS untuk REST API Gutenberg, XML-RPC, dan form post builder.",
        "recommended_rules": [
            {"id": "949110", "desc": "Inbound Anomaly Score Exceeded saat publish postingan"},
            {"id": "980130", "desc": "Anomaly score evaluation untuk wp-admin & Gutenberg editor"},
            {"id": "920230", "desc": "Multiple URL encoding detection di file attachment media"}
        ],
        "directives": [
            "# Profil Pengecualian WordPress UPGRIPNK",
            "SecRule REQUEST_URI \"@beginsWith /wp-admin/\" \"id:2001,phase:1,pass,nolog,ctl:ruleRemoveById=949110\"",
            "SecRule REQUEST_URI \"@beginsWith /wp-json/\" \"id:2002,phase:1,pass,nolog,ctl:ruleRemoveById=980130\"",
            "SecRule REQUEST_URI \"@contains /wp-admin/async-upload.php\" \"id:2003,phase:1,pass,nolog,ctl:ruleRemoveById=920230\""
        ]
    },
    "siakad": {
        "name": "SIAKAD & SPMB (Sistem Akademik)",
        "description": "Pengecualian CRS untuk input nilai massal, form KRS mahasiswa, dan formulir biodata SPMB.",
        "recommended_rules": [
            {"id": "942100", "desc": "SQL Injection false-positive pada payload form nilai matriks"},
            {"id": "941100", "desc": "XSS false-positive pada kolom input catatan/evaluasi dosen"},
            {"id": "930110", "desc": "Path Traversal false-positive pada parameter download slip/KSS"}
        ],
        "directives": [
            "# Profil Pengecualian SIAKAD/SPMB UPGRIPNK",
            "SecRule REQUEST_URI \"@contains /input_nilai/\" \"id:3001,phase:1,pass,nolog,ctl:ruleRemoveById=942100\"",
            "SecRule REQUEST_URI \"@contains /form_spmb/\" \"id:3002,phase:1,pass,nolog,ctl:ruleRemoveById=941100\"",
            "SecRule REQUEST_URI \"@contains /cetak_krs/\" \"id:3003,phase:1,pass,nolog,ctl:ruleRemoveById=930110\""
        ]
    }
}

def get_all_waf_profiles() -> Dict[str, Any]:
    return WAF_PROFILES

def parse_modsec_log_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse satu baris log Apache error.log yang berisi ModSecurity Warning atau Access denied."""
    if 'ModSecurity:' not in line:
        return None

    res: Dict[str, Any] = {}
    
    # 1. Timestamp
    time_m = re.match(r'^\[([^\]]+)\]', line)
    raw_time = time_m.group(1) if time_m else ''
    res['timestamp_raw'] = raw_time
    
    # Format simplified timestamp
    clean_time = raw_time
    try:
        # e.g. Mon Oct 26 09:10:23.419380 2026 -> 26 Oct 09:10:23
        parts = raw_time.split()
        if len(parts) >= 4:
            clean_time = f"{parts[2]} {parts[1]} {parts[3].split('.')[0]}"
    except Exception:
        pass
    res['timestamp'] = clean_time

    # 2. Client IP & Port
    ip_m = re.search(r'\[client\s+([0-9.]+)(?::(\d+))?\]', line)
    res['client_ip'] = ip_m.group(1) if ip_m else '-'
    res['client_port'] = ip_m.group(2) if (ip_m and ip_m.group(2)) else ''

    # 3. Status Action
    is_denied = ('Access denied with code' in line or 'code 403' in line)
    res['is_blocked'] = is_denied
    res['action_type'] = 'BLOCKED (403)' if is_denied else 'WARNING'

    # Helper extractor for [tag "value"]
    def get_tag(tag_name: str) -> str:
        m = re.search(r'\[' + tag_name + r'\s+\"([^\"]+)\"\]', line)
        return m.group(1) if m else ''

    # 4. ModSecurity Tags
    rule_id = get_tag('id')
    res['rule_id'] = rule_id
    res['msg'] = get_tag('msg')
    res['severity'] = get_tag('severity') or ('CRITICAL' if is_denied else 'WARNING')
    res['hostname'] = get_tag('hostname') or '-'
    res['uri'] = get_tag('uri') or '-'
    res['unique_id'] = get_tag('unique_id') or ''
    res['file'] = get_tag('file')
    
    # Matched target / parameter
    target_m = re.search(r'\sat\s+([A-Za-z0-9_:[\]\.\-]+)\.', line)
    res['target'] = target_m.group(1) if target_m else ''
    
    # Matched payload snippet
    data_val = get_tag('data')
    if not data_val and 'Matched Data:' in line:
        dm = re.search(r'Matched Data:\s*([^\s\]]+(?:\s+[^\s\]]+){0,5})', line)
        if dm:
            data_val = dm.group(1)
    res['matched_data'] = (data_val[:120] + '...') if len(data_val) > 120 else data_val

    # Referer
    ref_m = re.search(r'referer:\s*([^\s,]+)', line)
    res['referer'] = ref_m.group(1) if ref_m else ''

    # Category classification
    tag_str = line.lower()
    if 'attack-xss' in tag_str or 'xss' in res['msg'].lower():
        res['category'] = 'XSS'
        res['cat_badge'] = 'bg-amber-950 text-amber-300 border-amber-800'
    elif 'attack-sqli' in tag_str or 'sql' in res['msg'].lower():
        res['category'] = 'SQLi'
        res['cat_badge'] = 'bg-rose-950 text-rose-300 border-rose-800'
    elif 'anomaly_score' in tag_str or 'anomaly' in res['msg'].lower():
        res['category'] = 'Anomaly 403'
        res['cat_badge'] = 'bg-red-950 text-red-400 border-red-800 font-bold'
    elif 'attack-rce' in tag_str or 'rce' in res['msg'].lower():
        res['category'] = 'RCE'
        res['cat_badge'] = 'bg-purple-950 text-purple-300 border-purple-800'
    elif 'protocol' in tag_str:
        res['category'] = 'Protocol'
        res['cat_badge'] = 'bg-blue-950 text-blue-300 border-blue-800'
    else:
        res['category'] = 'CRS'
        res['cat_badge'] = 'bg-slate-800 text-slate-300 border-slate-700'

    res['raw_line'] = line
    return res

def correlate_modsec_events(raw_lines: List[str]) -> List[Dict[str, Any]]:
    """Parse multiple lines and correlate 403 Access Denied events with their root-cause Warnings."""
    parsed_items = []
    for line in raw_lines:
        item = parse_modsec_log_line(line.strip())
        if item:
            parsed_items.append(item)

    # Map by unique_id to correlate root cause
    uid_warnings: Dict[str, List[Dict[str, Any]]] = {}
    for it in parsed_items:
        uid = it.get('unique_id')
        if uid and not it.get('is_blocked'):
            if uid not in uid_warnings:
                uid_warnings[uid] = []
            uid_warnings[uid].append(it)

    enriched_events = []
    for it in parsed_items:
        uid = it.get('unique_id')
        if it.get('is_blocked'):
            # This is 403 Access Denied (usually rule 949110)
            correlated = uid_warnings.get(uid, []) if uid else []
            if correlated:
                # Primary root cause is the most severe warning (e.g. 941160 or 941100)
                root = correlated[0]
                it['root_cause_rule_id'] = root.get('rule_id')
                it['root_cause_msg'] = root.get('msg')
                it['root_cause_target'] = root.get('target')
                it['root_cause_category'] = root.get('category')
                it['root_cause_data'] = root.get('matched_data')
                it['all_triggered_rules'] = list(set([r.get('rule_id') for r in correlated if r.get('rule_id')]))
            else:
                it['root_cause_rule_id'] = it.get('rule_id')
                it['root_cause_msg'] = it.get('msg')
                it['root_cause_target'] = it.get('target')
                it['root_cause_category'] = it.get('category')
                it['root_cause_data'] = it.get('matched_data')
                it['all_triggered_rules'] = [it.get('rule_id')] if it.get('rule_id') else []
        else:
            it['root_cause_rule_id'] = it.get('rule_id')
            it['root_cause_msg'] = it.get('msg')
            it['root_cause_target'] = it.get('target')
            it['root_cause_category'] = it.get('category')
            it['root_cause_data'] = it.get('matched_data')
            it['all_triggered_rules'] = [it.get('rule_id')] if it.get('rule_id') else []

        enriched_events.append(it)

    # Return in reverse chronological order (newest first)
    enriched_events.reverse()
    return enriched_events

def generate_smart_bypass_directive(
    uri_path: str,
    rule_id: str = "941160",
    target_param: str = "",
    match_type: str = "endsWith",
    bypass_mode: str = "path_all_rules",
    custom_rule_id: Optional[int] = None
) -> Tuple[str, int]:
    """Menghasilkan sintaks ModSecurity SecRule resmi untuk bypass/whitelist false-positive."""
    safe_path = uri_path.strip().split('?')[0]  # strip query string
    if not safe_path.startswith('/'):
        safe_path = '/' + safe_path

    # Unique SecRule ID in custom safe range 10100..89999
    sec_id = custom_rule_id or random.randint(10100, 89900)
    clean_rule_id = str(rule_id).strip()

    if bypass_mode == "path_all_rules":
        # Mode Rekomendasi: Hilangkan evaluasi anomali 949110 DAN rule spesifik pada path ini
        rules_to_remove = ["949110"]
        if clean_rule_id and clean_rule_id != "949110":
            rules_to_remove.append(clean_rule_id)
        ctl_chain = ",".join([f"ctl:ruleRemoveById={r}" for r in rules_to_remove])
        directive = (
            f"# Bypass False-Positive pada {safe_path} (Anti 403 Forbidden)\n"
            f'SecRule REQUEST_FILENAME "@{match_type} {safe_path}" \\\n'
            f'    "id:{sec_id},phase:1,pass,nolog,{ctl_chain}"\n'
        )

    elif bypass_mode == "path_target_param" and target_param:
        # Mode Presisi Parameter: Hanya abaikan field input spesifik
        clean_target = target_param.strip()
        directive = (
            f"# Bypass Field Input False-Positive {clean_target} pada {safe_path}\n"
            f'SecRule REQUEST_FILENAME "@{match_type} {safe_path}" \\\n'
            f'    "id:{sec_id},phase:2,pass,nolog,ctl:ruleRemoveTargetById={clean_rule_id};{clean_target}"\n'
        )

    elif bypass_mode == "path_specific_rule":
        # Mode Spesifik Rule ID
        directive = (
            f"# Whitelist Rule {clean_rule_id} pada {safe_path}\n"
            f'SecRule REQUEST_FILENAME "@{match_type} {safe_path}" \\\n'
            f'    "id:{sec_id},phase:1,pass,nolog,ctl:ruleRemoveById={clean_rule_id}"\n'
        )

    else:
        # Default global rule removal
        directive = (
            f"# Global Whitelist Rule {clean_rule_id}\n"
            f"SecRuleRemoveById {clean_rule_id}\n"
        )

    return directive, sec_id

def generate_rule_exclusion_directive(rule_id: str, path_pattern: str = "") -> str:
    clean_id = rule_id.strip()
    if path_pattern:
        safe_path = path_pattern.strip().replace('"', '')
        return f'SecRule REQUEST_URI "@contains {safe_path}" "id:{int(clean_id) + 900000},phase:1,pass,nolog,ctl:ruleRemoveById={clean_id}"\n'
    return f'SecRuleRemoveById {clean_id}\n'
