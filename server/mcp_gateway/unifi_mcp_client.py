import os
import time
import json
import logging
from typing import Dict, Any, Optional, List
import requests

logger = logging.getLogger("mcp.unifi_client")

UNIFI_MCP_URL = os.getenv("UNIFI_MCP_SERVER_URL", "http://127.0.0.1:3006/mcp")
_SESSION_ID: Optional[str] = None


def _parse_sse_or_json(resp: requests.Response) -> Dict[str, Any]:
    text = resp.text.strip()
    if not text:
        return {}
    if text.startswith("{"):
        return json.loads(text)
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            payload = line[5:].strip()
            if payload:
                return json.loads(payload)
    return {}


def _ensure_session(force_new: bool = False) -> str:
    global _SESSION_ID
    if _SESSION_ID and not force_new:
        return _SESSION_ID

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "crowdsec-monitor", "version": "1.0.0"},
        },
    }
    r = requests.post(UNIFI_MCP_URL, headers=headers, json=init_payload, timeout=10)
    r.raise_for_status()
    sid = r.headers.get("mcp-session-id")
    if not sid:
        raise RuntimeError("UniFi MCP server did not return mcp-session-id")
    _SESSION_ID = sid

    headers["mcp-session-id"] = sid
    requests.post(
        UNIFI_MCP_URL,
        headers=headers,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        timeout=5,
    )
    return sid


def _rpc_call(method: str, params: Optional[Dict[str, Any]] = None, timeout: int = 20) -> Dict[str, Any]:
    sid = _ensure_session()
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "mcp-session-id": sid,
    }
    payload = {
        "jsonrpc": "2.0",
        "id": int(time.time() * 1000) % 1000000,
        "method": method,
        "params": params or {},
    }
    r = requests.post(UNIFI_MCP_URL, headers=headers, json=payload, timeout=timeout)
    if r.status_code in (400, 404):
        sid = _ensure_session(force_new=True)
        headers["mcp-session-id"] = sid
        r = requests.post(UNIFI_MCP_URL, headers=headers, json=payload, timeout=timeout)
    r.raise_for_status()
    return _parse_sse_or_json(r)


def list_unifi_mcp_tools() -> List[Dict[str, Any]]:
    """Mengambil daftar tools yang terdaftar di UniFi Network MCP Server."""
    try:
        data = _rpc_call("tools/list", {}, timeout=10)
        return data.get("result", {}).get("tools", [])
    except Exception as e:
        logger.error(f"Gagal mengambil daftar tools dari UniFi MCP Server: {e}")
        return []


def call_unifi_mcp(tool_name: str, arguments: Optional[Dict[str, Any]] = None) -> str:
    """Mengeksekusi tool di UniFi Network MCP Server via JSON-RPC Streamable HTTP."""
    try:
        data = _rpc_call(
            "tools/call",
            {"name": tool_name, "arguments": arguments or {}},
            timeout=30,
        )
        if "error" in data:
            return f"Error dari UniFi MCP: {data['error']}"
        result = data.get("result", {})
        content = result.get("content", [])
        text_out = "\n".join(c.get("text", "") for c in content if isinstance(c, dict))
        if not text_out and "structuredContent" in result:
            text_out = json.dumps(result["structuredContent"], indent=2)
        return text_out or "Eksekusi berhasil (tidak ada konten output)."
    except Exception as e:
        logger.error(f"Gagal memanggil tool '{tool_name}' di UniFi MCP: {e}")
        return f"UniFi MCP Exception: {str(e)}"


def check_unifi_mcp_ready() -> Dict[str, Any]:
    """Memeriksa status kesiapan UniFi Network MCP Server."""
    try:
        tools = list_unifi_mcp_tools()
        return {
            "online": len(tools) > 0,
            "tools_count": len(tools),
            "endpoint": UNIFI_MCP_URL,
        }
    except Exception as e:
        return {"online": False, "error": str(e), "endpoint": UNIFI_MCP_URL}
