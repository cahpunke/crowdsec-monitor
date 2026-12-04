import os
import time
import json
import logging
from typing import Dict, Any, Optional, List
import requests

logger = logging.getLogger("mcp.wazuh_client")

WAZUH_MCP_URL = os.getenv("WAZUH_MCP_SERVER_URL", "http://127.0.0.1:3005")
WAZUH_MCP_API_KEY = os.getenv("WAZUH_MCP_API_KEY", "wazuh_UiV_TK_DM6ceoH40PYJe7td6wA8VUU9SeG7UDQND-CA")

_CACHED_TOKEN: Optional[str] = None
_TOKEN_EXPIRES_AT: float = 0.0

def get_wazuh_mcp_token() -> str:
    """Mengambil atau memperbarui Bearer Token dari Wazuh MCP Server."""
    global _CACHED_TOKEN, _TOKEN_EXPIRES_AT
    now = time.time()
    if _CACHED_TOKEN and now < _TOKEN_EXPIRES_AT - 60:
        return _CACHED_TOKEN

    try:
        res = requests.post(
            f"{WAZUH_MCP_URL}/auth/token",
            json={"api_key": WAZUH_MCP_API_KEY},
            timeout=5
        )
        res.raise_for_status()
        data = res.json()
        _CACHED_TOKEN = data.get("access_token")
        expires_in = data.get("expires_in", 3600)
        _TOKEN_EXPIRES_AT = now + expires_in
        return _CACHED_TOKEN
    except Exception as e:
        logger.error(f"Gagal mengambil token Wazuh MCP Server ({WAZUH_MCP_URL}): {e}")
        raise

def call_wazuh_mcp(tool_name: str, arguments: Optional[Dict[str, Any]] = None) -> str:
    """
    Mengeksekusi tool di Wazuh MCP Server via JSON-RPC Streamable HTTP.
    Mendukung seluruh 55 tools resmi Wazuh SIEM.
    """
    token = get_wazuh_mcp_token()
    payload = {
        "jsonrpc": "2.0",
        "id": int(time.time() * 1000) % 1000000,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments or {}
        }
    }

    try:
        r = requests.post(
            f"{WAZUH_MCP_URL}/mcp",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json"
            },
            json=payload,
            stream=True,
            timeout=15
        )
        r.raise_for_status()

        result_text = ""
        try:
            for line in r.iter_lines():
                if line:
                    decoded = line.decode("utf-8", errors="replace").strip()
                    if decoded.startswith("data:"):
                        decoded = decoded[5:].strip()
                    try:
                        data = json.loads(decoded)
                        if "error" in data:
                            return f"Error dari Wazuh MCP: {data['error']}"
                        content = data.get("result", {}).get("content", [])
                        result_text = "\n".join(c.get("text", "") for c in content)
                        break
                    except json.JSONDecodeError:
                        continue
        finally:
            r.close()

        return result_text or "Eksekusi berhasil (tidak ada konten output)."
    except Exception as e:
        logger.error(f"Gagal memanggil tool '{tool_name}' di Wazuh MCP: {e}")
        return f"Wazuh MCP Exception: {str(e)}"

def check_wazuh_mcp_ready() -> Dict[str, Any]:
    """Memeriksa status kesiapan Wazuh MCP Server (Manager, Indexer, Memory)."""
    try:
        res = requests.get(f"{WAZUH_MCP_URL}/ready", timeout=5)
        if res.status_code == 200:
            return {"online": True, **res.json()}
        return {"online": False, "status_code": res.status_code, "detail": res.text}
    except Exception as e:
        return {"online": False, "error": str(e)}

def list_wazuh_mcp_tools() -> List[Dict[str, Any]]:
    """Mengambil katalog lengkap seluruh tools yang disediakan Wazuh MCP Server."""
    try:
        token = get_wazuh_mcp_token()
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }
        r = requests.post(
            f"{WAZUH_MCP_URL}/mcp",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json"
            },
            json=payload,
            stream=True,
            timeout=10
        )
        r.raise_for_status()
        tools_list = []
        try:
            for line in r.iter_lines():
                if line:
                    decoded = line.decode("utf-8", errors="replace").strip()
                    if decoded.startswith("data:"):
                        decoded = decoded[5:].strip()
                    try:
                        data = json.loads(decoded)
                        tools_list = data.get("result", {}).get("tools", [])
                        break
                    except json.JSONDecodeError:
                        continue
        finally:
            r.close()
        return tools_list
    except Exception as e:
        logger.error(f"Gagal mengambil daftar tools dari Wazuh MCP Server: {e}")
        return []
