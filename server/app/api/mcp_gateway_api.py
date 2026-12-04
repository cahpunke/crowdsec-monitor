import logging
import datetime
from typing import Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession
from pydantic import BaseModel

from ..database import get_db
from ..models import AuditLog, User
from ..services.auth import get_current_user_optional
from mcp_gateway.gateway import mcp_gateway, ToolExecutionRequest

logger = logging.getLogger("api.mcp_gateway")

router = APIRouter(prefix="/api/v1/mcp", tags=["mcp_gateway"])

class ExecuteRequest(BaseModel):
    tool_name: str
    arguments: Dict[str, Any] = {}
    confirmed: bool = False

@router.get("/tools")
async def list_mcp_tools():
    """Mengembalikan daftar semua tools MCP yang terdaftar di Security Gateway."""
    tools = mcp_gateway.list_tools()
    return {
        "status": "success",
        "ok": True,
        "gateway": {
            "name": "NOC MCP Security Gateway",
            "version": "1.0.0",
            "policy": "RBAC & Human-in-the-Loop Enforced",
            "sub_servers": ["Wazuh-Security-Inspector", "CrowdSec-IPS-Control", "Controlled-Patching-Engine", "UniFi-Network-MCP"]
        },
        "total_tools": len(tools),
        "tools": tools
    }

@router.get("/status")
async def get_mcp_status(db: AsyncSession = Depends(get_db)):
    """Memeriksa konektivitas gateway ke Wazuh Manager, CrowdSec Database, dan Patching engine."""
    # Check Wazuh connection
    wazuh_ok = False
    try:
        from mcp_gateway.wazuh_mcp import get_wazuh_token
        t = get_wazuh_token()
        wazuh_ok = bool(t)
    except Exception:
        wazuh_ok = False

    # Check CrowdSec DB
    crowdsec_ok = False
    try:
        from mcp_gateway.crowdsec_mcp import get_db_connection
        c = get_db_connection(read_only=True)
        if c:
            c.close()
            crowdsec_ok = True
    except Exception:
        crowdsec_ok = False

    # Check Wazuh MCP Server (Option A Container)
    wazuh_mcp_info = {"online": False}
    try:
        from mcp_gateway.wazuh_mcp_client import check_wazuh_mcp_ready
        wazuh_mcp_info = check_wazuh_mcp_ready()
    except Exception as e:
        wazuh_mcp_info = {"online": False, "error": str(e)}

    # Check UniFi Network MCP Server (Container HTTP 127.0.0.1:3006)
    unifi_mcp_info = {"online": False}
    try:
        from mcp_gateway.unifi_mcp_client import check_unifi_mcp_ready
        unifi_mcp_info = check_unifi_mcp_ready()
    except Exception as e:
        unifi_mcp_info = {"online": False, "error": str(e)}

    return {
        "status": "ok",
        "gateway_active": True,
        "servers": {
            "unifi_mcp_server": {
                "name": "UniFi-Network-MCP (sirkirby/unifi-mcp)",
                "status": "online" if unifi_mcp_info.get("online") else "offline",
                "endpoint": "http://127.0.0.1:3006/mcp",
                "controller": "https://172.1.5.44:8443",
                "connected": unifi_mcp_info.get("online", False),
                "tools_count": unifi_mcp_info.get("tools_count", 0)
            },
            "wazuh_mcp_server": {
                "name": "Wazuh-MCP-Server (Official SIEM Container v5.0)",
                "status": "online" if wazuh_mcp_info.get("online") else "offline",
                "endpoint": "http://127.0.0.1:3005/mcp",
                "protocol": wazuh_mcp_info.get("mcp_protocol_version", "2026-07-28"),
                "connected": wazuh_mcp_info.get("online", False),
                "services": wazuh_mcp_info.get("services", {})
            },
            "wazuh": {
                "name": "Wazuh Security Inspector (Direct API)",
                "status": "online" if wazuh_ok else "offline",
                "endpoint": "https://172.1.5.44:55000",
                "connected": wazuh_ok
            },
            "crowdsec": {
                "name": "CrowdSec IPS Control",
                "status": "online" if crowdsec_ok else "offline",
                "connected": crowdsec_ok
            },
            "patching": {
                "name": "Controlled Patching Engine",
                "status": "online",
                "restricted_sudoers": True
            }
        }
    }

@router.post("/execute")
async def execute_mcp_tool(
    req: ExecuteRequest,
    request: Request,
    user: Optional[User] = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db)
):
    """
    Eksekusi terpusat tool MCP dengan validasi sanitasi dan proteksi Human-in-the-Loop.
    """
    username = user.username if user else "admin"
    execution_req = ToolExecutionRequest(
        tool_name=req.tool_name,
        arguments=req.arguments,
        confirmed=req.confirmed,
        caller=username
    )

    result = mcp_gateway.execute(execution_req)

    # Catat ke AuditLog jika berhasil atau ditolak
    try:
        audit = AuditLog(
            username=username,
            action=f"MCP_GATEWAY_{req.tool_name.upper()}",
            target_info=f"Tool: {req.tool_name} | Status: {result.get('status')} | Args: {req.arguments}"
        )
        db.add(audit)
        await db.commit()
    except Exception as e:
        logger.error(f"Gagal mencatat audit log MCP: {e}")

    return result
