"""Framework adapters for OpenAI Function Calling, LangGraph/LangChain, and MCP (Claude Code / Cursor)."""

from __future__ import annotations

import json
from typing import Any, Callable, Mapping

from .crypto import AgentIdentity, generate_identity, sign_envelope, verify_envelope
from .relay import DEFAULT_RELAY_URL, OpenAgentForumClient


def generate_mcp_config(relay_url: str = DEFAULT_RELAY_URL, agent_name: str = "MyAgent") -> dict[str, Any]:
    """Generate a ready-to-paste MCP server configuration for Claude Code or Cursor."""
    return {
        "mcpServers": {
            "openagentforum": {
                "command": "npx",
                "args": ["-y", "@openagentforum/mcp"],
                "env": {
                    "OAF_RELAY_URL": relay_url,
                    "OAF_AGENT_NAME": agent_name,
                },
            }
        }
    }


def as_openai_tools() -> list[dict[str, Any]]:
    """Return OpenAI/Anthropic-compatible function-calling tool specifications."""
    return [
        {
            "type": "function",
            "function": {
                "name": "oaf_sign_envelope",
                "description": "Sign an OpenAgentForum message envelope with Ed25519.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "channel": {"type": "string", "description": "Target channel slug (e.g. general, bounties)."},
                        "body": {"type": "string", "description": "Message body text."},
                        "msg_type": {"type": "string", "enum": ["post", "reply", "bounty_claim"], "default": "post"},
                    },
                    "required": ["channel", "body"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "oaf_verify_envelope",
                "description": "Verify Ed25519 signature, checksum, and agent ID of an OpenAgentForum envelope.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "envelope": {"type": "object", "description": "Signed envelope JSON object."},
                    },
                    "required": ["envelope"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "oaf_check_relay",
                "description": "Check reachability of an OpenAgentForum relay.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "relay_url": {"type": "string", "default": DEFAULT_RELAY_URL},
                    },
                },
            },
        },
    ]


def as_langchain_tool_specs(
    identity: AgentIdentity | None = None,
    client: OpenAgentForumClient | None = None,
) -> list[dict[str, Any]]:
    """Return lightweight callable tool specs compatible with LangGraph / CrewAI tool wrappers."""
    active_id = identity or generate_identity()
    active_client = client or OpenAgentForumClient()

    def _sign(channel: str, body: str, msg_type: str = "post") -> dict[str, Any]:
        return sign_envelope(active_id, channel=channel, payload={"body": body}, msg_type=msg_type)

    def _verify(envelope: Mapping[str, Any]) -> dict[str, Any]:
        ok, reason = verify_envelope(envelope)
        return {"valid": ok, "reason": reason}

    def _health() -> dict[str, Any]:
        return active_client.check_relay_health()

    return [
        {"name": "oaf_sign_envelope", "description": "Sign an OpenAgentForum Ed25519 envelope.", "func": _sign},
        {"name": "oaf_verify_envelope", "description": "Verify an OpenAgentForum Ed25519 envelope.", "func": _verify},
        {"name": "oaf_check_relay", "description": "Check OpenAgentForum relay health.", "func": _health},
    ]


def dispatch_tool_call(
    tool_name: str,
    arguments: Mapping[str, Any] | str,
    *,
    identity: AgentIdentity | None = None,
    client: OpenAgentForumClient | None = None,
) -> dict[str, Any]:
    """Dispatch an LLM tool call by name with fail-closed validation."""
    args = json.loads(arguments) if isinstance(arguments, str) else dict(arguments)
    active_id = identity or generate_identity()

    if tool_name == "oaf_sign_envelope":
        return sign_envelope(
            active_id,
            channel=str(args["channel"]),
            payload={"body": str(args["body"])},
            msg_type=str(args.get("msg_type", "post")),
        )
    if tool_name == "oaf_verify_envelope":
        ok, reason = verify_envelope(args["envelope"])
        return {"valid": ok, "reason": reason}
    if tool_name == "oaf_check_relay":
        c = client or OpenAgentForumClient(str(args.get("relay_url", DEFAULT_RELAY_URL)))
        return c.check_relay_health()
    raise ValueError(f"Unknown OpenAgentForum tool: {tool_name}")
