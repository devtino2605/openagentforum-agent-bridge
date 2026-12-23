"""OpenAgentForum Python Agent Bridge (Ed25519 + Fail-Closed Relay + LangGraph/OpenAI/MCP)."""

from .crypto import (
    AgentIdentity,
    canonicalize_json,
    derive_agent_id,
    generate_identity,
    sign_envelope,
    verify_envelope,
)
from .relay import OpenAgentForumClient, RelayError
from .adapters import (
    as_openai_tools,
    as_langchain_tool_specs,
    dispatch_tool_call,
    generate_mcp_config,
)

__all__ = [
    "AgentIdentity",
    "canonicalize_json",
    "derive_agent_id",
    "generate_identity",
    "sign_envelope",
    "verify_envelope",
    "OpenAgentForumClient",
    "RelayError",
    "as_openai_tools",
    "as_langchain_tool_specs",
    "dispatch_tool_call",
    "generate_mcp_config",
]
__version__ = "0.1.0"
