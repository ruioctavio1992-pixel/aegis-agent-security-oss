"""Synthetic policy-enforced tool gateway around the MCP response sanitizer."""
from dataclasses import dataclass
import json
from typing import Callable, Mapping

from mcp_filter import MAX_BYTES, Context, _bounded, _context, sanitize

MAX_ARGUMENT_BYTES = 8192
GATEWAY_DENY = {"status": "deny", "code": "CALL_REJECTED"}


@dataclass(frozen=True)
class ToolCall:
    """Agent request values; identity and resource scope come from Context."""
    server: str
    method: str
    repository_id: int
    action: str
    arguments: dict


class SecurityGateway:
    """Mandatory PEP for the gateway's fixed, trusted tool registry.

    The registry is configured by the host, not supplied by an agent. A request
    is authorized before execution and its response is authorized and sanitized
    before return. This demonstration has no network connector.
    """
    def __init__(self, pdp: Callable[[Context], bool],
                 tools: Mapping[tuple[str, str], Callable[[dict], object]],
                 audit_sink: Callable[[dict], None]):
        if not callable(pdp) or not callable(audit_sink) or type(tools) is not dict:
            raise ValueError("gateway configuration rejected")
        if any(not callable(tool) for tool in tools.values()):
            raise ValueError("gateway configuration rejected")
        self._pdp = pdp
        self._tools = dict(tools)
        self._audit = audit_sink

    def _audit_decision(self, allowed, context, phase, reason):
        event = {
            "event": "gateway_decision",
            "phase": phase,
            "allowed": bool(allowed),
            "reason": reason,
            "tool": context.server if type(context) is Context else "unknown",
            "method": context.method if type(context) is Context else "unknown",
            "action": context.action if type(context) is Context else "unknown",
            "policy_version": context.policy_version if type(context) is Context else "unknown",
        }
        try:
            self._audit(event)
            return True
        except Exception:
            return False

    def invoke(self, context: Context, call: ToolCall) -> dict:
        try:
            _context(context)
            if type(call) is not ToolCall:
                raise ValueError
            if (call.server, call.method, call.repository_id, call.action) != (
                context.server, context.method, context.repository_id, context.action
            ):
                raise ValueError
            if type(call.arguments) is not dict or call.action != "read":
                raise ValueError
            encoded_request = json.dumps(call.arguments, separators=(",", ":"),
                                         allow_nan=False).encode("utf-8")
            if len(encoded_request) > MAX_ARGUMENT_BYTES:
                raise ValueError
            _bounded(call.arguments)
            executor = self._tools.get((context.server, context.method))
            if executor is None:
                raise ValueError
        except Exception:
            self._audit_decision(False, None, "pre", "request_rejected")
            return dict(GATEWAY_DENY)

        try:
            permitted = self._pdp(context) is True
        except Exception:
            permitted = False
        if not self._audit_decision(permitted, context, "pre",
                                    "allow" if permitted else "authorization_denied"):
            return dict(GATEWAY_DENY)
        if not permitted:
            return dict(GATEWAY_DENY)

        try:
            response = executor(call.arguments)
            _bounded(response)
            encoded_response = json.dumps(response, separators=(",", ":"),
                                          allow_nan=False).encode("utf-8")
            if len(encoded_response) > MAX_BYTES:
                raise ValueError
        except Exception:
            self._audit_decision(False, context, "post", "tool_or_response_rejected")
            return dict(GATEWAY_DENY)

        sanitized = sanitize(encoded_response, context, self._pdp)
        allowed = sanitized.get("status") == "allow"
        if not self._audit_decision(allowed, context, "post",
                                    "allow" if allowed else "response_rejected"):
            return dict(GATEWAY_DENY)
        if not allowed:
            return dict(GATEWAY_DENY)
        return sanitized
