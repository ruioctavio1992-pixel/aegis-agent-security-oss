"""Fail-closed projection for synthetic MCP repository metadata.

This module is a local prototype. It has no network, persistence, telemetry,
credential handling, or production MCP transport integration. ``Context`` must
be constructed by a trusted gateway; a caller-controlled response is never an
identity source.
"""
import json
import math
import re
from dataclasses import dataclass
from typing import Callable, Protocol

MAX_BYTES = 16_384
MAX_DEPTH = 12
MAX_NODES = 512
MAX_ITEMS = 32
MAX_POLICY_INPUT_BYTES = 2_048
MAX_POLICY_TIMEOUT_SECONDS = 0.25
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z", re.ASCII)
IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,127}\Z", re.ASCII)
SECRET_LIKE = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9]+|github_pat_[A-Za-z0-9_]+|"
    r"sk-(?:proj-)?[A-Za-z0-9_-]+|token|secret|password|bearer|cookie)", re.I
)


class Denied(Exception):
    """Internal denial; its message must never cross the boundary."""


@dataclass(frozen=True)
class Context:
    """Trusted request identity supplied by the gateway, never parsed from MCP."""
    principal: str
    server: str
    method: str
    version: str
    repository_id: int
    account_id: str = "synthetic-account"
    tenant_id: str = "synthetic-tenant"
    purpose: str = "synthetic-test"
    action: str = "read"
    policy_version: str = "synthetic-v1"


class Policy(Protocol):
    def __call__(self, context: Context) -> bool: ...


class OPAEvaluator(Protocol):
    """Transport supplied by the host; must honor the provided deadline."""
    def __call__(self, input_document: dict, timeout_seconds: float) -> object: ...


class OPACompatiblePDP:
    """Small OPA-shaped PDP adapter for a host-owned evaluator/test double.

    This does not launch OPA or make HTTP requests. The evaluator is expected to
    enforce the timeout argument at its transport boundary. Only the documented
    boolean result is accepted; missing, ambiguous, expired, or malformed output
    denies access.
    """
    def __init__(self, evaluator: OPAEvaluator, timeout_seconds: float = MAX_POLICY_TIMEOUT_SECONDS):
        if not callable(evaluator) or type(timeout_seconds) not in (float, int):
            raise ValueError("invalid PDP configuration")
        if not 0 < timeout_seconds <= MAX_POLICY_TIMEOUT_SECONDS:
            raise ValueError("invalid PDP configuration")
        self._evaluator = evaluator
        self._timeout = float(timeout_seconds)

    def __call__(self, context: Context) -> bool:
        try:
            _context(context)
            if (context.server, context.method, context.version) not in PROJECTORS:
                return False
            document = {
                "input": {
                    "principal": context.principal,
                    "tenant": context.tenant_id,
                    "account": context.account_id,
                    "server": context.server,
                    "tool": context.server,
                    "method": context.method,
                    "schema_version": context.version,
                    "purpose": context.purpose,
                    "action": context.action,
                    "policy_version": context.policy_version,
                    "account_id": context.account_id,
                    "resource": {"type": "repository", "id": context.repository_id},
                }
            }
            encoded = json.dumps(document, separators=(",", ":"), allow_nan=False).encode("utf-8")
            if len(encoded) > MAX_POLICY_INPUT_BYTES:
                return False
            response = self._evaluator(document, self._timeout)
            if type(response) is not dict or set(response) != {"result"}:
                return False
            result = response["result"]
            return type(result) is dict and set(result) == {"allow"} and result["allow"] is True
        except Exception:
            return False


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise Denied()
        result[key] = value
    return result


def _no_constant(_):
    raise Denied()


def _finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise Denied()
    return number


def _bounded(value):
    stack = [(value, 0)]
    count = 0
    text_bytes = 0
    while stack:
        item, depth = stack.pop()
        count += 1
        if depth > MAX_DEPTH or count > MAX_NODES or text_bytes > MAX_BYTES:
            raise Denied()
        if type(item) is dict:
            stack.extend((v, depth + 1) for v in item.values())
            stack.extend((k, depth + 1) for k in item.keys())
        elif type(item) is list:
            stack.extend((v, depth + 1) for v in item)
        elif type(item) is str:
            try:
                text_bytes += len(item.encode("utf-8", "strict"))
            except UnicodeError:
                raise Denied() from None
        elif type(item) is float:
            if not math.isfinite(item):
                raise Denied()
        elif item is None or type(item) in (bool, int):
            continue
        else:
            raise Denied()
    if text_bytes > MAX_BYTES:
        raise Denied()


def _identity(value):
    if type(value) is not str or not IDENTITY.fullmatch(value) or SECRET_LIKE.search(value):
        raise Denied()
    return value


def _name(value):
    if type(value) is not str or not NAME.fullmatch(value) or SECRET_LIKE.search(value):
        raise Denied()
    return value


def _id(value):
    if type(value) is not int or not 0 < value < 2**63:
        raise Denied()
    return value


def _context(context):
    if type(context) is not Context:
        raise Denied()
    _identity(context.principal)
    _identity(context.account_id)
    _identity(context.tenant_id)
    _identity(context.purpose)
    _identity(context.policy_version)
    if context.action not in ("read", "write", "send", "delete", "permission_change"):
        raise Denied()
    if context.server != "github-mock" or type(context.server) is not str:
        raise Denied()
    if type(context.method) is not str or type(context.version) is not str:
        raise Denied()
    _id(context.repository_id)


def _project_repo(data, context):
    if type(data) is not dict or _id(data.get("id")) != context.repository_id:
        raise Denied()
    if data.get("private") is not True:
        raise Denied()
    # Positive projection: provider URLs, descriptions and all extra fields drop.
    return {"id": data["id"], "name": _name(data.get("name")), "private": True}


def _project_listing(data, context):
    if type(data) is not list or len(data) > MAX_ITEMS:
        raise Denied()
    result = []
    for item in data:
        if type(item) is not dict or _id(item.get("repository_id")) != context.repository_id:
            raise Denied()
        if item.get("type") not in ("file", "dir"):
            raise Denied()
        size = item.get("size")
        if type(size) is not int or not 0 <= size <= 10**9:
            raise Denied()
        result.append({"name": _name(item.get("name")), "type": item["type"], "size": size})
    return result


PROJECTORS = {
    ("github-mock", "repository.metadata", "1"): _project_repo,
    ("github-mock", "repository.list", "1"): _project_listing,
}


def sanitize(raw: bytes, context: Context, authorize: Policy) -> dict:
    """Return projected metadata or one constant denial response.

    No input, exception, traceback, or policy output is logged or returned.
    """
    try:
        if type(raw) is not bytes or len(raw) > MAX_BYTES:
            raise Denied()
        _context(context)
        projector = PROJECTORS.get((context.server, context.method, context.version))
        if projector is None:
            raise Denied()
        data = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_pairs,
                          parse_constant=_no_constant, parse_float=_finite_float)
        _bounded(data)
        if not callable(authorize) or authorize(context) is not True:
            raise Denied()
        return {"status": "allow", "data": projector(data, context)}
    except Exception:
        return {"status": "deny", "code": "RESPONSE_REJECTED"}
