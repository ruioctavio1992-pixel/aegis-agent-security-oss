"""Fail-closed OPA CLI adapter; OPA is a local process, never a network service."""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import selectors
import subprocess
import time
from typing import Callable

from mcp_filter import Context, _context

OPA_VERSION = "1.22.4"
OPA_BINARY_SHA256 = "35e3b352e715e80624ead6c89930d8585f6f7d94cdc409eb2a9fe36620dcccba"
POLICY_VERSION = "synthetic-v1"
POLICY_DIR = Path(__file__).resolve().parent / "policies"
POLICY_FILES = ("aegis.rego", "data.json")
POLICY_SHA256 = "bb261e1711e444b87a812af1dc99d99995dec7310e30dbad38c4e37f7a233405"
MAX_POLICY_FILE_BYTES = 64 * 1024
MAX_INPUT_BYTES = 2048
MAX_OUTPUT_BYTES = 8192
MAX_BINARY_BYTES = 100 * 1024 * 1024
SAFE_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class PDPError(Exception):
    """Constant safe initialization error; never contains child output."""


def policy_digest(policy_dir=POLICY_DIR):
    """Hash the exact allowlisted policy files with unambiguous framing."""
    digest = hashlib.sha256()
    root = Path(policy_dir).resolve(strict=True)
    total = 0
    for name in POLICY_FILES:
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("invalid policy files")
        content = path.read_bytes()
        if len(content) > MAX_POLICY_FILE_BYTES:
            raise ValueError("invalid policy files")
        total += len(content)
        digest.update(name.encode("ascii") + b"\0" + len(content).to_bytes(8, "big") + content)
    if total > MAX_POLICY_FILE_BYTES:
        raise ValueError("invalid policy files")
    return digest.hexdigest()


def _json_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def parse_opa_response(raw, expected_policy_sha256, expected_policy_version=POLICY_VERSION):
    """Parse only OPA's single-expression JSON envelope and exact decision schema."""
    if type(raw) is not bytes or len(raw) > MAX_OUTPUT_BYTES:
        return False
    try:
        doc = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=_json_pairs,
                         parse_constant=lambda _: (_ for _ in ()).throw(ValueError("constant")),
                         parse_float=lambda value: _finite_float(value))
        if type(doc) is not dict or set(doc) != {"result"}:
            return False
        result = doc["result"]
        if type(result) is not list or len(result) != 1:
            return False
        expressions = result[0].get("expressions") if type(result[0]) is dict else None
        if type(expressions) is not list or len(expressions) != 1:
            return False
        expression = expressions[0]
        if type(expression) is not dict or set(expression) != {"value", "text", "location"}:
            return False
        if expression["text"] != "data.aegis.authz.decision":
            return False
        decision = expression["value"]
        if type(decision) is not dict or set(decision) != {
            "allow", "reason", "policy_version", "policy_sha256"
        }:
            return False
        return (
            type(decision["allow"]) is bool
            and decision["reason"] == ("allow" if decision["allow"] else "deny_by_default")
            and decision["policy_version"] == expected_policy_version
            and decision["policy_sha256"] == expected_policy_sha256
            and decision["allow"] is True
        )
    except Exception:
        return False


def _finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite number")
    return number


class OPAProcessPDP:
    """Runs a pinned OPA binary with a pinned policy and a hard parent deadline.

    No HTTP listener or shell is used. The binary and policy paths are trusted
    deployment configuration. Audit events intentionally omit principal,
    tenant, account, resource ID, payload, stderr, and exception text.
    """
    def __init__(self, opa_binary, audit_sink: Callable[[dict], None], *,
                 policy_dir=POLICY_DIR, expected_policy_sha256=POLICY_SHA256,
                 expected_binary_sha256=OPA_BINARY_SHA256,
                 expected_opa_version=OPA_VERSION,
                 expected_policy_version=POLICY_VERSION, timeout_seconds=0.75):
        if not callable(audit_sink):
            raise ValueError("audit sink required")
        if type(timeout_seconds) not in (int, float) or not 0.01 <= timeout_seconds <= 2.0:
            raise ValueError("invalid timeout")
        if not SAFE_DIGEST.fullmatch(str(expected_policy_sha256)) or not SAFE_DIGEST.fullmatch(str(expected_binary_sha256)):
            raise ValueError("invalid integrity pin")
        try:
            binary_path = Path(opa_binary)
            if binary_path.is_symlink():
                raise ValueError
            self._binary = binary_path.resolve(strict=True)
            self._policy_dir = Path(policy_dir).resolve(strict=True)
        except Exception:
            raise PDPError("PDP initialization rejected") from None
        self._expected_policy_sha = expected_policy_sha256
        self._expected_binary_sha = expected_binary_sha256
        self._expected_opa_version = expected_opa_version
        self._expected_policy_version = expected_policy_version
        self._timeout = float(timeout_seconds)
        self._audit = audit_sink
        self._verify_binary()
        self._verify_version()
        if policy_digest(self._policy_dir) != self._expected_policy_sha:
            raise PDPError("PDP initialization rejected")

    def _verify_binary(self):
        if self._binary.is_symlink() or not self._binary.is_file() or not os.access(self._binary, os.X_OK):
            raise PDPError("PDP initialization rejected")
        if self._binary.stat().st_size > MAX_BINARY_BYTES:
            raise PDPError("PDP initialization rejected")
        digest = hashlib.sha256()
        with self._binary.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        if digest.hexdigest() != self._expected_binary_sha:
            raise PDPError("PDP initialization rejected")

    def _verify_version(self):
        try:
            result = subprocess.run([str(self._binary), "version"], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    timeout=2.0, check=False,
                                    env={"PATH": os.defpath, "LANG": "C", "LC_ALL": "C"})
            if result.returncode != 0 or len(result.stdout) > 2048:
                raise PDPError("PDP initialization rejected")
            first_line = result.stdout.decode("ascii", "strict").splitlines()[0]
            if first_line != f"Version: {self._expected_opa_version}":
                raise PDPError("PDP initialization rejected")
        except Exception as exc:
            if isinstance(exc, PDPError):
                raise
            raise PDPError("PDP initialization rejected") from None

    def _audit_event(self, allowed, reason):
        event = {
            "event": "authorization_decision",
            "allowed": bool(allowed),
            "reason": reason,
            "tool": "github-mock",
            "policy_version": self._expected_policy_version,
            "policy_sha256": self._expected_policy_sha,
        }
        try:
            self._audit(event)
            return True
        except Exception:
            return False

    def __call__(self, context: Context) -> bool:
        allowed = False
        reason = "pdp_error"
        try:
            _context(context)
            if context.policy_version != POLICY_VERSION or context.action != "read":
                reason = "deny_by_default"
            else:
                self._verify_binary()
                if policy_digest(self._policy_dir) != self._expected_policy_sha:
                    reason = "policy_integrity_mismatch"
                else:
                    document = {
                        "principal": context.principal,
                        "tenant": context.tenant_id,
                        "account": context.account_id,
                        "tool": context.server,
                        "method": context.method,
                        "schema_version": context.version,
                        "resource": {"type": "repository", "id": str(context.repository_id)},
                        "purpose": context.purpose,
                        "action": context.action,
                        "policy_version": context.policy_version,
                        "policy_sha256": self._expected_policy_sha,
                    }
                    encoded = json.dumps(document, separators=(",", ":"), allow_nan=False).encode("utf-8")
                    if len(encoded) > MAX_INPUT_BYTES:
                        reason = "deny_by_default"
                    else:
                        raw = self._evaluate(encoded)
                        allowed = parse_opa_response(raw, self._expected_policy_sha,
                                                     self._expected_policy_version)
                        reason = "allow" if allowed else "deny_by_default"
        except Exception:
            allowed = False
            reason = "pdp_error"
        if not self._audit_event(allowed, reason):
            return False
        return allowed

    def _evaluate(self, encoded_input):
        args = [str(self._binary), "eval", "--format=json", "--stdin-input", "--strict",
                "--fail", "--timeout", f"{max(1, int(self._timeout * 1000))}ms",
                "--data", str(self._policy_dir / "aegis.rego"),
                "--data", str(self._policy_dir / "data.json"), "data.aegis.authz.decision"]
        process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, close_fds=True,
                                   start_new_session=True,
                                   env={"PATH": os.defpath, "LANG": "C", "LC_ALL": "C"})
        selector = selectors.DefaultSelector()
        output = bytearray()
        deadline = time.monotonic() + self._timeout
        try:
            process.stdin.write(encoded_input)
            process.stdin.close()
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                events = selector.select(remaining)
                if not events:
                    raise TimeoutError
                for key, _ in events:
                    chunk = os.read(key.fd, 4096)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    output.extend(chunk)
                    if len(output) > MAX_OUTPUT_BYTES:
                        raise ValueError("oversized PDP output")
            remaining = deadline - time.monotonic()
            if remaining <= 0 or process.wait(timeout=remaining) != 0:
                raise TimeoutError
            return bytes(output)
        finally:
            selector.close()
            if process.poll() is None:
                process.kill()
                try:
                    process.wait(timeout=0.1)
                except subprocess.TimeoutExpired:
                    pass
            process.stdout.close()
            if process.stdin and not process.stdin.closed:
                process.stdin.close()
