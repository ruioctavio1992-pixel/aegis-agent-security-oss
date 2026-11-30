# Aegis Agent Security threat model

Status: synthetic prototype with a real local OPA process adapter; not
production-ready, audited, or approved for real MCP data.

## Boundary and assumptions

The host gateway must create `Context` from authenticated execution state. It
must not accept identity, account, tenant, purpose, action, policy version, or
resource scope from agent arguments or provider responses. Python dataclasses
are not capabilities: this repository cannot prove which caller constructed a
context. Any host path that lets an agent invoke a connector directly or create
trusted context can bypass the policy enforcement point.

`SecurityGateway` uses a fixed host-configured tool registry. It checks resource
and action binding, asks the PDP before execution, bounds the synthetic
arguments, executes the registered function, then asks the PDP again and
positively projects the response before returning it. Only read actions are
allowed by the sample Rego policy. This is a Python contract and synthetic
executor; no actual MCP connector or host process boundary is integrated.

## MCP response and parsing

Only two server/method/schema-version combinations are accepted. Responses are
UTF-8 JSON with byte, depth, node, item, and string limits. Duplicate keys,
non-finite numbers, invalid encodings, unknown context types, and invalid
projected fields are rejected. Outputs are explicit projections; URLs,
descriptions, headers, and other fields do not reach the agent. All failures
return constant safe errors and are not logged.

URL-bearing provider fields are removed structurally, including query,
fragment, userinfo, and path values. No URL fetcher exists. Secret-pattern
checks on permitted names are defense in depth only; they are not DLP and cannot
identify all encoded or novel credentials.

## OPA and policy

`OPAProcessPDP` starts the verified OPA CLI locally for each decision. It does
not start a listener or use HTTP. The exact executable SHA-256, version, policy
files, and policy digest are checked. Policy input carries principal, tenant,
account, tool, method, schema version, resource, purpose, action, and policy
version. Rego denies by default and only allows the synthetic test identity,
tenant, account, repository, methods, purpose, and read action.

The gateway bounds input and stdout, discards stderr, validates the exact OPA
JSON envelope, uses an OPA evaluation timeout, and independently enforces a
hard parent-process deadline that kills the child. Policy file mutation,
binary mismatch, invalid/undefined output, timeout, process error, and audit
sink failure deny. The audit interface emits only decision, fixed tool name,
policy version/hash, and constant reason; it excludes principal, tenant,
account, resource ID, payload, stderr, and exception details.

Residual OPA risks: Python context construction remains a trusted-host
assumption; the sample policy grants only synthetic values; a production host
must protect the binary, policy and hash pin as read-only trusted deployment
configuration, and must ensure every protected connector is reachable only
through this gateway. No production policy administration, hot reload, HTTP PDP,
or external policy signature system is implemented. The `OPACompatiblePDP`
class remains a test-double contract and is not used for real authorization.

## Logs, tracing, and data

This package has no telemetry, cache, or persistence. Unit and integration
tests assert that canaries do not enter responses or sanitized audit events.
The host's tracing, process supervisor, crash dumps, OS audit logs, and actual
connector logs are outside this repository and untested. Only synthetic
identities and resources are used.

## Verification and release gate

Before using this prototype beyond its synthetic examples, run the unit and
process-integration tests, review the dependency evidence, and repeat relevant
security checks in the intended environment. Independent security review and
bypass testing at the actual host enforcement point are required before any
production use. Passing tests or scans are not a security certification. This
repository contains no deployment configuration.
