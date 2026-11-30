# Aegis Agent Security

Experimental Python reference implementation of security components for AI agent tool calls. The project uses synthetic identities, resources and provider responses.

> **Prototype only.** This project is not production-ready, independently audited, or a security certification. It does not integrate with a real MCP transport, provider account, credential broker, or host isolation boundary.

## What it demonstrates

- Bounded parsing and positive projection of selected MCP-shaped responses.
- A local Open Policy Agent (OPA) process adapter with deny-by-default policy.
- A gateway example that authorizes before execution and again before returning a sanitized result.
- Sanitized audit events and synthetic policy fixtures.

The host must construct trusted context from authenticated state and route every protected tool call through the gateway. The sample does not prove that a separate host path cannot bypass it. Review [the threat model](docs/THREAT_MODEL.md) before adapting the code.

## Requirements

- Python 3.10 or later.
- OPA CLI 1.22.4 for process-integration tests and the full local security-check script.
- The Python unit tests use the standard library.

## Run the tests

    python -m unittest discover -s tests -v

To fetch and verify the pinned OPA binary, then run tests that exercise the real local OPA process:

    scripts/fetch-verified-opa.sh /tmp/aegis-opa-v1.22.4
    AEGIS_OPA_BIN=/tmp/aegis-opa-v1.22.4 python -m unittest discover -s tests -v

Without AEGIS_OPA_BIN, OPA process-integration tests are skipped. The script downloads the official Linux x86_64 release and checks its SHA-256 digest and reported version.

See [dependency and scanner evidence](docs/DEPENDENCIES.md) for the tested versions, scope and limitations. Scanner findings describe one verification run; they are not a guarantee that the project is vulnerability-free.

## License

This project is distributed under the Apache License 2.0. See [LICENSE](LICENSE).
