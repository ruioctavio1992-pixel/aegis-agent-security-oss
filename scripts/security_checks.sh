#!/bin/sh
set -eu

: "${AEGIS_OPA_BIN:?Set AEGIS_OPA_BIN to the verified OPA 1.22.4 executable}"

check_version() {
    command_name=$1
    expected=$2
    actual=$3
    if [ "$actual" != "$expected" ]; then
        printf '%s\n' "$command_name version mismatch" >&2
        exit 2
    fi
}

check_version opa 'Version: 1.22.4' "$("$AEGIS_OPA_BIN" version | sed -n '1p')"
"$AEGIS_OPA_BIN" check --strict policies
check_version gitleaks 8.30.1 "$(gitleaks version)"
check_version osv-scanner 'osv-scanner version: 2.7.1' "$(osv-scanner --version | sed -n '1p')"
check_version semgrep 1.185.0 "$(semgrep --version)"
check_version trivy 'Version: 0.76.2' "$(trivy --version | sed -n '1p')"

AEGIS_OPA_BIN="$AEGIS_OPA_BIN" python -m unittest discover -s tests -v
gitleaks git --redact --no-banner --exit-code 2 .
gitleaks dir --redact --no-banner --exit-code 2 .
osv-scanner scan source --recursive --allow-no-lockfiles .
semgrep scan --config .semgrep/aegis.yml --metrics off --error .
trivy fs --cache-dir /tmp/aegis-trivy-cache --scanners misconfig,secret \
    --skip-check-update --skip-db-update .
