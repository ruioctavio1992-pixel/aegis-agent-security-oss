#!/bin/sh
set -eu

destination=${1:-/tmp/aegis-opa-v1.22.4}
url=https://github.com/open-policy-agent/opa/releases/download/v1.22.4/opa_linux_amd64_static
expected=35e3b352e715e80624ead6c89930d8585f6f7d94cdc409eb2a9fe36620dcccba

curl -fsSL --max-time 180 "$url" -o "$destination"
printf '%s  %s\n' "$expected" "$destination" | sha256sum -c -
chmod 700 "$destination"
"$destination" version | sed -n '1p' | grep -Fx 'Version: 1.22.4'
printf 'Verified OPA SHA-256: %s\n' "$expected"
