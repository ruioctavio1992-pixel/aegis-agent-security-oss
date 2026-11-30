package aegis.authz

import rego.v1

default allow := false

allow if {
    input.policy_version == data.aegis.policy.version
    input.action == "read"
    some rule in data.aegis.policy.rules
    rule.effect == "allow"
    rule.principal == input.principal
    rule.tenant == input.tenant
    rule.account == input.account
    rule.tool == input.tool
    rule.method == input.method
    rule.resource_type == input.resource.type
    rule.resource_id == input.resource.id
    rule.purpose == input.purpose
    rule.action == input.action
}

reason := "allow" if allow
reason := "deny_by_default" if not allow

decision := {
    "allow": allow,
    "reason": reason,
    "policy_version": data.aegis.policy.version,
    "policy_sha256": input.policy_sha256,
}
