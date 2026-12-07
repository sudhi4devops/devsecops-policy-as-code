# Azure Terraform guardrails, evaluated against HCL with conftest.
package terraform.azure

import rego.v1

required_tags := {"environment", "owner", "cost_center"}

taggable_types := {
	"azurerm_resource_group",
	"azurerm_storage_account",
	"azurerm_linux_virtual_machine",
	"azurerm_windows_virtual_machine",
	"azurerm_kubernetes_cluster",
	"azurerm_key_vault",
}

admin_ports := {"22", "3389"}

open_sources := {"*", "0.0.0.0/0", "Internet", "Any"}

resources(rtype) := object.get(object.get(input, "resource", {}), rtype, {})

# --- Tagging -------------------------------------------------------------
# Tags given as a literal map are checked here. Tags given by reference (e.g. local.tags) can only be
# resolved from a plan, so they produce a warning; run the same policy on `terraform show -json` for those.
deny contains msg if {
	some rtype in taggable_types
	some name, r in resources(rtype)
	tags := object.get(r, "tags", {})
	is_object(tags)
	missing := required_tags - {k | some k, _ in tags}
	count(missing) > 0
	msg := sprintf("%s.%s is missing required tags: %v", [rtype, name, sort(missing)])
}

warn contains msg if {
	some rtype in taggable_types
	some name, r in resources(rtype)
	is_string(r.tags)
	msg := sprintf("%s.%s sets tags by reference (%s); verify required tags against the plan", [rtype, name, r.tags])
}

# --- Storage -------------------------------------------------------------
deny contains msg if {
	some name, sa in resources("azurerm_storage_account")
	object.get(sa, "min_tls_version", "TLS1_2") != "TLS1_2"
	msg := sprintf("azurerm_storage_account.%s must set min_tls_version = \"TLS1_2\"", [name])
}

deny contains msg if {
	some name, sa in resources("azurerm_storage_account")
	object.get(sa, "allow_nested_items_to_be_public", true) != false
	msg := sprintf("azurerm_storage_account.%s must set allow_nested_items_to_be_public = false", [name])
}

deny contains msg if {
	some name, sa in resources("azurerm_storage_account")
	object.get(sa, "https_traffic_only_enabled", true) == false
	msg := sprintf("azurerm_storage_account.%s must not disable HTTPS-only traffic", [name])
}

deny contains msg if {
	some name, sa in resources("azurerm_storage_account")
	object.get(sa, ["network_rules", "default_action"], "Allow") != "Deny"
	msg := sprintf("azurerm_storage_account.%s must set network_rules.default_action = \"Deny\"", [name])
}

# --- Network: no SSH/RDP from the internet ------------------------------
deny contains msg if {
	some name, rule in resources("azurerm_network_security_rule")
	rule.direction == "Inbound"
	rule.access == "Allow"
	open_sources[rule.source_address_prefix]
	admin_ports[sprintf("%v", [rule.destination_port_range])]
	msg := sprintf("azurerm_network_security_rule.%s exposes port %v to the internet", [name, rule.destination_port_range])
}

# --- Compute -------------------------------------------------------------
deny contains msg if {
	some name, vm in resources("azurerm_linux_virtual_machine")
	object.get(vm, "disable_password_authentication", true) == false
	msg := sprintf("azurerm_linux_virtual_machine.%s must use SSH keys (disable_password_authentication = true)", [name])
}

deny contains msg if {
	some name, kv in resources("azurerm_key_vault")
	object.get(kv, "purge_protection_enabled", false) != true
	msg := sprintf("azurerm_key_vault.%s must enable purge protection", [name])
}

warn contains msg if {
	some name, app in resources("azurerm_linux_web_app")
	object.get(app, "https_only", false) != true
	msg := sprintf("azurerm_linux_web_app.%s should set https_only = true", [name])
}
