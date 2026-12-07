package terraform.azure_test

import rego.v1

import data.terraform.azure

tags := {"environment": "dev", "owner": "platform", "cost_center": "it-001"}

test_storage_ok if {
	count(azure.deny) == 0 with input as {"resource": {"azurerm_storage_account": {"sa": {
		"min_tls_version": "TLS1_2",
		"allow_nested_items_to_be_public": false,
		"network_rules": {"default_action": "Deny"},
		"tags": tags,
	}}}}
}

test_storage_old_tls_and_public_blobs_denied if {
	result := azure.deny with input as {"resource": {"azurerm_storage_account": {"sa": {
		"min_tls_version": "TLS1_0",
		"tags": tags,
	}}}}
	count(result) == 3 # old TLS, public blobs, open network
}

test_missing_tags_denied if {
	some msg in azure.deny with input as {"resource": {"azurerm_resource_group": {"rg": {"tags": {"owner": "x"}}}}}
	contains(msg, "missing required tags")
	contains(msg, "cost_center")
}

test_ssh_from_internet_denied if {
	some msg in azure.deny with input as {"resource": {"azurerm_network_security_rule": {"ssh": {
		"direction": "Inbound",
		"access": "Allow",
		"source_address_prefix": "*",
		"destination_port_range": "22",
	}}}}
	contains(msg, "exposes port 22")
}

test_ssh_from_office_allowed if {
	count(azure.deny) == 0 with input as {"resource": {"azurerm_network_security_rule": {"ssh": {
		"direction": "Inbound",
		"access": "Allow",
		"source_address_prefix": "203.0.113.0/24",
		"destination_port_range": "22",
	}}}}
}

test_password_vm_denied if {
	some msg in azure.deny with input as {"resource": {"azurerm_linux_virtual_machine": {"vm": {
		"disable_password_authentication": false,
		"tags": tags,
	}}}}
	contains(msg, "SSH keys")
}

test_keyvault_purge_protection if {
	some msg in azure.deny with input as {"resource": {"azurerm_key_vault": {"kv": {"tags": tags}}}}
	contains(msg, "purge protection")
}

test_tags_by_reference_warn_not_deny if {
	inp := {"resource": {"azurerm_resource_group": {"rg": {"tags": "${local.tags}"}}}}
	count(azure.deny) == 0 with input as inp
	count(azure.warn) == 1 with input as inp
}
