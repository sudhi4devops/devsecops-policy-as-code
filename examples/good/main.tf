locals {
  tags = {
    environment = "prod"
    owner       = "platform"
    cost_center = "it-001"
  }
}

resource "azurerm_resource_group" "app" {
  name     = "rg-app-prod"
  location = "qatarcentral"
  tags     = local.tags
}

resource "azurerm_storage_account" "data" {
  name                            = "stappdataprod"
  resource_group_name             = azurerm_resource_group.app.name
  location                        = azurerm_resource_group.app.location
  account_tier                    = "Standard"
  account_replication_type        = "ZRS"
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
  tags                            = local.tags

  network_rules {
    default_action = "Deny"
    bypass         = ["AzureServices"]
    ip_rules       = ["203.0.113.0/24"]
  }
}

resource "azurerm_network_security_rule" "ssh_from_vpn" {
  name                        = "allow-ssh-vpn"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "22"
  source_address_prefix       = "10.255.0.0/24"
  destination_address_prefix  = "*"
  resource_group_name         = azurerm_resource_group.app.name
  network_security_group_name = "nsg-app"
}
