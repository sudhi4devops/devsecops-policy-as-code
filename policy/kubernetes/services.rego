# Network exposure guardrails for Services (cardholder data environment: no public load balancers).
package kubernetes.workloads

import rego.v1

azure_internal_lb_annotation := "service.beta.kubernetes.io/azure-load-balancer-internal"

deny contains msg if {
	input.kind == "Service"
	input.spec.type == "LoadBalancer"
	not internal_load_balancer
	msg := sprintf(
		"%s: LoadBalancer Services must be internal (set annotation %s: \"true\")",
		[name, azure_internal_lb_annotation],
	)
}

internal_load_balancer if {
	object.get(input, ["metadata", "annotations", azure_internal_lb_annotation], "") == "true"
}
