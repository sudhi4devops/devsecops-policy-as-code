package kubernetes.services_test

import rego.v1

import data.kubernetes.workloads

service(type, annotations) := {
	"apiVersion": "v1",
	"kind": "Service",
	"metadata": {"name": "payments", "annotations": annotations},
	"spec": {"type": type, "ports": [{"port": 443, "targetPort": 8443}]},
}

internal := {"service.beta.kubernetes.io/azure-load-balancer-internal": "true"}

test_internal_load_balancer_allowed if {
	count(workloads.deny) == 0 with input as service("LoadBalancer", internal)
}

test_public_load_balancer_denied if {
	some msg in workloads.deny with input as service("LoadBalancer", {})
	contains(msg, "Service/payments: LoadBalancer Services must be internal")
}

test_load_balancer_without_annotations_denied if {
	svc := object.remove(service("LoadBalancer", {}), ["metadata"])
	count(workloads.deny) == 1 with input as object.union(svc, {"metadata": {"name": "payments"}})
}

test_internal_annotation_must_be_true if {
	some msg in workloads.deny with input as service(
		"LoadBalancer",
		{"service.beta.kubernetes.io/azure-load-balancer-internal": "false"},
	)
	contains(msg, "must be internal")
}

test_cluster_ip_service_allowed if {
	count(workloads.deny) == 0 with input as service("ClusterIP", {})
}
