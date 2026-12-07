package kubernetes.workloads_test

import rego.v1

import data.kubernetes.workloads

good_container := {
	"name": "api",
	"image": "ghcr.io/acme/api:1.2.3",
	"securityContext": {"allowPrivilegeEscalation": false, "runAsNonRoot": true},
	"resources": {"requests": {"cpu": "100m"}, "limits": {"memory": "256Mi"}},
	"readinessProbe": {"httpGet": {"path": "/ready", "port": 8000}},
}

deployment(container) := {
	"kind": "Deployment",
	"metadata": {"name": "api"},
	"spec": {"template": {"spec": {"containers": [container]}}},
}

test_good_deployment_passes if {
	count(workloads.deny) == 0 with input as deployment(good_container)
	count(workloads.warn) == 0 with input as deployment(good_container)
}

test_privileged_denied if {
	c := object.union(good_container, {"securityContext": {"privileged": true, "allowPrivilegeEscalation": false, "runAsNonRoot": true}})
	some msg in workloads.deny with input as deployment(c)
	contains(msg, "privileged")
}

test_latest_and_untagged_images_denied if {
	some msg in workloads.deny with input as deployment(object.union(good_container, {"image": "nginx:latest"}))
	contains(msg, "unpinned")
	some msg2 in workloads.deny with input as deployment(object.union(good_container, {"image": "nginx"}))
	contains(msg2, "unpinned")
}

test_missing_limits_denied if {
	result := workloads.deny with input as deployment(object.remove(good_container, ["resources"]))
	count(result) == 2
}

test_pod_level_non_root_is_accepted if {
	c := object.union(object.remove(good_container, ["securityContext"]), {"securityContext": {"allowPrivilegeEscalation": false}})
	d := deployment(c)
	input_doc := object.union(d, {"spec": {"template": {"spec": {"securityContext": {"runAsNonRoot": true}, "containers": [c]}}}})
	count(workloads.deny) == 0 with input as input_doc
}

test_hostpath_denied if {
	d := {
		"kind": "Deployment",
		"metadata": {"name": "api"},
		"spec": {"template": {"spec": {
			"containers": [good_container],
			"volumes": [{"name": "docker-sock", "hostPath": {"path": "/var/run/docker.sock"}}],
		}}},
	}
	some msg in workloads.deny with input as d
	contains(msg, "hostPath")
}

test_cronjob_is_checked if {
	cj := {
		"kind": "CronJob",
		"metadata": {"name": "report"},
		"spec": {"jobTemplate": {"spec": {"template": {"spec": {"containers": [object.union(good_container, {"image": "busybox"})]}}}}},
	}
	some msg in workloads.deny with input as cj
	contains(msg, "unpinned")
}

test_argo_rollout_is_checked if {
	ro := {
		"kind": "Rollout",
		"metadata": {"name": "api"},
		"spec": {"template": {"spec": {"containers": [object.union(good_container, {"image": "nginx:latest"})]}}},
	}
	some msg in workloads.deny with input as ro
	contains(msg, "Rollout/api")
}
