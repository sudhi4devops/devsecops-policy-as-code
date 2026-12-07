# Kubernetes workload guardrails (Pod Security "restricted" + operational hygiene).
package kubernetes.workloads

import rego.v1

workload_kinds := {"Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet", "Rollout"}

pod_spec := input.spec.template.spec if workload_kinds[input.kind]

pod_spec := input.spec.jobTemplate.spec.template.spec if input.kind == "CronJob"

pod_spec := input.spec if input.kind == "Pod"

containers contains c if {
	some c in pod_spec.containers
}

containers contains c if {
	some c in object.get(pod_spec, "initContainers", [])
}

name := sprintf("%s/%s", [input.kind, input.metadata.name])

deny contains msg if {
	some c in containers
	object.get(c, ["securityContext", "privileged"], false) == true
	msg := sprintf("%s: container %q must not be privileged", [name, c.name])
}

deny contains msg if {
	some c in containers
	object.get(c, ["securityContext", "allowPrivilegeEscalation"], true) != false
	msg := sprintf("%s: container %q must set allowPrivilegeEscalation: false", [name, c.name])
}

deny contains msg if {
	some c in containers
	not run_as_non_root(c)
	msg := sprintf("%s: container %q must run as non-root (runAsNonRoot: true)", [name, c.name])
}

run_as_non_root(c) if c.securityContext.runAsNonRoot == true

run_as_non_root(_) if pod_spec.securityContext.runAsNonRoot == true

deny contains msg if {
	some c in containers
	not c.resources.limits.memory
	msg := sprintf("%s: container %q must set a memory limit", [name, c.name])
}

deny contains msg if {
	some c in containers
	not c.resources.requests.cpu
	msg := sprintf("%s: container %q must set a CPU request", [name, c.name])
}

deny contains msg if {
	some c in containers
	image_uses_latest(c.image)
	msg := sprintf("%s: container %q uses an unpinned image %q", [name, c.name, c.image])
}

image_uses_latest(image) if endswith(image, ":latest")

image_uses_latest(image) if not contains(image, ":")

deny contains msg if {
	some v in object.get(pod_spec, "volumes", [])
	v.hostPath
	msg := sprintf("%s: hostPath volume %q is not allowed", [name, v.name])
}

deny contains msg if {
	pod_spec.hostNetwork == true
	msg := sprintf("%s: hostNetwork is not allowed", [name])
}

warn contains msg if {
	some c in containers
	not c.readinessProbe
	msg := sprintf("%s: container %q has no readinessProbe", [name, c.name])
}
