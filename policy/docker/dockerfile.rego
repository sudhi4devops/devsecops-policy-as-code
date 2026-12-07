# Dockerfile guardrails (conftest parses Dockerfiles into a list of instructions).
package docker.dockerfile

import rego.v1

instructions := input if is_array(input)

instructions := input[0] if is_array(input[0])

from_images contains img if {
	some i in instructions
	lower(i.Cmd) == "from"
	img := i.Value[0]
	not startswith(lower(img), "scratch")
}

stage_names contains lower(i.Value[2]) if {
	some i in instructions
	lower(i.Cmd) == "from"
	count(i.Value) == 3
}

deny contains msg if {
	some img in from_images
	not lower(img) in stage_names
	not pinned(img)
	msg := sprintf("base image %q must be pinned to a version tag or digest (not latest)", [img])
}

pinned(img) if contains(img, "@sha256:")

pinned(img) if {
	parts := split(img, ":")
	count(parts) > 1
	parts[count(parts) - 1] != "latest"
}

users := [i | some i in instructions; lower(i.Cmd) == "user"]

deny contains "Dockerfile must switch to a non-root USER" if {
	count(users) == 0
}

deny contains "the final USER must not be root" if {
	count(users) > 0
	last := users[count(users) - 1]
	last.Value[0] in {"root", "0", "0:0", "root:root"}
}

deny contains msg if {
	some i in instructions
	lower(i.Cmd) == "add"
	startswith(i.Value[0], "http")
	msg := sprintf("use curl/wget with checksum verification instead of ADD %s", [i.Value[0]])
}

secret_pattern := `(?i)(password|passwd|secret|token|api_?key)`

# ENV is parsed as [key, value, key, value, ...]; check the keys only
deny contains msg if {
	some i in instructions
	lower(i.Cmd) == "env"
	some idx, key in i.Value
	idx % 2 == 0
	regex.match(secret_pattern, key)
	msg := sprintf("possible secret baked into the image via ENV %s", [key])
}

# ARG is parsed as ["NAME=default"]
deny contains msg if {
	some i in instructions
	lower(i.Cmd) == "arg"
	some v in i.Value
	key := split(v, "=")[0]
	regex.match(secret_pattern, key)
	msg := sprintf("possible secret passed as build ARG %s (use --secret mounts instead)", [key])
}

warn contains "consider adding a HEALTHCHECK" if {
	not any_healthcheck
}

any_healthcheck if {
	some i in instructions
	lower(i.Cmd) == "healthcheck"
}
