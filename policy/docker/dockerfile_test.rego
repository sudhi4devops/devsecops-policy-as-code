package docker.dockerfile_test

import rego.v1

import data.docker.dockerfile

cmd(c, v) := {"Cmd": c, "Value": v}

test_good_dockerfile if {
	df := [
		cmd("from", ["python:3.12-slim", "AS", "build"]),
		cmd("from", ["python:3.12-slim"]),
		cmd("copy", ["--from=build", "/opt/venv", "/opt/venv"]),
		cmd("user", ["10001"]),
		cmd("healthcheck", ["CMD", "true"]),
	]
	count(dockerfile.deny) == 0 with input as df
	count(dockerfile.warn) == 0 with input as df
}

test_latest_and_root_denied if {
	df := [cmd("from", ["ubuntu:latest"]), cmd("user", ["root"])]
	result := dockerfile.deny with input as df
	count(result) == 2
}

test_untagged_and_no_user_denied if {
	result := dockerfile.deny with input as [cmd("from", ["nginx"])]
	count(result) == 2
}

test_add_from_url_denied if {
	df := [cmd("from", ["alpine:3.20"]), cmd("add", ["https://example.com/x.tgz", "/tmp/"]), cmd("user", ["app"])]
	some msg in dockerfile.deny with input as df
	contains(msg, "ADD https://example.com/x.tgz")
}

test_secret_in_env_denied if {
	df := [cmd("from", ["alpine:3.20"]), cmd("env", ["DB_PASSWORD", "hunter2"]), cmd("user", ["app"])]
	result := dockerfile.deny with input as df
	count(result) == 1
	some msg in result
	contains(msg, "ENV DB_PASSWORD")
}

test_secret_build_arg_denied if {
	df := [cmd("arg", ["GITHUB_TOKEN"]), cmd("from", ["alpine:3.20"]), cmd("user", ["app"])]
	some msg in dockerfile.deny with input as df
	contains(msg, "build ARG GITHUB_TOKEN")
}
