# W0-04 nested dev-VM isolation runner (DEV ONLY, synthetic data only).
#
# This image is NOT a production sandbox host and NOT PA-23 target-host
# evidence. It provides a Linux userspace (nftables, iproute2) inside the
# Docker Desktop linuxkit VM so that the `linux_isolation` tests can drive
# gVisor runsc (mounted read-only from a checksum-verified release
# directory, never baked in) with real network namespaces and firewall
# rules. It is run --privileged by scripts/isolation/run.sh only.
FROM debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables iproute2 procps \
 && rm -rf /var/lib/apt/lists/*
