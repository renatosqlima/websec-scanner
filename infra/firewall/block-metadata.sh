#!/bin/sh
# Blocks the cloud metadata service (and the rest of link-local) for every Docker container on this
# host. The JVM already refuses those addresses, but ZAP's browser, Nuclei and testssl.sh are other
# processes, and a scanned page can point them anywhere. DOCKER-USER is the chain Docker leaves to
# the administrator: rules there apply to container traffic and survive Docker restarts.
#
# Usage (as root on the VPS):  block-metadata.sh apply | remove | status
# Persist across reboots with websec-block-metadata.service (same folder).
set -eu

V4_RANGES="169.254.0.0/16"
# AWS IPv6 metadata (fd00:ec2::254) and the whole IPv6 link-local range.
V6_RANGES="fd00:ec2::254/128 fe80::/10"
COMMENT="websec-block-metadata"

has_chain() { "$1" -n -L DOCKER-USER >/dev/null 2>&1; }

rule() { # $1 = iptables|ip6tables, $2 = -C|-I|-D, $3 = range
  "$1" "$2" DOCKER-USER -d "$3" -m comment --comment "$COMMENT" -j DROP
}

apply_family() { # $1 = command, $2 = ranges
  cmd=$1
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "$cmd not found: skipping" >&2
    return 0
  fi
  if ! has_chain "$cmd"; then
    echo "$cmd: chain DOCKER-USER not found (start Docker first)" >&2
    return 1
  fi
  for range in $2; do
    rule "$cmd" -C "$range" 2>/dev/null || rule "$cmd" -I "$range"
  done
}

remove_family() {
  cmd=$1
  command -v "$cmd" >/dev/null 2>&1 && has_chain "$cmd" || return 0
  for range in $2; do
    while rule "$cmd" -C "$range" 2>/dev/null; do rule "$cmd" -D "$range"; done
  done
}

case "${1:-}" in
  apply)
    apply_family iptables "$V4_RANGES"
    # Docker without IPv6 has no ip6tables DOCKER-USER chain: then there is nothing to block.
    apply_family ip6tables "$V6_RANGES" || echo "IPv6 not managed by Docker: nothing to block" >&2
    echo "metadata blocked for containers"
    ;;
  remove)
    remove_family iptables "$V4_RANGES"
    remove_family ip6tables "$V6_RANGES"
    echo "metadata block removed"
    ;;
  status)
    iptables -n -L DOCKER-USER 2>/dev/null | grep "$COMMENT" || echo "IPv4: not blocked"
    ip6tables -n -L DOCKER-USER 2>/dev/null | grep "$COMMENT" || echo "IPv6: not blocked"
    ;;
  *)
    echo "usage: $0 apply|remove|status" >&2
    exit 2
    ;;
esac
