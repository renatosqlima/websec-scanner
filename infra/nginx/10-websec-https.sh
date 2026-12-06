#!/bin/sh
# Runs from the nginx image's /docker-entrypoint.d before nginx starts.
# Without SITE_DOMAIN: keeps default.conf (plain HTTP, local use).
# With SITE_DOMAIN: serves HTTPS with the Let's Encrypt certificate of that name, or only the ACME
# challenge until the certificate exists. A background loop re-renders and reloads nginx: every
# minute while waiting for the first certificate, then every 6 hours, to pick up renewals.
set -eu

[ -n "${SITE_DOMAIN:-}" ] || exit 0

case "$SITE_DOMAIN" in
  *[!a-z0-9.-]*|.*|*..*|"") echo "SITE_DOMAIN must be a lowercase host name" >&2; exit 1 ;;
esac

CERT="/etc/letsencrypt/live/$SITE_DOMAIN/fullchain.pem"
OUT=/etc/nginx/conf.d/websec.conf

render() {
  if [ -f "$CERT" ]; then
    template=/etc/nginx/websec/https.conf.template
  else
    template=/etc/nginx/websec/acme.conf.template
  fi
  envsubst '${SITE_DOMAIN}' < "$template" > "$OUT.new"
  if ! cmp -s "$OUT.new" "$OUT" 2>/dev/null; then
    mv "$OUT.new" "$OUT"
    return 0
  fi
  rm -f "$OUT.new"
  return 1
}

rm -f /etc/nginx/conf.d/default.conf
mkdir -p /var/www/certbot
render || true

(
  while :; do
    if [ -f "$CERT" ]; then sleep 21600; else sleep 60; fi
    # A renewed certificate keeps the same path: reload anyway every 6 hours to pick it up.
    if render || [ -f "$CERT" ]; then
      nginx -t -q 2>/dev/null && nginx -s reload 2>/dev/null || true
    fi
  done
) &
