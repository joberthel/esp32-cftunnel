#!/bin/sh
# Provision a throwaway trycloudflare.com quick tunnel (no account needed)
# and print a tunnel token for it. The hostname goes to stderr.
#
#   export CF_TUNNEL_TOKEN=$(scripts/quick-tunnel-token.sh)
set -eu
resp=$(curl -fsS -X POST -H 'Content-Type: application/json' -H 'User-Agent: cftunnel-dev' \
    https://api.trycloudflare.com/tunnel)
printf '%s' "$resp" | python3 -I -c '
import base64, json, sys
r = json.load(sys.stdin)
if not r.get("success"):
    sys.exit("quick tunnel provisioning failed: %r" % r.get("errors"))
res = r["result"]
print("https://" + res["hostname"], file=sys.stderr)
tok = {"a": res["account_tag"], "s": res["secret"], "t": res["id"]}
print(base64.b64encode(json.dumps(tok, separators=(",", ":")).encode()).decode())
'
