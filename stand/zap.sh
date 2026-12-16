#!/bin/sh
# OWASP ZAP scan of the plugin's own pages on a stand Jira (passive + active, admin page with an admin session).
#   ./zap.sh http://localhost:18013      -> report in stand/zap-out/
# Only /plugins/servlet/keycloak/* is scanned. The active scan posts junk into the settings form,
# so at the end the plugin is configured back for the stand Keycloak.
set -e
BASE=${1:-http://localhost:18013}
PORT=${BASE##*:}
HERE=$(cd "$(dirname "$0")" && pwd)
OUT="$HERE/zap-out"
mkdir -p "$OUT"
chmod 777 "$OUT"   # ZAP writes the report as its own user
TARGET="http://jira.stand:$PORT"

# an admin session that has passed WebSudo, as one Cookie header
COOKIE=$(python3 - "$BASE" <<'PY'
import sys, standlib
standlib.BASE = sys.argv[1]
b = standlib.configure()
print("; ".join("%s=%s" % (c.name, c.value) for c in b.jar))
PY
)

sed -e "s|@TARGET@|$TARGET|g" -e "s|@COOKIE@|$COOKIE|g" "$HERE/zap-plan.yaml" > "$OUT/plan.yaml"
for _ in 1 2 3 4; do docker pull -q ghcr.io/zaproxy/zaproxy:stable && break; sleep 15; done  # the registry drops connections at times
docker run --rm -v "$OUT":/zap/wrk:rw --add-host jira.stand:host-gateway --add-host kc.local:host-gateway \
  ghcr.io/zaproxy/zaproxy:stable zap.sh -cmd -autorun /zap/wrk/plan.yaml \
  -config anticsrf.tokens.token\(0\).name=atl_token -config anticsrf.tokens.token\(0\).enabled=true \
  || echo "zap finished with code $?"
rm -f "$OUT/plan.yaml"   # holds the session cookie

python3 - "$BASE" <<'PY'
import sys, standlib
standlib.BASE = sys.argv[1]
standlib.configure()
print("plugin configured back for the stand Keycloak")
PY
ls -la "$OUT"
