#!/bin/sh
# Installs the plugin jar into a stand Jira through UPM:  ./install.sh http://localhost:18013 ../target/jira-keycloak-sso-*.jar
set -e
BASE=$1; JAR=$2
TOKEN=$(curl -sS -u admin:admin -I "$BASE/rest/plugins/1.0/?os_authType=basic" | tr -d '\r' | awk -F': ' 'tolower($1)=="upm-token"{print $2}')
# remove the old copy first, so the wait below cannot see the old version as "ready"
curl -sS -o /dev/null -u admin:admin -X DELETE -H "X-Atlassian-Token: no-check" "$BASE/rest/plugins/1.0/io.github.saginsa.jira-keycloak-sso-key" || true
CODE=$(curl -sS -o /dev/null -w "%{http_code}" -u admin:admin -H "X-Atlassian-Token: no-check" -F "plugin=@$JAR" "$BASE/rest/plugins/1.0/?token=$TOKEN")
# Jira 9+: upload is off unless -Dupm.plugin.upload.enabled=true (see docker-compose.yml)
[ "$CODE" = 202 ] || { echo "upload failed: HTTP $CODE" >&2; exit 1; }
for i in $(seq 1 90); do
  OK=$(curl -sS -u admin:admin "$BASE/rest/plugins/1.0/io.github.saginsa.jira-keycloak-sso-key" -H "Accept: application/vnd.atl.plugins.plugin+json" \
    | python3 -c 'import json,sys
try:
    d=json.load(sys.stdin); print("yes" if d.get("enabled") and all(m["enabled"] for m in d.get("modules",[])) else "no")
except Exception: print("no")')
  [ "$OK" = yes ] && break
  sleep 2
done
curl -sS -u admin:admin "$BASE/rest/plugins/1.0/io.github.saginsa.jira-keycloak-sso-key" -H "Accept: application/vnd.atl.plugins.plugin+json" | python3 -c 'import json,sys;d=json.load(sys.stdin);print("modules:",[(m["key"],m["enabled"]) for m in d.get("modules",[])])'
