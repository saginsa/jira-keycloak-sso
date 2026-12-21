#!/bin/bash
# All stand checks against one Jira, from nothing: containers, setup wizard, plugin, checks. Used by CI (Linux, docker).
#   ./ci.sh jira94 new.jar [old.jar]
#   ./ci.sh cluster new.jar      two Data Center nodes behind a load balancer
#   ./ci.sh zap new.jar          only the OWASP ZAP scan, on Jira 9.4
# old.jar: the last release, for the update check ("" to skip).
# SNAPSHOT=dir: keep a Jira that has just passed the setup wizard (without the plugin) there and start from it next time.
cd "$(dirname "$0")" || exit 1
set -o pipefail
SERVICE=$1; JAR=$2; OLD=$3
CHECKS=$SERVICE; [ "$SERVICE" != zap ] || SERVICE=jira94
VOLUMES=$SERVICE
case $SERVICE in
  jira813) PORT=18013 ;;
  jira820) PORT=18020 ;;
  jira94) PORT=18094 ;;
  jira912) PORT=18912 ;;
  jira103) PORT=18103; VOLUMES="jira103 db" ;;
  cluster) PORT=18200; VOLUMES="shared clusterdb"; export COMPOSE_FILE=docker-compose.yml:docker-compose.cluster.yml ;;
  *) echo "unknown service: $SERVICE" >&2; exit 2 ;;
esac
BASE=http://localhost:$PORT
# On Linux containers reach the host through the docker bridge, so 127.0.0.1 is not enough (throwaway CI machine).
export KCSSO_BIND=0.0.0.0 PYTHONUNBUFFERED=1
FAILED=()

run() {
  local name=$1; shift
  echo "::group::$name"
  "$@"; local code=$?
  echo "::endgroup::"
  if [ $code = 0 ]; then echo "ok      $name"; else echo "FAILED  $name (exit $code)"; FAILED+=("$name"); fi
  return $code
}

[ -s license-ci.txt ] || python3 license.py > license-ci.txt || exit 1
[ "$CHECKS" != zap ] || docker pull -q ghcr.io/zaproxy/zaproxy:stable > /dev/null 2>&1 &   # needed later, zap.sh retries

# shellcheck disable=SC2329 # called by restore and snapshot
mountpoint() { docker volume inspect -f '{{.Mountpoint}}' "kcsso_$1"; }
# shellcheck disable=SC2329 # called by run
restore() {
  # shellcheck disable=SC2086
  docker compose up --no-start keycloak $UP || return 1
  for v in $VOLUMES; do sudo tar --zstd -C "$(mountpoint "$v")" -xf "$SNAPSHOT/$v.tar.zst" || return 1; done
}
# shellcheck disable=SC2329 # called by run
snapshot() {
  # stopped, so that the database in the files is complete
  # shellcheck disable=SC2086
  docker compose stop -t 120 $UP && { [ "$VOLUMES" = "$SERVICE" ] || docker compose stop -t 60 db; } || return 1
  mkdir -p "$SNAPSHOT"
  for v in $VOLUMES; do
    sudo tar -C "$(mountpoint "$v")" --exclude='./log/*' --exclude='./analytics-logs/*' -cf - . | zstd -q -T0 -o "$SNAPSHOT/$v.tar.zst" || return 1
  done
  du -h "$SNAPSHOT"/*
  # shellcheck disable=SC2086
  docker compose up -d $UP
}
if [ "$SERVICE" = cluster ]; then UP="node1 lb"; else UP=$SERVICE; fi
RESTORED=
if [ -n "$SNAPSHOT" ] && [ -d "$SNAPSHOT" ]; then run "Jira from the last run" restore || exit 1; RESTORED=1; fi
# shellcheck disable=SC2086
run containers docker compose up -d keycloak $UP || exit 1
run "Jira setup" python3 setup_jira.py "$BASE" license-ci.txt || exit 1
if [ -n "$SNAPSHOT" ] && [ -z "$RESTORED" ]; then
  run "keep this Jira" snapshot || { sudo rm -rf "$SNAPSHOT"; exit 1; }
  run "Jira start" python3 setup_jira.py "$BASE" license-ci.txt || exit 1
fi
for _ in $(seq 1 60); do
  curl -sf -o /dev/null http://localhost:18180/realms/test/.well-known/openid-configuration && break
  sleep 3
done

# shellcheck disable=SC2329 # called by run
# right after the setup wizard UPM may still refuse an upload
install() { for _ in 1 2 3 4 5; do ./install.sh "$BASE" "$1" && return 0; sleep 20; done; return 1; }
run "plugin install" install "$JAR" || exit 1

finish() {
  if [ ${#FAILED[@]} -gt 0 ]; then
    printf 'failed: %s\n' "${FAILED[@]}"
    exit 1
  fi
  echo "all checks passed: $CHECKS"
  exit 0
}

if [ "$CHECKS" = zap ]; then
  run "ZAP scan" ./zap.sh "$BASE" && run "ZAP report" python3 zap_check.py zap-out/zap-report.json
  finish
fi

if [ "$SERVICE" = cluster ]; then
  # the second node joins a cluster that is set up: it finds the database and the plugin in the shared home
  run "second node" docker compose up -d node2 || exit 1
  run cluster python3 cluster.py "$BASE"
  run e2e python3 e2e.py "$BASE"
  finish
fi

run e2e python3 e2e.py "$BASE"
run search python3 search.py "$BASE"
run returns python3 returns.py "$BASE"
run headers python3 headers.py "$BASE"
run settings python3 settings.py "$BASE"
run backchannel python3 backchannel.py "$BASE"
python3 evil_idp.py > evil_idp.log 2>&1 &
EVIL=$!
for _ in $(seq 1 60); do curl -sf -o /dev/null http://127.0.0.1:18181/.well-known/openid-configuration && break; sleep 1; done
run attack python3 attack.py "$BASE"
kill $EVIL
run down python3 down.py "$BASE"
# 1.0.8 and older do not work on Jira 10 at all, so there is nothing to update from
case $SERVICE:$OLD in jira103:*-1.0.[0-8].jar) echo "skipped upgrade: no older version for this Jira"; OLD= ;; esac
[ -z "$OLD" ] || run upgrade python3 upgrade.py "$BASE" "$OLD" "$JAR"

finish
