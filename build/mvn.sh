#!/bin/sh
# Build with JDK 17 (bytecode for Java 8). Atlassian's Maven repository is slow from some networks:
# set SOCKS=host:port to go through a SOCKS proxy.
# OFFLINE=1: build from ~/.m2 only. The banned-dependencies check of AMPS still resolves a version range on the
# network even with -o (and hangs on a slow link), so it is skipped then; CI runs it on every push.
cd "$(dirname "$0")/.." || exit 1
JAVA_HOME=${JAVA_HOME:-/opt/homebrew/opt/openjdk@17}
export JAVA_HOME
if [ -n "$SOCKS" ]; then
  MAVEN_OPTS="$MAVEN_OPTS -DsocksProxyHost=${SOCKS%:*} -DsocksProxyPort=${SOCKS#*:}"; export MAVEN_OPTS
fi
if [ -n "$OFFLINE" ]; then set -- -o -DskipBanningDependencies=true "${@:-package}"; fi
exec mvn -B -q -s build/settings.xml -DskipTests "${@:-package}"
