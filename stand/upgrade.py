#!/usr/bin/env python3
"""A plugin update must not break sign-ins that are under way in users' sessions.

    python3 upgrade.py http://localhost:18094 old.jar new.jar

A browser starts a sign-in on the old version (1.0.10 and older keep it in the Jira session), the plugin is updated,
then the same browser starts a sign-in again and finishes it. Before 1.0.3 the new version found the old
version's object in the session and failed with HTTP 500 (ClassCastException) until the session ended.
"""
import os
import subprocess
import sys

import standlib

standlib.BASE = sys.argv[1].rstrip("/")
OLD, NEW = sys.argv[2], sys.argv[3]
from standlib import BASE, ISSUER, Browser, check, configure, results  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def install(jar):
    subprocess.run([os.path.join(HERE, "install.sh"), BASE, jar], check=True, stdout=subprocess.DEVNULL)


print("== Jira", BASE)
install(OLD)
configure()
b = Browser()
code, hdrs, _, _ = b.one("/plugins/servlet/keycloak/login?return=%2Fbrowse%2FSUP-1")
check("old version: sign-in started (302 to Keycloak)", code == 302 and hdrs.get("Location", "").startswith(ISSUER), code)

install(NEW)
configure()
code, hdrs, _, _ = b.one("/plugins/servlet/keycloak/login?return=%2Fbrowse%2FSUP-1")
check("new version, same session: sign-in starts (no 500)", code == 302 and hdrs.get("Location", "").startswith(ISSUER), code)
code, url, page = b.go("/plugins/servlet/keycloak/login?return=%2Fbrowse%2FSUP-1")
code, url, page = b.keycloak_login(page, "alice")
check("new version, same session: alice signs in", b.myself() == "alice", (code, url))
check("new version, same session: back on /browse/SUP-1", url.startswith(BASE + "/browse/SUP-1"), url)

sys.exit(0 if all(results) else 1)
