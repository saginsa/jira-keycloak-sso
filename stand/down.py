#!/usr/bin/env python3
"""Keycloak is down: people must still get into Jira with the standard form, quickly, without error pages.

    python3 down.py http://localhost:18020

Stops the stand Keycloak container, checks the login paths, starts it again and checks that sign-in through
Keycloak comes back by itself (the plugin re-checks Keycloak every 30 seconds).
"""
import subprocess
import sys
import time
import urllib.parse

import standlib

standlib.BASE = sys.argv[1].rstrip("/")
from standlib import BASE, ISSUER, Browser, check, configure, results  # noqa: E402

KC = "kcsso-keycloak-1"


def docker(*a):
    subprocess.run(["docker", *a], check=True, stdout=subprocess.DEVNULL)


def wait_kc():
    for _ in range(150):
        try:
            if Browser().one(ISSUER + "/.well-known/openid-configuration")[0] == 200:
                return True
        except Exception:
            pass
        time.sleep(2)
    return False


print("== Jira", BASE)
configure()
docker("stop", KC)
try:
    time.sleep(31)  # the plugin keeps the last "Keycloak answers" for 30 s
    t = time.time()
    b = Browser()
    code, url, page = b.go("/login.jsp?os_destination=%2Fsecure%2FViewProfile.jspa")
    took = time.time() - t
    check("AUTO mode, Keycloak down: /login.jsp shows the standard form", code == 200 and 'name="os_username"' in page
          and not url.startswith(ISSUER), (code, url))
    check("... within a few seconds (%.1f s)" % took, took < 8, took)
    t = time.time()
    code, url, page = Browser().go("/login.jsp")
    check("second visitor gets the form at once (answer kept 30 s): %.2f s" % (time.time() - t), time.time() - t < 2 and 'name="os_username"' in page)
    code, url, page = Browser().go("/plugins/servlet/keycloak/login?return=" + urllib.parse.quote("/secure/ViewProfile.jspa"))
    check("button / direct sign-in link, Keycloak down: standard form, return path kept",
          code == 200 and 'name="os_username"' in page and "ViewProfile" in url, (code, url))
    code, url, page = Browser().go("/servicedesk/customer/user/login")
    check("portal login, Keycloak down: portal's own form (no redirect to Keycloak)", code == 200 and not url.startswith(ISSUER), (code, url))
    b = Browser()
    code, url, page = b.go("/issues/?jql=key%3DSUP-1")
    check("issue search, Keycloak down: the page as Jira gives it", code == 200 and len(b.trail) == 1, b.trail)
    b = Browser()
    b.go("/login.jsp")
    b.go("/login.jsp", {"os_username": "alice", "os_password": "jira-local-pw", "os_destination": "/secure/ViewProfile.jspa", "login": "Log In"})
    check("password sign-in works while Keycloak is down", b.myself() == "alice")
finally:
    docker("start", KC)
check("stand Keycloak is back", wait_kc())
time.sleep(31)
code, url, page = Browser().go("/login.jsp")
check("Keycloak back: /login.jsp goes to Keycloak again", url.startswith(ISSUER), (code, url))

print("\n%d/%d passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
