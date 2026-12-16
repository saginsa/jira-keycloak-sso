#!/usr/bin/env python3
"""Links to an issue search (/issues/?jql=...), which Jira opens to anonymous visitors (1.0.7).

    python3 search.py http://localhost:18013
"""
import base64
import sys
import urllib.parse

import standlib

standlib.BASE = sys.argv[1].rstrip("/")
from standlib import BASE, ISSUER, Browser, check, configure, results  # noqa: E402

SEARCH = "/issues/?jql=" + urllib.parse.quote("key in (SUP-1,SUP-2) AND text ~ \"тест & 100%\" ORDER BY created ASC")


def to_keycloak(b):
    return any(u.startswith(ISSUER) for _, u in b.trail)


print("== Jira", BASE)
configure(noRedirectRules="User-Agent: Mattermost-Bot")

b = Browser()
code, url, page = b.go(SEARCH)
check("anonymous search link goes to Keycloak", url.startswith(ISSUER), b.trail)
code, url, page = b.keycloak_login(page, "alice")
check("... and back to the same search, signed in", code == 200 and url == BASE + SEARCH and b.myself() == "alice", (code, url))
code, url, page = b.go(SEARCH)
check("signed in: the search opens at once", code == 200 and len(b.trail) == 1, b.trail)

b = Browser()
code, url, page = b.go("/issues/")
check("/issues/ without a query goes to Keycloak", url.startswith(ISSUER), b.trail)
b = Browser()
code, url, page = b.go("/secure/IssueNavigator.jspa?jql=key%3DSUP-1")
check("the old address /secure/IssueNavigator.jspa too", url.startswith(ISSUER), b.trail)

b = Browser("Mattermost-Bot/1.1")
code, url, page = b.go(SEARCH)
check("bot from the header rules: the page as Jira gives it", code == 200 and len(b.trail) == 1, b.trail)
b = Browser()
code, url, page = b.go(SEARCH, headers={"X-Requested-With": "XMLHttpRequest"})
check("background request: not redirected", not to_keycloak(b), b.trail)
b = Browser()
auth = "Basic " + base64.b64encode(b"admin:admin").decode()
code, url, page = b.go(SEARCH + "&os_authType=basic", headers={"Authorization": auth})
check("Basic auth: not redirected", code == 200 and not to_keycloak(b), b.trail)

# "remember me": only that cookie, no session
b = Browser()
b.go("/login.jsp?direct=1")
b.go("/login.jsp", {"os_username": "admin", "os_password": "admin", "os_cookie": "true", "os_destination": "", "login": "Log In"})
for c in list(b.jar):
    if c.name != "seraph.rememberme.cookie":
        b.jar.clear(c.domain, c.path, c.name)
check("(remember-me cookie is there)", len(list(b.jar)) == 1, [c.name for c in b.jar])
code, url, page = b.go(SEARCH)
check("remember me without a session: signed in by Jira, not redirected", code == 200 and len(b.trail) == 1
      and b.myself() == "admin", b.trail)

b = Browser()
b.go("/login.jsp?direct=1")
code, url, page = b.go(SEARCH)
check("after ?direct=1 the search stays open", code == 200 and not to_keycloak(b), b.trail)

b = Browser()
code, url, page = b.go(SEARCH)
code, url, page = b.keycloak_login(page, "eve")
check("refused user gets the error page", b.myself() is None and code in (400, 403), (code, url))
code, url, page = b.go(SEARCH)
check("... and no redirect loop on the search", code == 200 and not to_keycloak(b), b.trail)

b = Browser()
code, url, page = b.go("/issues/?jql=" + "a" * 4100)
check("an address too long to come back to: left as is", not to_keycloak(b), b.trail[-1][0])
code, url, page = Browser().go("/issues/?jql=x&return=//evil.example&os_destination=https://evil.example/")
check("no open redirect through the query", url.startswith(ISSUER), url)

configure(autoOnSearch=None)
b = Browser()
code, url, page = b.go(SEARCH)
check("checkbox off: open to anonymous visitors", code == 200 and len(b.trail) == 1, b.trail)
for mode in ("BUTTON", "OFF"):
    configure(mode=mode)
    b = Browser()
    code, url, page = b.go(SEARCH)
    check("mode %s: open to anonymous visitors" % mode, code == 200 and len(b.trail) == 1, b.trail)

configure()
print("\n%d/%d passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
