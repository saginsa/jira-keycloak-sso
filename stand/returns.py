#!/usr/bin/env python3
"""Where users land after signing in, and sign-ins that get lost on the way (1.0.4).

    python3 returns.py http://localhost:18020

- An Office application (Excel, Word, Outlook) follows a link to Jira itself, without the browser's cookies,
  walks the redirects up to the Keycloak login page and hands that address to the browser. The sign-in it
  started lives in the Office application's Jira session, not in the browser's. The browser must still land
  on the issue from the link, not on the dashboard.
- The Keycloak login page left open for a long time, several tabs signing in at once: Keycloak answers
  "authentication_expired" or the sign-in is no longer in the session. The plugin starts it once more instead of
  showing an error; with a live Keycloak session the user does not notice.
- Jira puts a full address into os_destination: the user lands on that page, not on "/https://...".
"""
import sys
import urllib.parse

import standlib

standlib.BASE = sys.argv[1].rstrip("/")
from standlib import BASE, ISSUER, Browser, check, configure, results  # noqa: E402

TARGET = "/secure/ViewProfile.jspa"


def path(url):
    p = urllib.parse.urlparse(url)
    return p.path + ("?" + p.query if p.query else "")


def keycloak_only(user):
    """A browser signed in to Keycloak but without a Jira session (Jira cookies dropped)."""
    b = Browser()
    code, url, page = b.go("/plugins/servlet/keycloak/login?return=/")
    b.keycloak_login(page, user)
    for c in list(b.jar):
        if c.domain.split(":")[0] != "kc.local":
            b.jar.clear(c.domain, c.path, c.name)
    return b


def office_url(ret):
    """What Excel hands to the browser: the Keycloak address after following Jira's redirects with its own cookies."""
    office = Browser()
    code, hdrs, body, url = office.one("/plugins/servlet/keycloak/login?return=" + urllib.parse.quote(ret))
    return hdrs.get("Location", "")


print("== Jira", BASE)
configure()

# 1. Office link, the browser is signed in to Jira and Keycloak
b = Browser()
code, url, page = b.go("/plugins/servlet/keycloak/login?return=/")
b.keycloak_login(page, "alice")
u = office_url(TARGET)
check("office link: Excel's walk ends on Keycloak", u.startswith(ISSUER), u)
code, url, page = b.go(u)
check("office link, signed in: browser lands on the linked page", code == 200 and path(url) == TARGET and b.myself() == "alice",
      (code, url, b.trail))

# 2. Office link, the browser has a Keycloak session but no Jira session yet
b = keycloak_only("alice")
check("browser has no Jira session", b.myself() is None)
code, url, page = b.go(office_url(TARGET))
check("office link, Keycloak session only: signed in and on the linked page",
      b.myself() == "alice" and path(url) == TARGET, (code, url, b.trail))

# 3. Office link, no session anywhere: the Keycloak form, then the linked page
b = Browser()
code, url, page = b.go(office_url(TARGET))
check("office link, no sessions: Keycloak login form", "kc-form-login" in page, (code, url))
code, url, page = b.keycloak_login(page, "alice")
check("office link, no sessions: after the form, on the linked page", b.myself() == "alice" and path(url) == TARGET,
      (code, url, b.trail))

# 4. Keycloak says authentication_expired; the sign-in is still pending
b = keycloak_only("alice")
code, hdrs, body, u = b.one("/plugins/servlet/keycloak/login?return=" + urllib.parse.quote(TARGET))
st = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(hdrs["Location"]).query))["state"]
code, url, page = b.go("/plugins/servlet/keycloak/callback?" + urllib.parse.urlencode(
    {"state": st, "error": "temporarily_unavailable", "error_description": "authentication_expired"}))
check("authentication_expired: started again silently, signed in, on the page", b.myself() == "alice" and path(url) == TARGET,
      (code, url, b.trail))

# 5. Sign-in no longer in the session (expired / replaced by another tab), Keycloak session alive
b = keycloak_only("alice")
code, hdrs, body, u = b.one("/plugins/servlet/keycloak/login?return=" + urllib.parse.quote(TARGET))
kc_url = hdrs["Location"]
for c in list(b.jar):  # the Jira session is replaced, as when another tab signs in first
    if c.name == "JSESSIONID":
        b.jar.clear(c.domain, c.path, c.name)
code, url, page = b.go(kc_url)
check("lost sign-in: started again silently, signed in, on the page", b.myself() == "alice" and path(url) == TARGET,
      (code, url, b.trail))

# 6. Several tabs at once: all end signed in on their pages
b = keycloak_only("alice")
urls = []
for i in range(5):
    code, hdrs, body, u = b.one("/plugins/servlet/keycloak/login?return=" + urllib.parse.quote(TARGET + "?tab=%d" % i))
    urls.append(hdrs["Location"])
ends = [path(b.go(u)[1]) for u in urls]
check("five tabs: each on its own page", ends == [TARGET + "?tab=%d" % i for i in range(5)], ends)

# 7. Full address in os_destination
b = keycloak_only("alice")
code, url, page = b.go("/login.jsp?os_destination=" + urllib.parse.quote(BASE + TARGET))
check("os_destination with this Jira's full address: lands on the page", b.myself() == "alice" and path(url) == TARGET,
      (code, url, b.trail))
b = keycloak_only("alice")
code, url, page = b.go("/login.jsp?os_destination=" + urllib.parse.quote("https://evil.example/x"))
check("os_destination with a foreign address: lands inside Jira, not there",
      b.myself() == "alice" and url.startswith(BASE) and "evil" not in url, (code, url))

# 8. Old SSO plugin addresses are not landing pages
b = keycloak_only("alice")
code, url, page = b.go("/login.jsp?os_destination=" + urllib.parse.quote(BASE + "/plugins/servlet?state=abc"))
check("old plugin's /plugins/servlet?state=...: lands on the start page", b.myself() == "alice" and code == 200, (code, url))

print("\n%d/%d passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
