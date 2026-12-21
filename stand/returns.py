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
from standlib import BASE, ISSUER, Browser, check, configure, open_tabs, results  # noqa: E402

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

# 5. The sign-in is no longer known (expired), Keycloak session alive
b = keycloak_only("alice")
code, hdrs, body, u = b.one("/plugins/servlet/keycloak/login?return=" + urllib.parse.quote(TARGET))
kc_url = hdrs["Location"]
for c in list(b.jar):  # everything Jira knew about this sign-in is gone
    if c.name == "JSESSIONID" or c.name.startswith("kcsso_go_"):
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

# 6a. A browser restores its tabs in the morning: many tabs at the same moment, no Jira session or an anonymous one.
# Every answer brings a new session and the browser keeps only the last one, here the one of another page: no tab has the
# session its sign-in started in. The tabs come back together, and the first one to sign in ends the session the others
# were sent with (1.0.10: one tab signed in, the rest HTTP 400).
def another_page(b):
    other = Browser()
    other.one("/login.jsp?direct=1")
    b.jar.set_cookie(next(c for c in other.jar if c.name == "JSESSIONID"))


for what in ("no Jira session", "an anonymous Jira session"):
    for n in (4, 12):
        b = keycloak_only("alice")
        if what != "no Jira session":
            b.one("/login.jsp?direct=1")
            for c in list(b.jar):
                if c.name.startswith("kcsso_"):
                    b.jar.clear(c.domain, c.path, c.name)
        want = [TARGET + "?tab=%d" % i for i in range(n)]
        got = open_tabs(b, ["/plugins/servlet/keycloak/login?return=" + urllib.parse.quote(p) for p in want], lambda b=b: another_page(b))
        check("%d tabs at the same moment, %s: each on its own page" % (n, what),
              [(c, path(u)) for c, u in got] == [(200, p) for p in want] and b.myself() == "alice",
              [(c, path(u)[:60]) for c, u in got])
check("no cookies of finished sign-ins left", not [c.name for c in b.jar if c.name.startswith("kcsso_go_")],
      [c.name for c in b.jar])

# 6b. Sign-ins that were never finished do not pile up
b = Browser()
for _ in range(40):
    b.one("/plugins/servlet/keycloak/login?return=/")
n = len([c for c in b.jar if c.name.startswith("kcsso_go_")])
check("40 unfinished sign-ins: at most 30 cookies", 1 <= n <= 30, n)
code, url, page = b.go("/plugins/servlet/keycloak/login?return=" + urllib.parse.quote(TARGET))
code, url, page = b.keycloak_login(page, "alice")
check("and the next sign-in works", b.myself() == "alice" and path(url) == TARGET, (code, url))

# 6c. Addresses with Cyrillic letters, spaces and quotes (1.0.10: a redirect without Location, an empty page)
for ret, want in (
        ("/secure/attachment/1/Результаты проверки.pdf", "/secure/attachment/1/" + urllib.parse.quote("Результаты проверки.pdf")),
        ('/issues/?jql=summary ~ "отпуск"', "/issues/?jql=summary%20~%20%22" + urllib.parse.quote("отпуск") + "%22"),
        ("/issues/?jql=summary%20~%20%22a%22", "/issues/?jql=summary%20~%20%22a%22"),
        ("/issues/?jql=" + "text%20" * 300, "/issues/?jql=" + "text%20" * 300)):
    b = keycloak_only("alice")
    start = "/plugins/servlet/keycloak/login?return=" + urllib.parse.quote(ret)
    b.go(start)
    ends = [path(u) for c, u in b.trail]
    check("signing in, lands on %s" % ret[:50], want in ends and b.myself() == "alice", b.trail[-2:])
    code, hdrs, body, u = b.one(start)
    check("signed in already, goes to %s" % ret[:50], path(hdrs.get("Location") or "") == want, (code, hdrs.get("Location")))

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
