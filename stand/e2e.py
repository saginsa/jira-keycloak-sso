#!/usr/bin/env python3
"""End-to-end checks of the plugin on a stand Jira (see docker-compose.yml, setup_jira.py).

    python3 e2e.py http://localhost:18013

Acts like a browser: cookies, redirects one by one, the Keycloak login form. Prints PASS/FAIL per check.
"""
import html
import http.cookiejar
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = sys.argv[1].rstrip("/")
ISSUER = "http://kc.local:18180/realms/test"
PASSWORD = "Passw0rd!"

_orig = socket.getaddrinfo


def _gai(host, *a, **k):
    return _orig("127.0.0.1" if host == "kc.local" else host, *a, **k)


socket.getaddrinfo = _gai


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Browser:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect)
        self.trail = []

    def one(self, url, data=None, headers=None):
        if url.startswith("/"):
            url = BASE + url
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        r = urllib.request.Request(url, data=body, headers=dict(headers or {}, **{"User-Agent": "kcsso-e2e"}))
        try:
            resp = self.op.open(r, timeout=120)
            return resp.status, resp.headers, resp.read().decode("utf-8", "replace"), url
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read().decode("utf-8", "replace"), url

    def go(self, url, data=None, headers=None, limit=15):
        """Follows redirects; returns (status, final url, body)."""
        self.trail = []
        for _ in range(limit):
            code, hdrs, body, url = self.one(url, data, headers)
            self.trail.append((code, url))
            if code in (301, 302, 303, 307) and hdrs.get("Location"):
                url = urllib.parse.urljoin(url, hdrs["Location"])
                data = None
                continue
            return code, url, body
        raise RuntimeError("too many redirects: %s" % self.trail)

    def keycloak_login(self, page, user):
        m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page)
        if not m:
            raise RuntimeError("no Keycloak login form")
        return self.go(html.unescape(m.group(1)), {"username": user, "password": PASSWORD, "credentialId": ""})

    def myself(self):
        code, _, body, _ = self.one("/rest/api/2/myself", headers={"Accept": "application/json"})
        return json.loads(body).get("name") if code == 200 else None


results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  -> " + str(detail)[:400]))


def configure(**kw):
    b = Browser()
    code, url, page = b.go("/login.jsp?direct=1")
    b.go("/login.jsp", {"os_username": "admin", "os_password": "admin", "os_destination": "", "login": "Log In"})
    code, url, page = b.go("/plugins/servlet/keycloak/admin")
    if "WebSudo" in url or "webSudoPassword" in page:
        tok = re.search(r'name="atl_token"[^>]*?value="([^"]+)"', page)
        b.go("/secure/admin/WebSudoAuthenticate.jspa",
             {"webSudoPassword": "admin", "webSudoDestination": "/plugins/servlet/keycloak/admin",
              "webSudoIsPost": "false", "atl_token": tok.group(1) if tok else ""})
        code, url, page = b.go("/plugins/servlet/keycloak/admin")
    tok = re.search(r'name="atl_token"[^>]*?value="([^"]+)"', page)
    if not tok:
        raise RuntimeError("admin page not reachable: %s %s" % (code, url))
    data = {"atl_token": tok.group(1), "mode": "AUTO", "issuer": ISSUER, "clientId": "jira",
            "clientSecret": "local-test-secret", "scopes": "openid profile email", "usernameClaim": "preferred_username",
            "buttonText": "", "portal": "1", "autoOnDashboard": "1", "keycloakLogout": "1",
            "allowRules": "", "denyRules": "groups = contractors"}
    data.update({k: v for k, v in kw.items() if v is not None})
    for k in [k for k, v in kw.items() if v is None]:
        data.pop(k, None)
    code, url, page = b.go("/plugins/servlet/keycloak/admin", data)
    saved = "aui-message-success" in page
    if not saved:
        err = re.search(r'aui-message-error"><p>(.*?)</p>', page)
        raise RuntimeError("settings not saved: %s" % (err.group(1) if err else code))
    return b


def sign_in(path, user):
    b = Browser()
    code, url, page = b.go(path)
    if not url.startswith(ISSUER):
        return b, code, url, page, False
    code, url, page = b.keycloak_login(page, user)
    return b, code, url, page, True


print("== Jira", BASE)
configure()
check("settings saved (AUTO)", True)

# 1. AUTO: login page goes to Keycloak, alice signs in, lands on the dashboard
b, code, url, page, kc = sign_in("/login.jsp", "alice")
check("AUTO: /login.jsp redirects to Keycloak", kc, b.trail)
check("alice signed in", b.myself() == "alice", (code, url))
check("alice landed in Jira (dashboard or first-login welcome)", code == 200 and url.startswith(BASE) and "login" not in url, url)

# 2. Return to the page that asked for login
b, code, url, page, kc = sign_in("/browse/SUP-1", "alice")
check("return to /browse/SUP-1 after sign-in", url.startswith(BASE + "/browse/SUP-1"), (b.trail, url))

# 3. Session survives: Keycloak SSO session already exists -> second sign-in without a form
code, url, page = b.go("/plugins/servlet/keycloak/login?return=/secure/ViewProfile.jspa")
check("already signed in -> straight to the page", url.startswith(BASE + "/secure/ViewProfile.jspa"), url)

# 4. JSM portal customer
b, code, url, page, kc = sign_in("/servicedesk/customer/portal/1", "bob")
check("portal: login redirects to Keycloak", kc, b.trail)
check("bob (customer) signed in", b.myself() == "bob", (code, url, page[:300]))
check("bob returned to the portal", "/servicedesk/customer/portal/1" in url, url)
code, url, page = b.go("/servicedesk/customer/portal/1")
check("portal page opens for bob", code == 200 and "/user/login" not in url, (code, url))

# 5. Refusals
for user, what, needle in [("carol", "deactivated", "carol"), ("dave", "no Jira user", "dave"), ("eve", "deny rule", "eve")]:
    b, code, url, page, kc = sign_in("/login.jsp", user)
    check("%s refused (%s)" % (user, what), b.myself() is None and code in (403, 400) and needle in page, (code, url))
    code2, url2, page2 = b.go("/login.jsp")
    check("after refusal the standard form is shown once", code2 == 200 and "login-form" in page2 and not url2.startswith(ISSUER),
          (code2, url2))
    b.go("/login.jsp")
    check("... and then AUTO again", any(u.startswith(ISSUER) for _, u in b.trail), b.trail)

# 6. ?direct=1 opens the form and password login still works
b = Browser()
code, url, page = b.go("/login.jsp?direct=1")
check("direct=1 shows the standard form", code == 200 and "login-form" in page, (code, url))
b.go("/login.jsp", {"os_username": "alice", "os_password": "jira-local-pw", "os_destination": "", "login": "Log In"})
check("password login with the form works", b.myself() == "alice")
code, url, page = Browser().go("/servicedesk/customer/user/login?direct=1")
check("portal direct=1 shows the portal login", code == 200 and not url.startswith(ISSUER), (code, url))

# 7. REST with basic auth is untouched
import base64
r = urllib.request.Request(BASE + "/rest/api/2/myself", headers={"Authorization": "Basic " + base64.b64encode(b"alice:jira-local-pw").decode()})
check("REST basic auth works", json.loads(urllib.request.urlopen(r, timeout=60).read())["name"] == "alice")

# 8. Logout ends the Keycloak session too
b, code, url, page, kc = sign_in("/login.jsp", "alice")
xsrf = next((c.value for c in b.jar if c.name == "atlassian.xsrf.token"), "")
code, url, page = b.go("/logout?atl_token=" + urllib.parse.quote(xsrf))
went_kc = any(u.startswith(ISSUER + "/protocol/openid-connect/logout") for _, u in b.trail)
check("logout goes through Keycloak end-session", went_kc, b.trail)
check("logged out of Jira", b.myself() is None)
check("after logout: a Jira page, not back to Keycloak", url.startswith(BASE) and code == 200, (code, url))
code, url, page = b.go("/plugins/servlet/keycloak/login")
check("Keycloak asks for the password again after logout", url.startswith(ISSUER) and "kc-form-login" in page, url)

# 8b. Portal logout ends the Keycloak session too
b, code, url, page, kc = sign_in("/servicedesk/customer/portal/1", "bob")
xsrf = next((c.value for c in b.jar if c.name == "atlassian.xsrf.token"), "")
code, url, page = b.go("/servicedesk/customer/user/logout?atl_token=" + urllib.parse.quote(xsrf))
check("portal logout goes through Keycloak end-session",
      any(u.startswith(ISSUER + "/protocol/openid-connect/logout") for _, u in b.trail), b.trail)
check("bob logged out of Jira", b.myself() is None)
check("after logout: portal login page, not back to Keycloak", "/servicedesk/customer/user/login" in url and not url.startswith(ISSUER), (code, url))

# 9. BUTTON mode
configure(mode="BUTTON")
b = Browser()
code, url, page = b.go("/login.jsp")
check("BUTTON: /login.jsp stays in Jira", code == 200 and not url.startswith(ISSUER), url)
check("BUTTON: page carries the button config",
      "jira-keycloak-sso:button.config" in page or "keycloak-sso" in page, "no WRM data in the page")
b, code, url, page, kc = sign_in("/plugins/servlet/keycloak/login?page=" + urllib.parse.quote("/login.jsp?os_destination=%2Fbrowse%2FSUP-1"), "alice")
check("BUTTON: button link returns to os_destination", url.startswith(BASE + "/browse/SUP-1"), url)

# 10. OFF mode
configure(mode="OFF")
code, url, page = Browser().go("/login.jsp")
check("OFF: standard login page", code == 200 and not url.startswith(ISSUER), url)

configure(mode="AUTO")
print("== %d of %d checks passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
