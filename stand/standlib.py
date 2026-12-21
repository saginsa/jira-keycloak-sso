#!/usr/bin/env python3
"""Shared helpers for the stand checks (e2e.py, attack.py): a browser with cookies and manual redirects,
plugin configuration through its admin page, sign-in through the Keycloak login form.
"""
import concurrent.futures
import html
import http.cookiejar
import json
import re
import socket
import urllib.error
import urllib.parse
import urllib.request

BASE = ""  # set by the caller: standlib.BASE = "http://localhost:18020"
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
    def __init__(self, ua="kcsso-e2e", jar=None):
        self.ua = ua
        self.jar = http.cookiejar.CookieJar() if jar is None else jar
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect)
        self.trail = []

    def one(self, url, data=None, headers=None):
        if url.startswith("/"):
            url = BASE + url
        if isinstance(data, str):
            body = data.encode()
        else:
            body = urllib.parse.urlencode(data).encode() if data is not None else None
        r = urllib.request.Request(url, data=body, headers=dict({"User-Agent": self.ua}, **(headers or {})))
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

    def password_login(self, user, password, remember=False):
        """Jira's own sign-in with a password, as its login page does it."""
        code, _, page = self.go("/login.jsp?direct=1")
        if 'name="os_username"' in page:
            form = {"os_username": user, "os_password": password, "os_destination": "", "login": "Log In"}
            if remember:
                form["os_cookie"] = "true"
            return self.go("/login.jsp", form)
        # Jira 10.2 and later: the login page is a script that calls this address (two-step verification)
        return self.one("/rest/tsv/1.0/authenticate", json.dumps({"username": user, "password": password, "rememberMe": remember}),
                        {"Content-Type": "application/json"})

    def myself(self):
        code, _, body, _ = self.one("/rest/api/2/myself", headers={"Accept": "application/json"})
        return json.loads(body).get("name") if code == 200 else None


def open_tabs(b, urls, at_keycloak=None, limit=15):
    """All pages at the same moment in tabs of one browser: every redirect of all tabs goes out together.
    at_keycloak: called when Jira has sent all of them to Keycloak. Returns [(status, final url)] in the order of urls."""
    at = [(None, u) for u in urls]
    todo = set(range(len(urls)))
    with concurrent.futures.ThreadPoolExecutor(len(urls)) as pool:
        for _ in range(limit):
            hops = {i: pool.submit(Browser(b.ua, b.jar).one, at[i][1]) for i in todo}
            for i, f in hops.items():
                code, hdrs, body, url = f.result()
                if code >= 500:
                    print("  tab %d: HTTP %d %s" % (i, code, re.findall(r"[\w.]+(?:Exception|Error)\b[^<\n]{0,150}", html.unescape(body))[:3]))
                if code in (301, 302, 303, 307) and hdrs.get("Location"):
                    at[i] = (code, urllib.parse.urljoin(url, hdrs["Location"]))
                else:
                    at[i] = (code, url)
                    todo.discard(i)
            if not todo:
                return at
            if at_keycloak and all("/protocol/openid-connect/auth" in at[i][1] for i in todo):
                at_keycloak()
    raise RuntimeError("too many redirects: %s" % at)


def standard_form(page):
    """Is this Jira's own login page?"""
    return 'name="os_username"' in page or "atlassian-authentication-plugin" in page


results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  -> " + str(detail)[:400]))


def configure(**kw):
    b = Browser()
    b.password_login("admin", "admin")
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
            "buttonText": "", "portal": "1", "autoOnDashboard": "1", "autoOnSearch": "1", "keycloakLogout": "1",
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


KC = ISSUER.split("/realms/")[0]


def kc(method, path, body=None):
    """Keycloak admin API of the test realm."""
    t = json.load(urllib.request.urlopen(urllib.request.Request(
        KC + "/realms/master/protocol/openid-connect/token",
        data=urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli",
                                     "username": "admin", "password": "admin"}).encode())))["access_token"]
    r = urllib.request.Request(KC + "/admin/realms/test" + path, method=method,
                               data=json.dumps(body).encode() if body is not None else None,
                               headers={"Authorization": "Bearer " + t, "Content-Type": "application/json"})
    with urllib.request.urlopen(r) as x:
        data = x.read()
        return json.loads(data) if data else None


def sessions_of(user):
    """The user's Keycloak id and sessions."""
    uid = kc("GET", "/users?exact=true&username=" + user)[0]["id"]
    return uid, kc("GET", "/users/%s/sessions" % uid)
