#!/usr/bin/env python3
"""Attack checks of the plugin on a stand Jira: what a hostile user or a broken / forged identity provider
might try. Run evil_idp.py first (it plays the forged provider), then:

    python3 attack.py http://localhost:18094

Part 1 points the plugin at evil_idp.py and checks that no bad ID token signs anyone in.
Part 2 points it back at the stand Keycloak and tries redirects, replays, CSRF, XSS and the admin page.
Prints PASS/FAIL per check; leaves the plugin configured for the stand Keycloak in AUTO mode.
"""
import sys
import urllib.parse

import standlib

standlib.BASE = sys.argv[1].rstrip("/")
from standlib import BASE, ISSUER, Browser, check, configure, results, sign_in  # noqa: E402

EVIL = "http://kc.local:18181"
HOST = urllib.parse.urlparse(BASE).netloc


def evil(scenario, user="alice"):
    Browser().go(EVIL + "/control?" + urllib.parse.urlencode({"scenario": scenario, "user": user}))


def start(b, ret="/"):
    """Starts a sign-in; returns the provider URL the plugin sent us to (state, nonce ... inside)."""
    code, hdrs, body, url = b.one("/plugins/servlet/keycloak/login?return=" + urllib.parse.quote(ret))
    return hdrs.get("Location", "")


def qs(url):
    return dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))


def same_site(url):
    p = urllib.parse.urlparse(url)
    return p.scheme in ("http", "https") and p.netloc == HOST


def location(b, path):
    code, hdrs, body, url = b.one(path)
    loc = hdrs.get("Location") or ""
    return code, urllib.parse.urljoin(url, loc) if loc else ""


print("== Jira", BASE)

# ---------------------------------------------------------------- part 1: forged ID tokens
configure(issuer=EVIL, clientSecret="evil-secret", denyRules="")
bad = {
    "alg_none": "unsigned token (alg none)",
    "other_key": "signature by a key that is not the provider's (same kid)",
    "embedded_jwk": "token carrying its own key in the header (jwk)",
    "jku": "token pointing to an attacker's key set (jku)",
    "hs256_secret": "HS256 signed with the client secret (algorithm confusion)",
    "tampered": "payload changed after signing (username -> admin)",
    "wrong_aud": "token for another client (aud)",
    "wrong_iss": "token from another issuer (iss)",
    "expired": "expired token",
    "not_yet_valid": "token not valid yet (nbf in the future)",
    "wrong_nonce": "token with someone else's nonce (replayed token)",
    "no_nonce": "token without nonce",
    "no_sub": "token without sub",
    "no_exp": "token without exp",
    "no_username": "token without the username claim",
}
evil("ok")
b = Browser()
code, url, page = b.go("/plugins/servlet/keycloak/login?return=/")
check("forged provider: a correct token signs in (control)", b.myself() == "alice", (code, url, b.trail[-3:]))
for scen, what in bad.items():
    evil(scen)
    b = Browser()
    code, url, page = b.go("/plugins/servlet/keycloak/login?return=/")
    check("forged provider: refused - " + what, b.myself() is None and code >= 400, (code, url))
evil("ok", user="nobody-here")
b = Browser()
code, url, page = b.go("/plugins/servlet/keycloak/login?return=/")
check("forged provider: user unknown to Jira refused", b.myself() is None and code == 403, (code, url))
evil("ok", user="ADMIN ")
b = Browser()
b.go("/plugins/servlet/keycloak/login?return=/")
check("forged provider: username is not trimmed into someone else silently (ADMIN + space -> admin is the same user)",
      b.myself() in (None, "admin"), b.myself())
evil("ok")

# ---------------------------------------------------------------- part 2: the stand Keycloak
configure()

# open redirects: the return address must stay on this Jira
payloads = ["//evil.example/", "/\\evil.example/", "/%2F%2Fevil.example/", "https://evil.example/",
            "\\\\evil.example", "/%5C%5Cevil.example", "javascript:alert(1)", "//evil.example@" + HOST + "/",
            "/%09/evil.example", "/\t/evil.example", "%2F%2Fevil.example", "/..//evil.example",
            "/.//evil.example", "/browse/..//evil.example", "///evil.example", "/;//evil.example", "/browse/%2e%2e//evil.example"]
b, *_ = sign_in("/login.jsp", "alice")
for p in payloads:
    for param in ("return", "page"):
        code, loc = location(b, "/plugins/servlet/keycloak/login?" + param + "=" + urllib.parse.quote(p, safe=""))
        check("open redirect blocked: %s=%r" % (param, p), not loc or same_site(loc), loc)
    if all(" " < ch < "\x7f" for ch in p):  # a browser sends control characters only encoded
        code, loc = location(b, "/plugins/servlet/keycloak/login?return=" + p)
        check("open redirect blocked (raw): return=%r" % p, not loc or same_site(loc), loc)

# the same through a whole sign-in: start anonymous with a bad target, finish in Keycloak
for p in ["//evil.example/", "https://evil.example/x", "/.//evil.example", "/browse/..//evil.example"]:
    b = Browser()
    code, url, page = b.go("/login.jsp?os_destination=" + urllib.parse.quote(p, safe=""))
    if url.startswith(ISSUER):
        code, url, page = b.keycloak_login(page, "alice")
    check("after sign-in stays on Jira: os_destination=%r" % p, same_site(url) and b.myself() == "alice", url)

# header injection through the return address
b, *_ = sign_in("/login.jsp", "alice")
code, hdrs, body, url = b.one("/plugins/servlet/keycloak/login?return=/%0d%0aSet-Cookie:%20kcsso_evil=1")
check("no header injection through return (CRLF)",
      "kcsso_evil" not in str(hdrs).lower().replace("location", ""), dict(hdrs))

# replay and login CSRF: a callback URL is good for one browser, once
a = Browser()
code, url, page = a.go("/plugins/servlet/keycloak/login?return=/")
code, url, page = a.keycloak_login(page, "bob")
cb = next((u for c, u in a.trail if "/plugins/servlet/keycloak/callback" in u), None)
check("captured a real callback URL", cb is not None, a.trail)
v = Browser()
code, url, page = v.go(cb)
check("login CSRF: someone else's callback URL does not sign the victim in", v.myself() is None, (code, url))
v2 = Browser()
start(v2)  # the victim has a sign-in of their own in progress
code, url, page = v2.go(cb)
check("someone else's callback with a pending sign-in of the victim's own is refused", v2.myself() is None, (code, url))
a2 = Browser()
loc = start(a2)
st = qs(loc).get("state")
code, url, page = a2.go("/plugins/servlet/keycloak/callback?" + urllib.parse.urlencode({"state": st, "code": qs(cb)["code"]}))
check("authorization code from another sign-in is refused (used code)", a2.myself() is None and code >= 400, (code, url))
code, url, page = a.go(cb)
check("the same callback twice in the same browser does not sign in again or error out badly",
      code < 500, (code, url))

# callback without or with a made-up state: nobody is signed in; the plugin may start a fresh sign-in once, never loops
for q in ("code=x", "code=x&state=made-up", "code=x&state=made-up.nL2Jyb3dzZS9TVVAtMQ"):
    b = Browser()
    code, url, page = b.go("/plugins/servlet/keycloak/callback?" + q)
    check("callback with %s: nobody signed in, at most one fresh sign-in" % q,
          b.myself() is None and (code == 400 or url.startswith(ISSUER)) and len(b.trail) <= 4, (code, url, b.trail))
code, url, page = Browser().go("/plugins/servlet/keycloak/callback?code=x&state=made-up.rL2Jyb3dzZS9TVVAtMQ")
check("callback of a sign-in that was already a retry is refused (no loop)", code == 400, (code, url))
# the return path carried in the state cannot point outside Jira
for target in ("//evil.example/x", "/\\evil.example", "https://evil.example/", "/https://evil.example/"):
    import base64
    st = "x." + "n" + base64.urlsafe_b64encode(target.encode()).decode().rstrip("=")
    b = Browser()
    code, hdrs, body, u = b.one("/plugins/servlet/keycloak/callback?code=x&state=" + urllib.parse.quote(st))
    loc = urllib.parse.urljoin(u, hdrs.get("Location") or "")
    nxt = qs(loc).get("return", "/")
    check("return path %r in the state stays inside Jira" % target,
          (not hdrs.get("Location") or same_site(loc)) and nxt == "/", (code, loc))

# session fixation: the session id must change at sign-in
f = Browser()
f.go("/login.jsp?direct=1")
before = {c.name: c.value for c in f.jar}.get("JSESSIONID")
code, url, page = f.go("/plugins/servlet/keycloak/login?return=/")
code, url, page = f.keycloak_login(page, "alice")
after = {c.name: c.value for c in f.jar}.get("JSESSIONID")
check("session id changes at sign-in (no session fixation)", before and after and before != after and f.myself() == "alice",
      (before, after))

# XSS through the error the provider reports
x = Browser()
st = qs(start(x)).get("state")
evilmsg = '<script>alert(1)</script><img src=x onerror=alert(2)>"\'>'
code, url, page = x.go("/plugins/servlet/keycloak/callback?" + urllib.parse.urlencode(
    {"state": st, "error": evilmsg, "error_description": evilmsg}))
check("provider error text is escaped on the error page (no XSS)",
      code == 400 and "<script>alert(1)" not in page and "onerror=alert" not in page.replace("onerror=alert(2)&gt;", ""),
      page[:300])
x = Browser()
code, url, page = x.go("/plugins/servlet/keycloak/login?return=" + urllib.parse.quote('/"><script>alert(3)</script>'))
check("return path is not reflected unescaped", "<script>alert(3)" not in page, (code, url))

# admin page
code, url, page = Browser().go("/plugins/servlet/keycloak/admin")
check("admin page: anonymous gets no form", 'name="issuer"' not in page, (code, url))
al, *_ = sign_in("/login.jsp", "alice")
code, url, page = al.go("/plugins/servlet/keycloak/admin")
check("admin page: a non-admin user gets no form", 'name="issuer"' not in page, (code, url))
code, url, page = al.go("/plugins/servlet/keycloak/admin", {"mode": "OFF", "issuer": EVIL, "clientId": "x"})
adm = configure()  # also proves the settings are still the good ones and can be read back
code, url, page = adm.go("/plugins/servlet/keycloak/admin")
check("admin page: a non-admin POST changed nothing", 'value="' + ISSUER + '"' in page and 'value="AUTO" checked' in page,
      page.count("selected"))
check("admin page: the client secret is never sent back to the browser", "local-test-secret" not in page)
code, hdrs, body, url = adm.one("/plugins/servlet/keycloak/admin", {"mode": "OFF", "issuer": ISSUER, "clientId": "jira"})
check("admin page: POST without the XSRF token is refused", code == 403, code)
code, url, page = adm.go("/plugins/servlet/keycloak/admin")
check("admin page: settings unchanged after the refused POST", 'value="AUTO" checked' in page)

# logout really ends the Jira session
lo, *_ = sign_in("/login.jsp", "alice")
old = list(lo.jar)
tok = next((c.value for c in lo.jar if c.name == "atlassian.xsrf.token"), "")
lo.go("/logout?atl_token=" + urllib.parse.quote(tok))
z = Browser()
for c in old:
    z.jar.set_cookie(c)
check("after sign-out the old session cookies no longer work", z.myself() is None, z.myself())

ok = sum(results)
print("== %d of %d checks passed" % (ok, len(results)))
sys.exit(0 if ok == len(results) else 1)
