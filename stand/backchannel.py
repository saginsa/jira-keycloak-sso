#!/usr/bin/env python3
"""Back-channel logout: ending a Keycloak session ends the Jira session opened with it.

    python3 backchannel.py http://localhost:18094

Points the stand client "jira" at the plugin's back-channel address, signs alice and bob in, then
checks that forged or unsuitable logout tokens are refused and that an administrator's sign-out of alice's
Keycloak session ends her Jira session (and only hers).
"""
import base64
import html
import re
import json
import subprocess
import sys
import time
import urllib.parse
import urllib.request

import standlib

standlib.BASE = sys.argv[1].rstrip("/")
from standlib import BASE, ISSUER, Browser, check, configure, results, sign_in  # noqa: E402

KC = ISSUER.split("/realms/")[0]
SERVICE = {"18013": "jira813", "18020": "jira820", "18094": "jira94", "18912": "jira912",
           "18103": "jira103"}[BASE.rsplit(":", 1)[1]]
URL = "http://%s:8080/plugins/servlet/keycloak/backchannel-logout" % SERVICE


def kc(method, path, body=None):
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


def gc():
    """A garbage collection in Jira: the plugin must still know the session after it."""
    subprocess.run(["docker", "exec", "-u", "jira", "kcsso-%s-1" % SERVICE, "sh", "-c", "jcmd $(pgrep -o java) GC.run"],
                   check=True, stdout=subprocess.DEVNULL)


def b64(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def post(token):
    return Browser().one("/plugins/servlet/keycloak/backchannel-logout", {"logout_token": token})[0]


def sid_of(user):
    uid = kc("GET", "/users?exact=true&username=" + user)[0]["id"]
    return uid, kc("GET", "/users/%s/sessions" % uid)


print("== Jira", BASE)
configure()
client = kc("GET", "/clients?clientId=jira")[0]
client.setdefault("attributes", {}).update({"backchannel.logout.url": URL, "backchannel.logout.session.required": "true"})
# with front-channel logout on, Keycloak does not send back-channel calls for sign-outs made in the browser
client["frontchannelLogout"] = False
kc("PUT", "/clients/" + client["id"], client)

for u in ("alice", "bob"):
    uid, _ = sid_of(u)
    kc("POST", "/users/%s/logout" % uid)
alice, _, _, _, _ = sign_in("/login.jsp", "alice")
bob, _, _, _, _ = sign_in("/servicedesk/customer/portal/1", "bob")
check("alice and bob signed in", alice.myself() == "alice" and bob.myself() == "bob")
uid, sessions = sid_of("alice")
sid = sessions[0]["id"] if sessions else ""
check("alice has exactly one Keycloak session", len(sessions) == 1, sessions)

now = int(time.time())
claims = {"iss": ISSUER, "aud": "jira", "iat": now, "exp": now + 60, "jti": "x", "sub": uid, "sid": sid,
          "events": {"http://schemas.openid.net/event/backchannel-logout": {}}}
check("GET is refused", Browser().one("/plugins/servlet/keycloak/backchannel-logout")[0] == 405)
check("no token: 400", post("") == 400)
check("garbage token: 400", post("not.a.token") == 400)
check("unsigned token (alg none) with alice's sid: 400", post(b64({"alg": "none", "typ": "JWT"}) + "." + b64(claims) + ".") == 400)
deep = '{"a":' * 50000 + "1" + "}" * 50000  # CVE-2025-53864: unbounded recursion in nimbus < 10.0.2


def raw(s):
    return base64.urlsafe_b64encode(s.encode()).rstrip(b"=").decode()


check("deeply nested claims (CVE-2025-53864): 400, not a crash",
      post(b64({"alg": "RS256", "typ": "JWT"}) + "." + raw(deep) + "." + raw("sig")) == 400)
check("deeply nested header: 400, not a crash", post(raw(deep) + "." + b64(claims) + "." + raw("sig")) == 400)
check("alice still signed in after forged tokens", alice.myself() == "alice")

gc()
kc("DELETE", "/sessions/" + sid)
for _ in range(20):
    if alice.myself() is None:
        break
    time.sleep(0.5)
check("administrator's sign-out in Keycloak ends alice's Jira session", alice.myself() is None)
check("bob's Jira session is untouched", bob.myself() == "bob")

b, _, url, _, kcform = sign_in("/login.jsp", "alice")
check("alice can sign in again", b.myself() == "alice", url)

gc()
# alice signs out of Keycloak herself (account console, another application): her Jira session ends too
code, url, page = b.go(ISSUER + "/protocol/openid-connect/logout")
act = urllib.parse.urljoin(url, html.unescape(re.search(r'<form[^>]*action="([^"]+)"', page).group(1)))
b.go(act, {"session_code": re.search(r'name="session_code" value="([^"]+)"', page).group(1), "confirmLogout": "Logout"})
for _ in range(60):  # up to 30 s: Keycloak sends the logout token asynchronously, slow stands lag
    if b.myself() is None:
        break
    time.sleep(0.5)
check("alice's own sign-out in Keycloak ends her Jira session", b.myself() is None)

sys.exit(0 if all(results) else 1)
