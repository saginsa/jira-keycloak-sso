#!/usr/bin/env python3
"""Data Center: the plugin on two Jira nodes behind a load balancer with sticky sessions.

    python3 cluster.py http://localhost:18200

Settings saved on one node work on the other. A logout from Keycloak that reaches one node ends the Jira session
on the other: Keycloak calls without the user's cookies, so a load balancer may give the call to any node.
"""
import sys
import time

import standlib

standlib.BASE = sys.argv[1].rstrip("/")
from standlib import ISSUER, Browser, check, configure, kc, results, sessions_of  # noqa: E402

BACKCHANNEL = "/plugins/servlet/keycloak/backchannel-logout"


def on(node):
    """A browser whose session is on this node."""
    b = Browser()
    b.one("/status")
    for c in b.jar:
        if c.name == "KCNODE":
            c.value = node
    return b


def ready(node):
    """The node is up and has the plugin: its back-channel address refuses GET with 405."""
    for _ in range(200):
        try:
            code, hdrs, _, _ = on(node).one(BACKCHANNEL)
            if code == 405 and hdrs.get("X-Node") == node:
                return True
        except OSError:
            pass
        time.sleep(3)
    return False


def signed_in(node, user):
    b = on(node)
    _, url, page = b.go("/login.jsp")
    if url.startswith(ISSUER):
        b.keycloak_login(page, user)
    _, hdrs, _, _ = b.one("/rest/api/2/myself")
    check("%s signed in on %s" % (user, node), b.myself() == user and hdrs.get("X-Node") == node, (url, hdrs.get("X-Node")))
    return b


print("== Jira cluster", standlib.BASE)
for n in ("node1", "node2"):
    check("%s is up with the plugin" % n, ready(n))
if not all(results):
    sys.exit(1)

configure()
for n in ("node1", "node2"):
    for _ in range(20):
        _, url, _ = on(n).go("/login.jsp")
        if url.startswith(ISSUER):
            break
        time.sleep(1)
    check("settings work on %s: /login.jsp goes to Keycloak" % n, url.startswith(ISSUER), url)

client = kc("GET", "/clients?clientId=jira")[0]
client["frontchannelLogout"] = False
for called, holds in (("node1", "node1"), ("node1", "node2"), ("node2", "node1")):
    client.setdefault("attributes", {}).update({"backchannel.logout.url": "http://%s:8080%s" % (called, BACKCHANNEL),
                                                "backchannel.logout.session.required": "true"})
    kc("PUT", "/clients/" + client["id"], client)
    for u in ("alice", "bob"):
        kc("POST", "/users/%s/logout" % sessions_of(u)[0])
    alice, bob = signed_in(holds, "alice"), signed_in(holds, "bob")
    sessions = sessions_of("alice")[1]
    check("alice has exactly one Keycloak session", len(sessions) == 1, sessions)
    t = time.time()
    kc("DELETE", "/sessions/" + sessions[0]["id"])
    while alice.myself() and time.time() - t < 60:
        time.sleep(0.5)
    check("Keycloak's call reaches %s, alice's session on %s ends (%.1f s)" % (called, holds, time.time() - t),
          alice.myself() is None)
    check("... bob's session on %s is untouched" % holds, bob.myself() == "bob")

print("%d/%d passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
