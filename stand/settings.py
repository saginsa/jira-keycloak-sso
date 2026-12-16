#!/usr/bin/env python3
"""The settings page: a new Keycloak address, the audit log, the client secret in a file.

    python3 settings.py http://localhost:18013

Needs docker: puts keycloak-sso.secret into the Jira home of the stand container and removes it again.
Leaves the plugin configured for the stand Keycloak in AUTO mode.
"""
import json
import subprocess
import sys
import time
import urllib.parse

import standlib

standlib.BASE = sys.argv[1].rstrip("/")
from standlib import BASE, ISSUER, Browser, check, configure, results, sign_in  # noqa: E402

ADMIN = "/plugins/servlet/keycloak/admin"
SECRET = "local-test-secret"
HOME_FILE = "/var/atlassian/application-data/jira/keycloak-sso.secret"


def container():
    port = str(urllib.parse.urlparse(BASE).port)
    out = subprocess.run(["docker", "ps", "--filter", "publish=" + port, "--format", "{{.Names}}"],
                         check=True, capture_output=True, text=True).stdout.split()
    return out[0]


def in_jira(script, stdin=""):
    subprocess.run(["docker", "exec", "-i", container(), "sh", "-c", script], input=stdin, check=True, text=True)


def refused(**kw):
    try:
        configure(**kw)
        return None
    except RuntimeError as e:
        return str(e)


def signs_in():
    b, code, url, _, _ = sign_in("/login.jsp", "alice")
    return b.myself() == "alice", (code, url)


def audit(b):
    """The newest audit records. One session for all calls: Jira 10.3 writes a record for every administrator's login."""
    code, _, body, _ = b.one("/rest/auditing/1.0/events?limit=1000", headers={"Accept": "application/json"})
    return json.loads(body).get("entities", []) if code == 200 else [{"error": code, "body": body[:200]}]


print("== Jira", BASE)
configure()

# ---------------------------------------------------------------- a new Keycloak address
for bad in ("ftp://kc.local/realms/test", "file:///etc/passwd", "kc.local/realms/test", "http://u:p@kc.local:18180/realms/test"):
    check("realm URL refused: " + bad, refused(issuer=bad) is not None)
other = ISSUER.replace("/realms/test", "/realms/master")
err = refused(issuer=other, clientSecret="")
check("another realm URL without the secret is refused: the saved secret goes nowhere new", err is not None and "secret" in err, err)
check("... and the settings are as before", signs_in()[0])
configure(issuer=ISSUER + "/", clientSecret="")
check("the same address (a slash at the end) keeps the saved secret", *signs_in())

# ---------------------------------------------------------------- audit log
mark = "Audit check %d" % time.time()
configure(buttonText=mark, clientSecret="another-" + SECRET)
auditor = Browser()
auditor.password_login("admin", "admin")
for _ in range(20):  # Jira writes the records in the background
    records = audit(auditor)
    found = [e for e in records if mark in json.dumps(e)]
    if found:
        break
    time.sleep(1)
text = json.dumps(found[0]) if found else "%d records, the newest: %s" % (len(records), json.dumps(records[:2]))
check("a change is in Jira's audit log", bool(found) and "Keycloak SSO" in json.dumps(found[0]["type"]), text)
check("... with the administrator, the field and its new value", bool(found) and '"admin"' in text.lower(), text)
check("... the secret is named as changed, without its value", "new value" in text and SECRET not in json.dumps(records), text)
check("control: with the wrong saved secret nobody signs in", not signs_in()[0])

# ---------------------------------------------------------------- the secret in a file
try:
    in_jira("umask 077; cat > %s && chown jira:jira %s" % (HOME_FILE, HOME_FILE), SECRET + "\n")
    check("the file wins over the saved secret at once, without a restart", *signs_in())
    adm = configure(clientSecret=None)
    code, url, page = adm.go(ADMIN)
    check("the settings page names the file and has no field for the secret",
          HOME_FILE in page and 'name="clientSecret"' not in page, code)
    check("... and does not show the secret", SECRET not in page)
    check("settings saved with the file in place still sign people in", *signs_in())
    in_jira(": > " + HOME_FILE)
    code, url, page = adm.go(ADMIN)
    check("an empty file: the settings page says so", 'class="error"' in page, code)
    check("... and nobody signs in", not signs_in()[0])
finally:
    in_jira("rm -f " + HOME_FILE)
code, url, page = adm.go(ADMIN)
check("after saving with the file the database has no copy of the secret",
      'name="clientSecret"' in page and 'name="clearSecret"' not in page, code)
configure()
check("the secret saved in Jira works again", *signs_in())

print("\n%d/%d passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
