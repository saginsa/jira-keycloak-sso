#!/usr/bin/env python3
"""End-to-end checks of the plugin on a stand Jira (see docker-compose.yml, setup_jira.py).

    python3 e2e.py http://localhost:18013

Acts like a browser: cookies, redirects one by one, the Keycloak login form. Prints PASS/FAIL per check.
Attack checks are in attack.py.
"""
import base64
import copy
import json
import sys
import urllib.parse
import urllib.request

import standlib

standlib.BASE = sys.argv[1].rstrip("/")
from standlib import BASE, ISSUER, Browser, check, configure, results, sign_in  # noqa: E402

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

# 8c. Portal logout as the portal really does it: an XHR, then the portal opens its login page with logout=true
b, code, url, page, kc = sign_in("/servicedesk/customer/portal/1", "bob")
xsrf = next((c.value for c in b.jar if c.name == "atlassian.xsrf.token"), "")
code, hdrs, body, _ = b.one("/servicedesk/customer/user/logout?atl_token=" + urllib.parse.quote(xsrf) + "&_=1797225721258",
                            headers={"X-Requested-With": "XMLHttpRequest", "Accept": "application/json"})
check("XHR portal logout: answered in place (no redirect for the script)", code < 300, code)
check("... bob logged out of Jira", b.myself() is None)
code, url, page = b.go("/servicedesk/customer/portal/1/user/login?destination=portal%2F1&logout=true")
check("... the login page the portal opens next goes through Keycloak end-session",
      any(u.startswith(ISSUER + "/protocol/openid-connect/logout") for _, u in b.trail), b.trail)
check("... and stays logged out: portal login page, not signed back in",
      b.myself() is None and "/user/login" in url and not url.startswith(ISSUER), (code, url, b.trail))
code, url, page = b.go("/plugins/servlet/keycloak/login")
check("... Keycloak asks for the password again", url.startswith(ISSUER) and "kc-form-login" in page, url)
code, url, page = b.go("/servicedesk/customer/portal/1/user/login?destination=portal%2F1&logout=true")
check("... the logout is used once: a later login page is the usual redirect", url.startswith(ISSUER), b.trail)
forged = copy.copy(next(x for x in b.jar if x.name == "JSESSIONID"))
forged.name, forged.value = "kcsso_logout", "forged-key"
c = Browser()
c.jar.set_cookie(forged)
code, url, page = c.go("/login.jsp")
check("a forged logout cookie does nothing (usual redirect, no end-session)",
      url.startswith(ISSUER) and not any("/openid-connect/logout" in u for _, u in c.trail), c.trail)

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
