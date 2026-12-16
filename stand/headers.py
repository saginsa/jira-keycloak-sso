#!/usr/bin/env python3
"""Requests not sent to Keycloak: link preview bots and Office applications, by request headers.

    python3 headers.py http://localhost:18013

A matching request gets what Jira gives without the plugin; ordinary browsers still go to Keycloak;
rules that would match an ordinary browser are refused by the settings page.
"""
import sys
import urllib.parse

import standlib

standlib.BASE = sys.argv[1].rstrip("/")
from standlib import BASE, ISSUER, Browser, check, configure, results  # noqa: E402

DEFAULT = "User-Agent: Mattermost-Bot\nUser-Agent: ms-office"
BOT = "Mattermost-Bot/1.1"
OFFICE = ("Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; Win64; x64; Trident/7.0; .NET4.0C; .NET4.0E; "
          ".NET CLR 2.0.50727; .NET CLR 3.0.30729; .NET CLR 3.5.30729; ms-office)")
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
PAGE = "/secure/ViewProfile.jspa"


def touched_keycloak(b):
    return any(u.startswith(ISSUER) or "/plugins/servlet/keycloak/login" in u for _, u in b.trail)


def refused(rules):
    try:
        configure(noRedirectRules=rules)
        return None
    except RuntimeError as e:
        return str(e)


print("== Jira", BASE)
configure(noRedirectRules=DEFAULT)

b = Browser(BOT)
code, url, page = b.go(PAGE)
check("Mattermost bot: standard Jira login page, never Keycloak", code == 200 and 'name="os_username"' in page
      and not touched_keycloak(b), b.trail)
check("... no sign-in started for it (no session cookie from the plugin)",
      not any("/plugins/servlet/keycloak" in u for _, u in b.trail), b.trail)

b = Browser(OFFICE)
code, url, page = b.go(PAGE)
check("Office link check: standard login page, never Keycloak", code == 200 and not touched_keycloak(b), b.trail)
check("... and the address it hands to the browser keeps the linked page", "ViewProfile" in urllib.parse.unquote(url), url)
browser = Browser(CHROME)
code, url2, page2 = browser.go(url)
check("the browser opening that address goes to Keycloak", url2.startswith(ISSUER), (code, url2))
code, url2, page2 = browser.keycloak_login(page2, "alice")
check("... and after sign-in lands on the linked page, signed in", PAGE in url2 and browser.myself() == "alice", (code, url2))

for name, ua in (("Chrome", CHROME), ("stand client", "kcsso-e2e")):
    b = Browser(ua)
    code, url, page = b.go(PAGE)
    check("%s: still sent to Keycloak" % name, url.startswith(ISSUER), b.trail)

b = Browser(BOT)
code, url, page = b.go("/plugins/servlet/keycloak/login?return=" + urllib.parse.quote(PAGE))
check("bot on the sign-in button address: standard form, return path kept",
      code == 200 and 'name="os_username"' in page and not url.startswith(ISSUER) and "ViewProfile" in urllib.parse.unquote(url), b.trail)

b = Browser(BOT)
code, url, page = b.go("/servicedesk/customer/user/login")
check("bot on the portal login: no Keycloak", not touched_keycloak(b), b.trail)

b = Browser(BOT)
code, url, page = b.go("/secure/Dashboard.jspa")
check("bot on the dashboard: no Keycloak", not touched_keycloak(b), b.trail)

configure(noRedirectRules="user-agent: MATTERMOST\nX-Link-Preview: yes")
code, url, page = Browser(BOT).go(PAGE)
check("header name and text compared without case", not url.startswith(ISSUER), url)
b = Browser(CHROME)
code, url, page = b.go(PAGE, headers={"X-Link-Preview": "yes"})
check("any header can be used (X-Link-Preview: yes)", not touched_keycloak(b), b.trail)
code, url, page = Browser(CHROME).go(PAGE)
check("... the same browser without that header goes to Keycloak", url.startswith(ISSUER), url)

configure(noRedirectRules="")
b = Browser(BOT)
code, url, page = b.go(PAGE)
check("no rules: the bot goes to Keycloak like everybody (1.0.4 behaviour)", url.startswith(ISSUER), b.trail)

for rules in ("User-Agent: Mozilla", "User-Agent: Chrome", "User-Agent: Safari", "Accept: text/html",
              "Accept-Language: ru", "Sec-Fetch-Mode: navigate", "User-Agent: Mattermost-Bot\nUser-Agent: Windows"):
    err = refused(rules)
    check("rule matching ordinary browsers refused: %r" % rules.splitlines()[-1], err is not None and "browser" in err.lower()
          or err is not None and "брауз" in err, err)
for rules in ("Mattermost-Bot", "User-Agent:", ": Mattermost", "User Agent: Mattermost"):
    err = refused(rules)
    check("malformed rule refused: %r" % rules, err is not None, err)
code, url, page = Browser(BOT).go(PAGE)
check("after refused saves the last good rules stay (empty: bot to Keycloak)", url.startswith(ISSUER), url)

configure(noRedirectRules="# comment\n\nUser-Agent: Mattermost-Bot")
code, url, page = Browser(BOT).go(PAGE)
check("comments and empty lines are ignored", not url.startswith(ISSUER), url)

configure(noRedirectRules=DEFAULT)
print("\n%d/%d passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
