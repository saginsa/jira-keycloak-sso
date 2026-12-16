#!/usr/bin/env python3
"""Prints the "Jira Service Desk Data Center" test license (3 hours from the start of Jira) from Atlassian's public page.

    python3 license.py > license-jsm.txt
"""
import html
import re
import sys
import time
import urllib.request

PAGE = "https://developer.atlassian.com/platform/marketplace/timebomb-licenses-for-testing-server-apps/"

text, error = "", None
for attempt in range(5):
    try:
        req = urllib.request.Request(PAGE, headers={"User-Agent": "Mozilla/5.0 (jira-keycloak-sso test stand)"})
        text = html.unescape(urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "replace"))
        break
    except OSError as e:
        error = e
        time.sleep(10 * (attempt + 1))
else:
    sys.exit("license page not reachable: %s" % error)

text = text.replace("\\n", "\n")  # the page keeps its markdown inside a JSON string
m = re.search(r"Jira Service (?:Desk|Management) Data Center license, expires in 3 hours.*?(AAA[A-Za-z0-9+/=\s]{200,}?X02[a-z0-9]+)", text, re.S)
if not m:
    sys.exit("the license page has changed: no Jira Service Desk Data Center license found on " + PAGE)
print("".join(m.group(1).split()))
