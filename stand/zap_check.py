#!/usr/bin/env python3
"""Fails when a ZAP report has a High or Medium alert that is not known and explained below.

    python3 zap_check.py zap-out/zap-report.json
"""
import json
import sys

JIRA = "response headers are Jira's own, the plugin sets none of them"
KNOWN = {
    "CSP: Failure to Define Directive with No Fallback": JIRA,
    "CSP: Wildcard Directive": JIRA,
    "CSP: script-src unsafe-inline": JIRA,
    "CSP: style-src unsafe-inline": JIRA,
    "Content Security Policy (CSP) Header Not Set": JIRA,
    "Missing Anti-clickjacking Header": JIRA,
    "Absence of Anti-CSRF Tokens": "the search form in Jira's page header; the plugin's form has atl_token (checked by attack.py)",
}
RISK = {"3": "High", "2": "Medium", "1": "Low", "0": "Info"}

report = json.load(open(sys.argv[1], encoding="utf-8"))
alerts = [a for s in report.get("site", []) for a in s.get("alerts", [])]
if not alerts:
    sys.exit("the report is empty: the scan did not reach the plugin")
bad = 0
for a in sorted(alerts, key=lambda a: -int(a["riskcode"])):
    name, risk = a["name"], RISK[a["riskcode"]]
    if risk == "High" or risk == "Medium" and name not in KNOWN:
        bad += 1
        print("NEW    %-6s %s" % (risk, name))
        for i in a.get("instances", [])[:5]:
            print("         %s %s  %s  %s" % (i.get("method"), i.get("uri"), i.get("param", ""), i.get("evidence", "")[:120]))
    else:
        print("known  %-6s %s%s" % (risk, name, " - " + KNOWN[name] if name in KNOWN else ""))
print("%d alerts, %d new High/Medium" % (len(alerts), bad))
sys.exit(1 if bad else 0)
