#!/usr/bin/env python3
"""Walks through the Jira setup wizard of a fresh test container and creates test users.

    python3 setup_jira.py http://localhost:18013 /path/to/license.txt

Admin: admin / admin. Users (same names as in the test Keycloak realm):
alice - Jira user (jira-servicedesk-users), bob - portal customer only, carol - deactivated,
eve - Jira user who is denied by a claim rule in tests. dave exists only in Keycloak.
"""
import base64
import html
import http.cookiejar
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = sys.argv[1].rstrip("/")
LICENSE = open(sys.argv[2]).read().strip()

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
opener.addheaders = [("User-Agent", "kcsso-stand"), ("X-Atlassian-Token", "no-check")]


def req(path, data=None, timeout=600):
    url = path if path.startswith("http") else BASE + path
    body = urllib.parse.urlencode(data, doseq=True).encode() if isinstance(data, dict) else data
    try:
        r = opener.open(urllib.request.Request(url, data=body), timeout=timeout)
        return r.geturl(), r.read().decode("utf-8", "replace"), r.status
    except urllib.error.HTTPError as e:
        return url, e.read().decode("utf-8", "replace"), e.code


def form_fields(page, form_id=None):
    forms = re.findall(r"<form\b[^>]*>.*?</form>", page, re.S | re.I)
    if form_id:
        forms = [f for f in forms if re.search(r'id="%s"' % form_id, f)] or forms
    f = forms[0]
    action = html.unescape(re.search(r'action="([^"]*)"', f).group(1))
    fields = {}
    for inp in re.findall(r"<input\b[^>]*>", f, re.I):
        n = re.search(r'name="([^"]+)"', inp)
        if not n:
            continue
        t = (re.search(r'type="([^"]+)"', inp) or [None, "text"])[1].lower()
        v = re.search(r'value="([^"]*)"', inp)
        if t in ("checkbox", "radio") and "checked" not in inp:
            continue
        if t == "submit":
            continue
        fields[n.group(1)] = html.unescape(v.group(1)) if v else ""
    return action, fields


def wait_up():
    for _ in range(360):
        try:
            _, body, code = req("/status", timeout=10)
            if code == 200 and ("FIRST_RUN" in body or "RUNNING" in body):
                return json.loads(body)["state"]
        except Exception:
            pass
        time.sleep(5)
    sys.exit("Jira did not start")


def step(get_path, overrides, form_id=None):
    url, page, code = req(get_path)
    action, fields = form_fields(page, form_id)
    fields.update(overrides)
    if not action.startswith("http") and not action.startswith("/"):
        action = "/secure/" + action
    return req(action, fields)


state = wait_up()
print("state:", state)
if state == "FIRST_RUN":
    # with a database given from outside (Jira 10, cluster) Jira creates the tables first and shows a "starting" page
    for _ in range(120):
        url, page, _ = req("/")
        if "/secure/Setup" in url:
            break
        time.sleep(5)
    else:
        sys.exit("no setup wizard at %s: %s" % (url, re.sub(r"<[^>]+>|\s+", " ", page)[:500]))
    print("start page:", url)
    if "SetupMode" in url:
        url, page, _ = step("/secure/SetupMode!default.jspa", {"setupOption": "classic"})
        print("mode ->", url)
    if "SetupDatabase" in url:
        url, page, _ = step("/secure/SetupDatabase!default.jspa", {"databaseOption": "internal"})
        print("database ->", url)
        for _ in range(120):
            if "SetupDatabase" not in url:
                break
            time.sleep(5)
            url, page, _ = req("/secure/SetupApplicationProperties!default.jspa")
        print("database ready ->", url)
    if "SetupApplicationProperties" in url or "SetupApplicationProperties" in page:
        url, page, _ = step("/secure/SetupApplicationProperties!default.jspa",
                            {"title": "Keycloak SSO test", "mode": "private", "baseURL": BASE, "nextStep": "true"})
        print("properties ->", url)
    if "SetupLicense" in url:
        _, page, _ = req("/secure/SetupLicense!default.jspa")
        tok = re.search(r'name="atl_token"\s+value="([^"]+)"', page)
        data = {"setupLicenseKey": LICENSE}
        if tok:
            data["atl_token"] = tok.group(1)
        url, page, code = req("/secure/SetupLicense.jspa", data)
        print("license ->", url, code)
    if "SetupAdminAccount" in url or "SetupAdminAccount" in page:
        url, page, _ = step("/secure/SetupAdminAccount!default.jspa",
                            {"fullname": "Jira Admin", "email": "admin@example.test", "username": "admin",
                             "password": "admin", "confirm": "admin"})
        print("admin ->", url)
    if "SetupMailNotifications" in url or "SetupMailNotifications" in page:
        url, page, _ = step("/secure/SetupMailNotifications!default.jspa", {"noemail": "true"})
        print("mail ->", url)
    state = wait_up()
    print("state:", state)
    if state != "RUNNING":
        sys.exit("the setup wizard is not finished, last page %s: %s" % (url, re.sub(r"<[^>]+>|\s+", " ", page)[:500]))

AUTH = "Basic " + base64.b64encode(b"admin:admin").decode()


def api(method, path, body=None):
    r = urllib.request.Request(BASE + path, method=method,
                               data=None if body is None else json.dumps(body).encode(),
                               headers={"Authorization": AUTH, "Content-Type": "application/json",
                                        "X-Atlassian-Token": "no-check", "X-ExperimentalApi": "opt-in"})
    try:
        with urllib.request.urlopen(r, timeout=120) as resp:
            t = resp.read().decode()
            return resp.status, (json.loads(t) if t.strip().startswith(("{", "[")) else t)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:300]


print("myself:", api("GET", "/rest/api/2/myself")[0])
if api("GET", "/rest/api/2/user?username=bob")[0] == 200:  # the last user created below
    print("set up already")
    sys.exit()
for name, full, groups in [("alice", "Alice Agent", ["jira-servicedesk-users"]),
                           ("carol", "Carol Disabled", ["jira-servicedesk-users"]),
                           ("eve", "Eve Contractor", ["jira-servicedesk-users"])]:
    c, r = api("POST", "/rest/api/2/user", {"name": name, "password": "jira-local-pw", "emailAddress": name + "@example.test",
                                            "displayName": full})
    print("user", name, c)
    for g in groups:
        print("  group", g, api("POST", "/rest/api/2/group/user?groupname=" + g, {"name": name})[0])
# deactivate carol
print("deactivate carol", api("PUT", "/rest/api/2/user?username=carol", {"active": False})[0])
# JSM: project + customer bob
c, r = api("POST", "/rest/api/2/project", {"key": "SUP", "name": "Support", "projectTypeKey": "service_desk",
                                           "projectTemplateKey": "com.atlassian.servicedesk:basic-service-desk-project",
                                           "lead": "admin"})
print("project", c, str(r)[:200])
# bob: no application access, only a customer of the SUP portal
c, r = api("POST", "/rest/api/2/user", {"name": "bob", "password": "jira-local-pw", "emailAddress": "bob@example.test",
                                        "displayName": "Bob Customer", "applicationKeys": []})
print("user bob", c, str(r)[:150])
c, r = api("GET", "/rest/servicedeskapi/servicedesk")
print("service desks", c, str(r)[:200])
if c == 200 and r.get("values"):
    sd = r["values"][0]["id"]
    print("customer bob", api("POST", "/rest/servicedeskapi/servicedesk/%s/customer" % sd, {"usernames": ["bob"]}))
