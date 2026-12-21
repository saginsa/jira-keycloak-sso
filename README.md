# Keycloak SSO for Jira and Jira Service Management

Sign in to Jira Server / Data Center and to the Jira Service Management customer portal with Keycloak
(OpenID Connect, authorization code flow with PKCE).

*Русская версия — [README.ru.md](README.ru.md).*

| Jira | Jira Service Management | Java | Tested |
|---|---|---|---|
| 8.13 | 4.13 | 8 | yes |
| 8.20 | 4.20 | 11 | yes |
| 9.4 | 5.4 | 11 / 17 | yes |
| 9.12 | 5.12 | 11 / 17 | yes |
| 10.3 | 10.3 | 17 | yes |

These are the long-term support lines. Jira 11 does not run this plugin: it moved from `javax.servlet` to
`jakarta.servlet`, which needs a separate build.

## What it does

- **Three modes**, switchable at any time:
  - **Off** — the standard Jira login form only;
  - **Button** — a "Sign in with Keycloak" button above the standard form (Jira login page, dashboard login gadget, JSM portal);
  - **Automatic redirect** — the login page goes straight to Keycloak. So do, for anonymous visitors, the dashboard and
    the issue search (`/issues/?jql=...`, which Jira otherwise shows empty instead of asking to sign in); each has a checkbox.
- **The standard form is always reachable**: add `?direct=1` to the login address
  (`/login.jsp?direct=1`, `/servicedesk/customer/user/login?direct=1`); it stays for 15 minutes.
  After a failed Keycloak sign-in the standard form is shown once, so there is no redirect loop.
- **After sign-in Jira has its own ordinary session.** The plugin does not poll Keycloak, does not use hidden
  iframes and does not log people out when a token expires: the session lives by Jira's rules
  (session timeout, optional "Remember me" cookie).
- **Back to where the user was going**: `os_destination` of the Jira login page and `destination` of the portal.
- **JSM portal**: customers without Jira application access sign in on the portal as well.
- **Logout** from Jira and from the JSM portal also ends the Keycloak session (RP-initiated logout), optional.
- **Back-channel logout**: when the Keycloak session ends (sign-out elsewhere, an administrator's sign-out), the Jira session ends too.
- **Who may sign in**: allow / deny rules on ID token claims, for example `groups = contractors`
  or `resource_access.jira.roles = jira-users`.
- REST API with Basic auth or personal access tokens is not touched.
- Users are not created: the Keycloak user name (claim `preferred_username` by default) must already exist
  in Jira (usually both come from the same LDAP / Active Directory).
- **Keycloak down**: the plugin checks that Keycloak answers before sending anyone there (3 s, the answer is kept for 30 s);
  if it does not, users get the standard login form right away and sign in with their password.
- **Links from Excel, Word, Outlook** land on the linked page: the return path travels in the OAuth state.
- **Requests not to send to Keycloak**, by request headers: link preview bots and Office applications that check
  a link before they open it in the browser get the standard Jira login page instead of a Keycloak redirect
  (see [Jira settings](#jira-settings)).
- **Emergency switch** that needs no login: JVM option `-Dkeycloak.sso.disabled=true`
  or an empty file `keycloak-sso.disabled` in the Jira home directory.

## Keycloak client

Create an OpenID Connect client:

- Client authentication: **on** (confidential), Standard flow: on, other flows: off.
- Valid redirect URIs: `https://jira.example.com/*`
- Valid post logout redirect URIs: `+` (same as redirect URIs).
- Backchannel logout URL: `https://jira.example.com/plugins/servlet/keycloak/backchannel-logout`, "Backchannel logout session required" on, "Front channel logout" off (with it on, Keycloak skips back-channel calls for sign-outs made in the browser).
- Optional: a group or role mapper if you want to use them in the sign-in rules.

## Jira settings

*Administration → System → Security → Keycloak SSO* (`/plugins/servlet/keycloak/admin`):

| Field | Example |
|---|---|
| Realm URL (issuer) | `https://sso.example.com/realms/example` |
| Client ID / secret | from the Keycloak client |
| Claim with the Jira username | `preferred_username` |

**Requests not to send to Keycloak**: one rule per line, `Header: text`; a request matches if that header contains the
text (case is ignored), `#` starts a comment. New installs and updates from 1.0.4 start with

```
User-Agent: Mattermost-Bot
User-Agent: ms-office
```

A chat bot building a link preview then shows the Jira login page instead of the Keycloak one and starts no sign-in;
an Office application checking a link hands the browser the Jira login address with the linked page in it, and the
browser goes on to Keycloak. A matching request gets exactly what Jira gives without the plugin, so the header,
which any client can set, grants nothing. A rule that matches an ordinary browser (`User-Agent: Mozilla`,
`Accept: text/html`, …) is refused, so the field cannot switch Keycloak sign-in off for people. To see which rule
let a request through, set the log level of `io.github.saginsa.jira.keycloak.LoginPageFilter` to DEBUG.

**Client secret in a file.** The settings are in the Jira database, and so is the secret if you type it on this page: every
database dump, replica and test copy carries it. To keep it out, put it into `keycloak-sso.secret` in the Jira home
(the shared home on a cluster), readable by the Jira user only:

```
install -m 600 -o jira -g jira /dev/null <jira-home>/keycloak-sso.secret    # then write the secret into it
```

or name another file with `-Dkeycloak.sso.secret.file=/path` (a mounted secret, for example). The file is read without a
restart and wins over the saved secret; save the settings once to remove the copy from the database.

**Realm URL** must be https (plain http: localhost only, or `-Dkeycloak.sso.allow.http=true` for a closed test network).
When it changes, the secret has to be typed again. Every change of the settings is in Jira's audit log.

Save with mode **Off** first and test the sign-in in a private window:
`https://jira.example.com/plugins/servlet/keycloak/login` works in any mode once the plugin is configured.
Then switch to **Button** or **Automatic redirect**.

## Data Center

Settings are stored in the database and shared by all nodes. A sign-in in progress is kept in a cookie of the
browser and may finish on any node. A portal logout waiting for the next login page to end the Keycloak session is kept on
the node for 2 minutes, so the load balancer must use sticky sessions (Jira Data Center requires them anyway).

A logout started in Keycloak ends the Jira session on whichever node holds it. Keycloak calls the back-channel address
from its own server, without the user's cookies, so the load balancer gives the call to any node; that node tells the
others through Jira's own cluster messages, which takes a few seconds.

The stand checks this on two Jira 9.12 nodes behind a load balancer (`stand/cluster.py`).

## Build

```
mvn -s build/settings.xml package          # with unit tests; JDK 17 (the bytecode targets Java 8)
mvn -s build/settings.xml spotbugs:check   # after package; explained findings are in build/spotbugs-exclude.xml
```

`build/mvn.sh` does the same and can go through a SOCKS proxy (`SOCKS=host:port build/mvn.sh`).
The jar is `target/jira-keycloak-sso-<version>.jar`; install it with *Manage apps → Upload app*. On Jira 9 and later upload is turned off by default: start Jira once with `-Dupm.plugin.upload.enabled=true` (Jira 10 also refuses apps not signed by Atlassian unless it runs with `-Datlassian.upm.signature.check.disabled=true`), or put the jar into `<jira-home>/plugins/installed-plugins` and restart.

## Test stand

`stand/` holds a docker compose file with a Keycloak test realm and Jira Service Management 8.13 / 8.20 / 9.4 / 9.12 / 10.3,
a script that walks through the Jira setup wizard (`setup_jira.py`, needs a
[timebomb test license](https://developer.atlassian.com/platform/marketplace/timebomb-licenses-for-testing-server-apps/)),
`install.sh` and the end-to-end checks `e2e.py` (modes, return paths, portal customers, refusals,
`?direct=1`, password and REST logins, logout).

```
cd stand
docker compose up -d keycloak jira813
python3 license.py > license-jsm.txt         # the 3-hour test license from Atlassian's page
python3 setup_jira.py http://localhost:18013 license-jsm.txt
./install.sh http://localhost:18013 ../target/jira-keycloak-sso-<version>.jar
python3 e2e.py http://localhost:18013
python3 search.py http://localhost:18013    # links to an issue search, opened without a sign-in
python3 returns.py http://localhost:18013   # landing pages: Office links, lost sign-ins, full addresses
python3 down.py http://localhost:18013      # Keycloak stopped: standard form
python3 headers.py http://localhost:18013   # bots and Office by request headers, refused rules
python3 settings.py http://localhost:18013  # new realm URL, audit log, the secret in a file
```

Attack checks: `attack.py` with `evil_idp.py`, a forged identity provider that hands out unsigned, wrongly
signed, foreign, expired and replayed ID tokens; plus open redirects, header injection, login CSRF, code reuse,
session fixation, XSS and the settings page. `zap.sh` runs an OWASP ZAP scan of the plugin's pages.

```
python3 evil_idp.py &
python3 attack.py http://localhost:18013
./zap.sh http://localhost:18013
python3 zap_check.py zap-out/zap-report.json # fails on a High or Medium alert that is not explained there
```

GitHub Actions runs all of this (`stand/ci.sh`, workflow *Stand*) on Jira 8.13, 8.20, 9.4, 9.12 and 10.3 and on a two-node 9.12 cluster before every release, twice a week
and on pull requests that change the plugin or the stand (ZAP is left out before a release: the pull request had it); *Run workflow* starts it by hand.

## Security

See [SECURITY.md](SECURITY.md): how to report a vulnerability and what is checked on every push and before a release.

## How a user is logged in

After the ID token is verified (signature from the realm's JWKS, issuer, audience, expiry, nonce), the plugin
calls Seraph's `authoriseUserAndEstablishSession` — the same method the login form uses after the password check.
So Jira's own rules apply (deactivated users, application access, session id change on login), and no changes to
`seraph-config.xml` or other Jira files are needed.

## License

Apache License 2.0.
