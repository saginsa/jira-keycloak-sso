# Changelog

## 1.0.11

- **Many tabs at once.** A browser without a Jira session that opened several tabs at the same moment (restored them in
  the morning) signed in one of them, the others showed "HTTP 400" of the sign-in page. Each tab got a Jira session of its
  own and the browser kept only the last one, together with the sign-in stored in it. A sign-in in progress now has its
  own short-lived cookie (HttpOnly, only for the plugin's addresses) and needs no session. On Data Center it no longer
  depends on sticky sessions either.
- **Links to attachments with Cyrillic and other non-Latin names.** After the sign-in the browser got a redirect without an
  address and showed an empty page; the same happened to searches with spaces or quotes in the address.
- Two tabs that finish signing in one after another share one Jira session instead of replacing each other's.
- The plugin's cookies have `SameSite=Lax`.
- No more "Keycloak answers again" in the log after every start of the plugin.

## 1.0.10

The settings page was compared with Atlassian's
[security requirements for Data Center apps](https://developer.atlassian.com/platform/marketplace/security-requirements-dc/).

- **The client secret can live in a file on the server** instead of the Jira database, where every dump, replica and test
  copy carries it: `keycloak-sso.secret` in the Jira home or the file named by `-Dkeycloak.sso.secret.file`. It works at once,
  without a restart; the next save of the settings removes the copy from the database. Without the file nothing changes.
- **Changes of the settings are in Jira's audit log**: who, when, which fields, old and new values. The secret is only named
  as changed.
- **A new realm URL needs the client secret typed again**, so the saved one is not sent to another server, and must be https.
  Plain http is accepted for localhost or with `-Dkeycloak.sso.allow.http=true`. An address saved earlier keeps working.
- Jira 10 itself now also refuses saving the settings to everybody but system administrators.

## 1.0.9

- **Jira 10.3.** The plugin did not work there: Jira 10 lets anonymous visitors only into the servlets and filters that
  say so, and the sign-in answered 401. They say so now. The sign-in button fits the new login form. Jira 9.12 needed
  no changes.
- **Data Center: a logout started in Keycloak ends the Jira session on any node.** Keycloak's call reaches one node of
  the cluster, often not the one that holds the session, and then the Jira session stayed open. The node now passes the
  logout on to the others. Jira with one node works as before.
- The stand checks run on five long-term support lines: 8.13, 8.20, 9.4, 9.12 and 10.3, and on a
  cluster of two 9.12 nodes behind a load balancer.
- The build now runs unit tests, SpotBugs with Find Security Bugs and linters;
  a release carries a signed build statement and the list of bundled libraries (see SECURITY.md).

## 1.0.8

- **Back-channel logout ends the Jira session at any time, not only right after the sign-in.** The plugin kept weak
  references to the sessions, but Jira gives a plugin a short-lived wrapper of the session, so the next garbage
  collection lost them: a sign-out in Keycloak or an administrator's "Sign out" then left the Jira session open
  (since 1.0.3). Sessions are now kept until they end. The stand check runs a garbage collection before each logout.

## 1.0.7

- **Links to an issue search sign the visitor in.** Jira opens `/issues/?jql=...` to anonymous visitors and shows
  "no issues were found", so a link from a mail or a report looked broken until the user noticed the "Log in" link.
  In the automatic mode such a visitor now goes to Keycloak and comes back to the same search. Bots and Office
  applications from "Requests not to send to Keycloak", background requests, "remember me", Basic auth and tokens are
  not affected. New checkbox on the settings page, on by default; after an update it takes the value of the same
  checkbox for the dashboard, so a Jira open to anonymous visitors stays open.

## 1.0.6

- **Logging out of the JSM portal logs out.** The portal logs out with a background request (XHR) and then opens its
  login page; the plugin left XHR logouts alone, so the Keycloak session stayed and that login page signed the user
  straight back in (on the first day of 1.0.4 on a large Jira: 9 of 9 portal logouts, among them a shared account).
  Now an XHR logout leaves a random key in a 2-minute cookie, the ID token waits on the server, and the next login
  page ends the Keycloak session with it and shows the login form once, as after a Jira logout. The key works once;
  an unknown or forged one does nothing. On Data Center the login page must land on the same node (sticky sessions);
  otherwise the logout stays Jira-only, as before.

## 1.0.5

- **Requests not to send to Keycloak**, a new field of the settings page: one rule per line, `Header: text`.
  A matching request gets the standard Jira login page, as without the plugin. Filled in with
  `User-Agent: Mattermost-Bot` and `User-Agent: ms-office`, also on update: on the first day of 1.0.4 on a large
  Jira about 60 % of the redirects to Keycloak came from a chat bot building link previews and from Office checking
  links before opening them. The preview no longer shows the Keycloak login page, and a link from Excel or Word opens
  in the browser without a second round through Keycloak. The settings page refuses a rule that also matches an
  ordinary browser. A matching request is written to the log at DEBUG level.

## 1.0.4

- **Keycloak down: the standard login form, at once.** Before sending anyone to Keycloak the plugin checks that it
  answers (3-second timeout, the answer is kept for 30 seconds). If it does not, the login page shows the standard
  form, and the sign-in button leads to it too, instead of an error page of the proxy in front of Keycloak.
  Sign-in through Keycloak comes back by itself when Keycloak answers again. Both changes are written to the Jira log.
- **Links from Excel, Word and Outlook open the linked page**, not the dashboard. An Office application follows the
  link itself, without the browser's cookies, and hands the Keycloak address to the browser; the sign-in it started
  is not in the browser's session. The return path now travels in the OAuth state, so the browser lands on the page.
- **No "the sign-in took too long" error** when the Keycloak login page stayed open long or several tabs signed in at
  once: the plugin starts the sign-in once more by itself (with a live Keycloak session the user notices nothing).
  A sign-in in progress is kept for 60 minutes (was 15), up to 30 at a time per session (was 10).
- A full address of this Jira in `os_destination` / `destination` leads to that page (it used to become
  `/https://jira.example.com/...`, a 404). A foreign full address, a REST address and the bare `/plugins/servlet`
  address left over from other SSO plugins lead to the start page.
- nimbus-jose-jwt 9.37.4 → 10.11.1 (still Java 7 bytecode, so Jira 8.13 on Java 8 is fine). 9.38–10.0.1 lack the
  CVE-2025-53864 fix that 9.37.4 had as a backport; the stand now sends a back-channel logout token nested 50 000 levels deep.

## 1.0.3

- Back-channel logout: when a Keycloak session ends (sign-out in another application or in the account console,
  an administrator's "Sign out"), Keycloak notifies Jira and the Jira session opened with it ends too.
  Set "Backchannel logout URL" of the client to `<Jira base URL>/plugins/servlet/keycloak/backchannel-logout`
  (shown on the plugin's settings page) and turn "Front channel logout" off. Sessions that expire in Keycloak on their own do not end the Jira session.
- A plugin update no longer breaks sign-ins already started in users' sessions (HTTP 500 until the session ended):
  the session now holds only plain strings, not plugin classes.

## 1.0.2

- nimbus-jose-jwt 9.37.4: fixes CVE-2025-53864 (denial of service through a deeply nested JSON in a token).
- Text from requests and tokens is cleaned of line breaks before it goes to the Jira log (no forged log lines).

## 1.0.1

- The sign-in button now looks like a native Jira button: a plain AUI button in its own row under "Log In" on the login page
  and the dashboard login gadget, next to the submit button on the JSM portal. The "or with a username and password" caption is gone.
- The dashboard login gadget grows to fit the button instead of cutting it off.

## 1.0.0

First release.

- Sign-in to Jira and the Jira Service Management customer portal through Keycloak (OpenID Connect, authorization code + PKCE).
- Modes: off, button on the login form, automatic redirect. The standard login form stays available at `/login.jsp?direct=1`.
- After sign-in the Jira session lives on its own: no background polling of Keycloak, no hidden iframes.
- Sign-out ends the Keycloak session too (optional).
- Allow and deny rules on token claims, for example `groups = contractors`.
- Emergency switch without the admin page: `-Dkeycloak.sso.disabled=true` or the file `<jira-home>/keycloak-sso.disabled`.
- Tested on Jira 8.13.27 + JSD 4.13.27, Jira 8.20.30 + JSM 4.20.30, Jira 9.4 + JSM 5.4.30.
