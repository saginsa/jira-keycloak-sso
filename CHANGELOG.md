# Changelog

## 1.0.0

First release.

- Sign-in to Jira and the Jira Service Management customer portal through Keycloak (OpenID Connect, authorization code + PKCE).
- Modes: off, button on the login form, automatic redirect. The standard login form stays available at `/login.jsp?direct=1`.
- After sign-in the Jira session lives on its own: no background polling of Keycloak, no hidden iframes.
- Sign-out ends the Keycloak session too (optional).
- Allow and deny rules on token claims, for example `groups = contractors`.
- Emergency switch without the admin page: `-Dkeycloak.sso.disabled=true` or the file `<jira-home>/keycloak-sso.disabled`.
- Tested on Jira 8.13.27 + JSD 4.13.27, Jira 8.20.30 + JSM 4.20.30, Jira 9.4 + JSM 5.4.30.
