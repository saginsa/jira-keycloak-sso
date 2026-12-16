# Security

This plugin signs people in to Jira, so security reports are welcome and taken seriously.

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability** on this repository
(private vulnerability reporting is on). Do not open a public issue for it.

Say which version and Jira version you use and how to reproduce. You will get an answer within a few days.

## Supported versions

Only the latest release gets fixes.

## What is checked

- Every push: CodeQL (security-extended queries) on the Java, JavaScript and workflow code; Dependabot watches the
  bundled library (nimbus-jose-jwt) and the GitHub Actions used.
- Before a release and weekly, in GitHub Actions (nothing is released if it fails): `stand/e2e.py` (normal use) and
  `stand/attack.py` (attacks) on the docker stand with Jira 8.13, 8.20 and 9.4. `attack.py` uses `stand/evil_idp.py`, a forged identity provider, to check that unsigned, wrongly
  signed, foreign, expired or replayed ID tokens sign nobody in; it also tries open redirects through the return
  address, header injection, login CSRF with someone else's callback, code reuse, session fixation, XSS on the error
  page and access to the settings page without the right permission or XSRF token.
- In the same run: OWASP ZAP scan of the plugin's pages (`stand/zap.sh`); a High or Medium alert that is not explained
  in `stand/zap_check.py` fails it.
