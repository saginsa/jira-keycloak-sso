# Security

This plugin signs people in to Jira, so security reports are welcome and taken seriously.

## Reporting a vulnerability

Please report privately through GitHub: [Report a vulnerability](https://github.com/saginsa/jira-keycloak-sso/security/advisories/new)
(private vulnerability reporting is on). Do not open a public issue for it.

Say which version and Jira version you use and how to reproduce. You will get an answer within a few days.

## Supported versions

Only the latest release gets fixes.

## Is this jar really built here?

From version 1.0.9 each release carries a signed statement that the jar was built by this repository's workflow from
the tagged commit, and a CycloneDX list of the libraries inside (`*.cdx.json`):

```
gh attestation verify jira-keycloak-sso-<version>.jar --repo saginsa/jira-keycloak-sso
```

## The client secret

It is never sent back to the browser, never logged, and is saved in the Jira database in plain text: Jira 8 gives apps no
storage for secrets, and a key kept next to the data would protect nothing. Keep it in a file on the server instead, see
"Client secret in a file" in the README.

## What is checked

- Every push: unit tests of what decides who gets in and where they land (ID and logout tokens, return addresses,
  sign-in rules); SpotBugs with Find Security Bugs; ShellCheck, Ruff, actionlint and zizmor on the scripts and
  workflows. GitHub Actions and the linters are pinned by hash. OpenSSF Scorecard checks the repository itself weekly.
- Every push: CodeQL (security-extended queries) on the Java, JavaScript and workflow code; Dependabot watches the
  bundled library (nimbus-jose-jwt) and the GitHub Actions used.
- On pull requests that change the plugin, before a release (nothing is released if it fails) and twice a week, in GitHub Actions: `stand/e2e.py` (normal use) and
  `stand/attack.py` (attacks) on the docker stand with Jira 8.13, 8.20, 9.4, 9.12 and 10.3
  (`e2e.py` and `cluster.py` also on a two-node cluster). `attack.py` uses `stand/evil_idp.py`, a forged identity provider, to check that unsigned, wrongly
  signed, foreign, expired or replayed ID tokens sign nobody in; it also tries open redirects through the return
  address, header injection, login CSRF with someone else's callback, code reuse, session fixation, XSS on the error
  page and access to the settings page without the right permission or XSRF token.
- In the same runs except the one before a release: OWASP ZAP scan of the plugin's pages (`stand/zap.sh`); a High or Medium alert that is not explained
  in `stand/zap_check.py` fails it.
