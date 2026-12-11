# Security policy

## Supported versions

Only the [latest release](https://github.com/allen0099/keycloak-event-webhook/releases/latest)
receives security fixes. Upgrade to it before reporting.

## Reporting a vulnerability

Report it privately through
[GitHub's private vulnerability reporting](https://github.com/allen0099/keycloak-event-webhook/security/advisories/new).
Do not open a public issue or pull request.

Please include:

- the plugin version, the Keycloak version, and the options you set (without the secret);
- what an attacker can do (for example, forge or replay a request a receiver accepts, read the
  secret or event data they should not see) and the steps that show it.

This is a project maintained in spare time: reports are answered on a best-effort basis. Once a
fix is released, the advisory is published with credit to the reporter, unless they ask otherwise.

## Scope

In scope: the signing, the delivery and the payload in this repository, and its documentation (for
example a README instruction that leads to an insecure setup).

Report these upstream instead:

- Keycloak itself: [keycloak/keycloak](https://github.com/keycloak/keycloak/security/policy);
- the Standard Webhooks libraries a receiver uses:
  [standard-webhooks/standard-webhooks](https://github.com/standard-webhooks/standard-webhooks).

A receiver that does not verify signatures or timestamps is a receiver problem, not a vulnerability
in this plugin.
