# O-UNC-103 attack flow

Okta's advisory sums up O-UNC-103 in four stages. AOF attacks blur the lines between stages, because an agent can recon, log in and act in one run. This page takes each stage, says what Okta reported, what the logs show, and which detections in this repo cover it.

"Okta reported" lines come from the advisory. "Inferred" lines are ours.

Back to the [README](../README.md).

## Contents

- [1. Reconnaissance](#1-reconnaissance)
- [2. Initial access](#2-initial-access)
- [3. Gaining a foothold](#3-gaining-a-foothold)
- [4. Actions on objectives](#4-actions-on-objectives)
- [Putting it together: the recon-to-access chain](#putting-it-together-the-recon-to-access-chain)

```
 recon (hours to days)            access              foothold                    objectives
 ───────────────────────          ──────────          ─────────────────────       ──────────────────────────
 map IdPs / SPs / connections     stolen secret       new users                   assign accounts to apps
 self-service sign-ups            (svc password,      password / MFA resets       VPN, cloud console, CI/CD,
   mail.tm + zzz / i123 / pentest  API token,         read OAuth client secrets   O365, databases
 redirect URI tests                session token,     auth as many M2M clients    app-not-assigned failures
 grant type / scope tests          M2M secret)                                    session moves to another OS
 JWT signature tests              no MFA in policy
        │                               ▲
        └──── about 36 hours in one case ┘
```

## 1. Reconnaissance

**Okta reported.** Agents mapped the service providers, identity providers and connections for a target. Where self-service registration was on, they registered accounts to test what an authenticated user can reach ("role-based authorization testing"). The accounts used mail.tm addresses and probe-style local parts with `zzz`, `i<number>` or `pentest`. Most attacks also tested for open redirects, weak grant types and APIs that don't validate JWT signatures. In one intrusion, recon and fake account creation ran for 36 hours before first access.

**What you see.**

- Okta: a user creation event for the new account, with the email in the target list. Token grant failures with `outcome.reason` `mismatched_redirect_uri`. Scope denials (`app.oauth2.as.authorize.scope_denied`). Failed token grants for client IDs the source shouldn't know.
- Auth0: `ss` / `fs` sign-up events (often through the Authentication API directly, which skips Universal Login protections). Failed logins whose description mentions the callback URL.
- Your apps: requests carrying a JWT whose header is `{"alg":"none"...}` (inferred: the advisory says agents tested signature validation; an unsigned token is the cheapest test).

**Detections.** SPL/KQL 01, 02, 03, 16, 20, 21, 30. Sigma: `okta_ounc103_disposable_or_probe_signup`, `okta_ounc103_oauth_mismatched_redirect_uri`, `okta_ounc103_oauth_scope_denied` (correlation), `auth0_ounc103_disposable_or_probe_signup`, `web_ounc103_jwt_alg_none`. Suricata 9103001-9103003.

**Gaps.** Mapping your IdPs and connections from the outside is mostly unauthenticated discovery (well-known endpoints, metadata). It leaves little or nothing in the System Log.

## 2. Initial access

**Okta reported.** No large-scale phishing, stuffing or spraying against Okta or Auth0. The agents used secrets they already had: Active Directory passwords for service accounts, static management API tokens, session tokens for interactive users, and client secrets for M2M apps. Every intrusion that used a password had no MFA requirement in policy. Okta doesn't know how the secrets were stolen.

**What you see.**

- A service account starting an interactive session (`user.session.start`) with no `user.authentication.auth_via_mfa` in the same session.
- An API token used from a new IP or a hosting ASN. Only write calls are logged; GETs made with a token are not.
- Token grants for a client from a new network, or one IP getting client_credentials tokens for many clients.
- A session token replayed: the session continues from another device or OS (see stage 4).

**Detections.** SPL/KQL 04, 05, 06, 07, 22. Sigma: `okta_ounc103_service_account_session_no_mfa`, `okta_ounc103_reported_asn`, `auth0_ounc103_client_credentials_spray` (correlation). YARA for Okta and Auth0 secrets on disk (inferred: finds where a secret could have leaked from, not the use of it).

## 3. Gaining a foothold

**Okta reported.** New users created. Passwords and MFA factors reset on other privileged accounts. OAuth client secrets read, which only a highly privileged admin can do, so it doesn't add access but gives persistence if the original credential is rotated. In one case a management API token was used to enumerate OAuth client configurations and identity connections, then to authenticate as dozens of service clients.

**What you see.**

- User creation where the actor is an API token or a service account.
- `user.mfa.factor.reset_all`, `user.mfa.factor.deactivate` and password reset events on admins.
- `app.oauth2.client.read_client_secret`.
- `system.api_token.create`.
- Auth0: `mgmt_api_read` (a Management API GET that returned secrets) and `sapi` writes to user, password and MFA endpoints.
- Then token grants for several clients from the IP that read the secrets.

**Detections.** SPL/KQL 08, 09, 10, 11, 18, 23, 24. Sigma: `okta_ounc103_oauth_client_secret_read`, `okta_ounc103_api_token_created`, `okta_ounc103_privileged_reset`, `auth0_ounc103_management_secret_read`, `auth0_ounc103_management_user_or_mfa_change`.

**Gaps.** The enumeration itself (listing clients and connections with a token) is GET traffic, which Okta doesn't log. Query 11 catches what comes after.

## 4. Actions on objectives

**Okta reported.** Stolen API tokens used to assign accounts to target apps, then those accounts used for access. Most common: Office 365, cloud management consoles, developer and CI/CD tools, database apps, VPN apps, with specific interest in VPN apps assigned to user populations in China. Some attempts failed because the user wasn't assigned to the app. Sessions started by an agent on one operating system were completed on a different one within seconds.

**What you see.**

- `application.user_membership.add` for sensitive apps, especially by a token.
- `app.generic.unauth_app_access_attempt` in bursts from one user.
- IdP-initiated `user.authentication.sso` into many apps in a minute.
- One session ID with two values of `client.userAgent.os` within 60 seconds.

**Detections.** SPL/KQL 12, 13, 14, 15, 16. Sigma: `okta_ounc103_sensitive_app_assignment`, `okta_ounc103_unauthorized_app_access_burst` (correlation), `okta_ounc103_rapid_sso_many_apps` (correlation), `okta_ounc103_session_os_change` (correlation).

**Tuning.** Edit `iocs/lookups/ounc103_sensitive_apps.csv` (and the `SensitiveApp` regex in the queries) with your own app names. If you have VPN apps scoped to users in China, put them at the top.

## Putting it together: the recon-to-access chain

The 36-hour gap Okta saw is the best early warning in the advisory. Query 17 and the offline hunter look for it:

1. A network (ASN, or IP when there's no ASN) creates a disposable or probe-style test account.
2. Within `chain_hours` (72 by default), the same network shows a successful event by an account that is not a test account.

Okta's caveat applies: the gap won't be there in every agentic attack. A hit on step 1 alone is still worth a look, because it means an agent is mapping your tenant now.
