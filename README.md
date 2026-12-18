# O-UNC-103 Detection Pack

Visibility: public

Hunt and detection content for O-UNC-103, the cluster Okta Threat Intelligence described on December 17, 2026. O-UNC-103 uses agentic offensive frameworks (AOFs), including ARTEX, against Okta and Auth0 tenants. Its targets are US semiconductor firms, their suppliers, federal regulators, think tanks, telecoms and US and UK media.

The attacks are identity attacks. The agents log in with credentials that were already stolen: service account passwords, static API tokens, session tokens and M2M client secrets. They then read more secrets, create users, reset MFA on admins and assign accounts to VPN, cloud and CI/CD apps. So almost everything here runs on the Okta System Log and Auth0 tenant logs. A small part runs on web, DNS and file data.

Inside: Sigma rules, Splunk (SPL) and Microsoft Sentinel (KQL) queries for Okta and Auth0, an offline hunter for exported logs, YARA for leaked identity secrets on disk, Suricata for unsigned JWT probing, an IOC list in the [velociraptor-detection-stack](https://github.com/pjcampbe11/velociraptor-detection-stack) format, and an ATT&CK Navigator layer.

> Status as of 2026-12-18. Okta says the activity is ongoing. The advisory's IP indicators went only to Okta customers' security contacts, so this repo has none. It has the two hosting ASNs Okta named, the mail.tm disposable mail service and the probe-style sign-up patterns. Most of the value is in the behavior rules. Everything marked **inferred** is our reading of the advisory, not something Okta stated. Everything marked **VERIFY** is a field name we could not confirm from vendor docs.

## Contents

- [About O-UNC-103](#about-o-unc-103)
  - [At a glance](#at-a-glance)
  - [Timeline](#timeline)
  - [How the attacks work](#how-the-attacks-work)
  - [What you can see, and where](#what-you-can-see-and-where)
- [If you only run three queries](#if-you-only-run-three-queries)
- [Repo layout](#repo-layout)
- [Query index](#query-index)
- [Sigma rules](#sigma-rules)
- [Detection coverage](#detection-coverage)
- [Telemetry you need](#telemetry-you-need)
- [Offline hunt over exported logs](#offline-hunt-over-exported-logs)
- [Network and file rules](#network-and-file-rules)
- [Using it with velociraptor-detection-stack](#using-it-with-velociraptor-detection-stack)
- [Testing and tuning notes](#testing-and-tuning-notes)
- [What we could not verify](#what-we-could-not-verify)
- [Related repos](#related-repos)
- [Sources](#sources)
- [License](#license)

Deeper docs:

- [Attack flow, stage by stage, with the detections for each](docs/attack-flow.md)
- [Telemetry and field maps: Okta, Auth0, Splunk, Sentinel](docs/telemetry.md)
- [Response and hardening](docs/response.md)
- [Network rules: Suricata, SIDs, mail.tm DNS/SNI](docs/network.md)
- [Running it in velociraptor-detection-stack](docs/velociraptor-pack.md)

## About O-UNC-103

O-UNC-103 is Okta's name for a cluster of AOF-driven intrusions. Okta assesses it is likely aligned with the interests of the People's Republic of China. That assessment rests mostly on the targeting: AI processors, semiconductors, the US regulators who control their export, and the media who report on them. Okta notes some overlap in TTPs and infrastructure with CrowdStrike's reporting on VAPOR PANDA and with IP addresses published by Wiz, but clusters O-UNC-103 on its own visibility and does not attribute it to any named group. This repo doesn't either.

### At a glance

| Item | Detail |
| --- | --- |
| Name | O-UNC-103 (Okta Threat Intelligence, uncategorized cluster) |
| Tooling | Agentic offensive frameworks, including ARTEX |
| Assessment | Likely PRC-aligned, based on targeting. No attribution to a named group |
| Targets | Semiconductor designers and foundries, hardware and datacenter software suppliers, rare earth suppliers, AI and quantum investment vehicles, US federal regulators, US think tanks and political groups, telecoms, professional services, research institutions, US and UK media |
| Initial access | Previously stolen secrets: service account AD passwords, static (SSWS) management API tokens, interactive session tokens, M2M client secrets. No phishing, stuffing or spraying of Okta/Auth0 seen |
| Common factor | MFA was not required in policy wherever a password gave access |
| Infrastructure named | CTG Server Limited (AS152194), Hostinger Operations UAB (AS47583). Specific IPs went to Okta customers only |
| Recon traits | Self-service sign-ups with mail.tm addresses and probe-style names (`zzz`, `i<number>`, `pentest`); OAuth redirect, grant and JWT signature testing |
| Still active | Yes, as of December 2026 |

### Timeline

Only what the advisory states. The advisory includes a campaign timeline figure showing industries targeted in sequence; its dates are not in the text, so they aren't reproduced here.

| When | What |
| --- | --- |
| Before Dec 2026 | Okta observes O-UNC-103 attacks across the target sectors |
| One intrusion | Reconnaissance and fake account creation ran for about 36 hours before first access |
| 2026-12-17 | Okta Threat Intelligence publishes "State-aligned ARTEX operator targets chipmakers and newsmakers" |
| 2026-12-18 | This repo |

### How the attacks work

Okta summarizes four stages. The detail and the matching rules are in [docs/attack-flow.md](docs/attack-flow.md).

1. **Reconnaissance.** The agent maps the target's identity providers, service providers and connections. Where self-service registration is on, it signs up test accounts, often with mail.tm addresses and probe-style local parts, and uses them to test what an authenticated user can reach. It tests for open redirects (callback URLs not allow-listed), weak grant types and APIs that don't check JWT signatures. In one case this went on for 36 hours before first access.
2. **Initial access.** Stolen secrets, not guessed ones. Service account passwords, static API tokens, session tokens and M2M client secrets. MFA was not required in any intrusion that used a password.
3. **Foothold.** New users. Password and MFA resets on other privileged accounts. Reading OAuth client secrets, which gives persistence if the original credential is rotated. In one case an API token was used to list OAuth clients and identity connections, then to authenticate as dozens of service clients.
4. **Actions on objectives.** API tokens used to assign accounts to Office 365, cloud consoles, developer and CI/CD tools, database apps and VPN apps, with specific interest in VPN apps for user populations in China. Failed access to unassigned apps. Sessions started on one operating system and continued on another a few seconds later.

### What you can see, and where

| What happens | Where it shows up | Covered by |
| --- | --- | --- |
| Test account sign-up with a disposable or probe-style address | Okta `user.lifecycle.create` (VERIFY), Auth0 `ss` / `fs` | Sigma, SPL/KQL 01 and 20 |
| Redirect URI tampering | Okta `app.oauth2.token.grant` FAILURE `mismatched_redirect_uri`; Auth0 callback-mismatch failures | Sigma, SPL/KQL 02, 03, 21 |
| Grant and scope probing across clients | Okta `app.oauth2.as.authorize.scope_denied`, token grant failures | Sigma correlation, SPL/KQL 03 |
| Unsigned JWT testing against your apps (inferred) | Web server logs, wire | Sigma, SPL/KQL 30, Suricata |
| Service account interactive sign-in without MFA | Okta `user.session.start` with no `user.authentication.auth_via_mfa` in the session | Sigma, SPL/KQL 04 |
| API token used from a new IP, or from a named ASN | Okta write events with an API token ID; `securityContext.asNumber` | SPL/KQL 05, 06, Sigma |
| Client credentials spraying | Okta token grants, Auth0 `seccft` / `feccft` | SPL/KQL 07, 22, Sigma correlation |
| Users created by an API token | Okta lifecycle events with a token in the transaction | SPL/KQL 08 |
| Password / MFA resets on admins | Okta `user.mfa.factor.reset_all`, `user.mfa.factor.deactivate`, password reset events; Auth0 `sapi` | Sigma, SPL/KQL 09, 24 |
| Client secret reads | Okta `app.oauth2.client.read_client_secret`; Auth0 `mgmt_api_read` | Sigma, SPL/KQL 10, 11, 23 |
| New API tokens | Okta `system.api_token.create` | Sigma, SPL/KQL 18 |
| Accounts added to sensitive apps | Okta `application.user_membership.add` | Sigma, SPL/KQL 12, 16 |
| App-not-assigned failures at machine speed | Okta `app.generic.unauth_app_access_attempt` | Sigma correlation, SPL/KQL 13 |
| SSO into many apps in a minute | Okta `user.authentication.sso` (IdP-initiated) | Sigma correlation, SPL/KQL 14 |
| One session, two operating systems, seconds apart | Okta `client.userAgent.os` per session ID | Sigma correlation, SPL/KQL 15 |
| Recon followed by access from the same network | All of the above, joined by ASN or IP | SPL/KQL 17, offline hunter |
| mail.tm lookups from your own hosts | Sysmon EID 22, DNS logs, wire | Sigma, Suricata via the stack |
| Okta or Auth0 secrets left in files (inferred) | Disk | YARA |

## If you only run three queries

1. **[17_okta_recon_to_access_chain](queries/kql/17_okta_recon_to_access_chain.kql)** ([SPL](queries/spl/17_okta_recon_to_access_chain.spl)). A network that made a disposable or probe-style test account, then shows successful activity by a real account. This is the 36-hour early warning the advisory describes.
2. **[11_okta_secret_read_then_client_auth](queries/kql/11_okta_secret_read_then_client_auth.kql)** ([SPL](queries/spl/11_okta_secret_read_then_client_auth.spl)). A client secret read or a new API token, then token grants for several OAuth clients from the same IP. That's the "authenticated as dozens of service clients" pattern.
3. **[04_okta_service_account_session_no_mfa](queries/kql/04_okta_service_account_session_no_mfa.kql)** ([SPL](queries/spl/04_okta_service_account_session_no_mfa.spl)). Interactive sign-in by a service-style account with no MFA in the session. Okta says every password-based intrusion had no MFA requirement.

If you have Auth0, add [23_auth0_secret_read_then_m2m](queries/kql/23_auth0_secret_read_then_m2m.kql) ([SPL](queries/spl/23_auth0_secret_read_then_m2m.spl)).

## Repo layout

```
iocs/iocs.csv                    IOC list in the stack's format (domain, ASN, email patterns)
iocs/lookups/                    disposable domains, ASNs, sensitive app names, admin watchlist
rules/sigma/                     18 Sigma rules (Okta, Auth0, webserver, Windows DNS), flat folder
rules/yara/                      Okta SSWS tokens and Auth0 client secrets left in files
rules/suricata/                  unsigned JWT (alg none) in URI, Authorization header, cookie
queries/spl/                     25 Splunk searches
queries/kql/                     25 Microsoft Sentinel queries, same names as the SPL
pipelines/splunk_okta_auth0.yml  pySigma pipeline: Sigma Okta/Auth0 fields to Splunk TA fields
tools/ounc103_hunt.py            offline hunter for exported Okta / Auth0 JSON (stdlib only)
scripts/                         query validator, docs link checker, mail.tm domain updater
mitre/                           ATT&CK Navigator layer
tests/                           pytest suite and synthetic Okta / Auth0 fixtures
docs/                            attack flow, telemetry, response, network, stack pack
```

## Query index

"Detection" means it's reasonable to schedule after tuning. "Hunt" means run it by hand and read the results. Every SPL file has a KQL file with the same name.

**Okta**

| # | What it finds | Stage | Type | SPL | KQL |
| --- | --- | --- | --- | --- | --- |
| 00 | Every Okta event from the last 7 days, sorted into the four stages per source IP | All | Hunt | [spl](queries/spl/00_okta_triage_by_source_ip.spl) | [kql](queries/kql/00_okta_triage_by_source_ip.kql) |
| 01 | New users with a mail.tm address or a probe-style local part | Recon | Detection | [spl](queries/spl/01_okta_disposable_or_probe_signup.spl) | [kql](queries/kql/01_okta_disposable_or_probe_signup.kql) |
| 02 | Token grants refused for a mismatched redirect URI, per source IP | Recon | Detection | [spl](queries/spl/02_okta_oauth_mismatched_redirect_uri.spl) | [kql](queries/kql/02_okta_oauth_mismatched_redirect_uri.kql) |
| 03 | Failed grants, scope denials and redirect mismatches per IP in 10-minute bins | Recon | Detection | [spl](queries/spl/03_okta_oauth_probe_burst.spl) | [kql](queries/kql/03_okta_oauth_probe_burst.kql) |
| 04 | Service-style account signs in interactively with no MFA in the session | Access | Detection | [spl](queries/spl/04_okta_service_account_session_no_mfa.spl) | [kql](queries/kql/04_okta_service_account_session_no_mfa.kql) |
| 05 | API token used from an IP it hasn't used in 30 days | Access | Detection | [spl](queries/spl/05_okta_api_token_new_source.spl) | [kql](queries/kql/05_okta_api_token_new_source.kql) |
| 06 | Anything from AS152194 or AS47583 | Any | Hunt | [spl](queries/spl/06_okta_reported_asn_activity.spl) | [kql](queries/kql/06_okta_reported_asn_activity.kql) |
| 07 | One IP getting client_credentials tokens for 5+ clients in 10 minutes | Access | Detection | [spl](queries/spl/07_okta_client_credentials_many_clients.spl) | [kql](queries/kql/07_okta_client_credentials_many_clients.kql) |
| 08 | Users created by an API token | Foothold | Detection | [spl](queries/spl/08_okta_user_created_by_api_token.spl) | [kql](queries/kql/08_okta_user_created_by_api_token.kql) |
| 09 | Password or MFA resets on watchlisted admins, or done with an API token | Foothold | Detection | [spl](queries/spl/09_okta_privileged_reset.spl) | [kql](queries/kql/09_okta_privileged_reset.kql) |
| 10 | OAuth client secret reads, who and from where | Foothold | Detection | [spl](queries/spl/10_okta_client_secret_read.spl) | [kql](queries/kql/10_okta_client_secret_read.kql) |
| 11 | Secret read or new token, then grants for 3+ clients from the same IP in 24 hours | Foothold | Detection | [spl](queries/spl/11_okta_secret_read_then_client_auth.spl) | [kql](queries/kql/11_okta_secret_read_then_client_auth.kql) |
| 12 | Users added to VPN, cloud console, source/CI or data apps | Objectives | Detection | [spl](queries/spl/12_okta_sensitive_app_assignment.spl) | [kql](queries/kql/12_okta_sensitive_app_assignment.kql) |
| 13 | One user trying 10+ unassigned apps in a minute | Objectives | Detection | [spl](queries/spl/13_okta_unauth_app_access_burst.spl) | [kql](queries/kql/13_okta_unauth_app_access_burst.kql) |
| 14 | One user completing IdP-initiated SSO into 10+ apps in a minute | Objectives | Detection | [spl](queries/spl/14_okta_rapid_sso_many_apps.spl) | [kql](queries/kql/14_okta_rapid_sso_many_apps.kql) |
| 15 | One session seen with two operating systems within 60 seconds | Objectives | Detection | [spl](queries/spl/15_okta_session_os_change.spl) | [kql](queries/kql/15_okta_session_os_change.kql) |
| 16 | Accounts created in the last 7 days that try a VPN-type app | Objectives | Hunt | [spl](queries/spl/16_okta_vpn_app_interest.spl) | [kql](queries/kql/16_okta_vpn_app_interest.kql) |
| 17 | Test account from a network, then successful real-account activity from it | Recon to access | Detection | [spl](queries/spl/17_okta_recon_to_access_chain.spl) | [kql](queries/kql/17_okta_recon_to_access_chain.kql) |
| 18 | New API tokens | Foothold | Detection | [spl](queries/spl/18_okta_api_token_created.spl) | [kql](queries/kql/18_okta_api_token_created.kql) |

**Auth0**

| # | What it finds | Stage | Type | SPL | KQL |
| --- | --- | --- | --- | --- | --- |
| 20 | Sign-ups (`ss`, `fs`) with a mail.tm address or probe-style local part | Recon | Detection | [spl](queries/spl/20_auth0_disposable_or_probe_signup.spl) | [kql](queries/kql/20_auth0_disposable_or_probe_signup.kql) |
| 21 | Logins refused because the callback URL isn't allowed | Recon | Detection | [spl](queries/spl/21_auth0_callback_mismatch.spl) | [kql](queries/kql/21_auth0_callback_mismatch.kql) |
| 22 | One IP doing client credentials exchanges for 5+ client IDs in 10 minutes | Access | Detection | [spl](queries/spl/22_auth0_client_credentials_spray.spl) | [kql](queries/kql/22_auth0_client_credentials_spray.kql) |
| 23 | Management API read that returned secrets, then M2M exchanges from the same IP | Foothold | Detection | [spl](queries/spl/23_auth0_secret_read_then_m2m.spl) | [kql](queries/kql/23_auth0_secret_read_then_m2m.kql) |
| 24 | Management API writes that create users or change passwords and MFA | Foothold | Detection | [spl](queries/spl/24_auth0_management_user_or_mfa_change.spl) | [kql](queries/kql/24_auth0_management_user_or_mfa_change.kql) |

**Web (inferred)**

| # | What it finds | Stage | Type | SPL | KQL |
| --- | --- | --- | --- | --- | --- |
| 30 | Unsigned JWTs (alg none) sent to your apps in the query string | Recon | Detection | [spl](queries/spl/30_web_jwt_alg_none.spl) | [kql](queries/kql/30_web_jwt_alg_none.kql) |

The Splunk searches assume `index=okta sourcetype="OktaIM2:log"` (Splunk Add-on for Okta Identity Cloud) and `index=auth0` with fields under `data.`. The Sentinel queries use the `OktaSystemLogs` table and an `Auth0Logs_CL` table. Change the index and table names at the top of each file to match yours.

## Sigma rules

All 18 rules are in [rules/sigma](rules/sigma), `status: experimental`, titles starting `O-UNC-103`. The Okta rules use `product: okta`, `service: okta` and the lowercase dotted field names that SigmaHQ's Okta rules use. The Auth0 rules use `product: auth0`, `service: auth0`. Five rules carry a Sigma correlation (`value_count`) for the burst patterns.

| Rule | Level | ATT&CK |
| --- | --- | --- |
| [okta_ounc103_disposable_or_probe_signup](rules/sigma/okta_ounc103_disposable_or_probe_signup.yml) | medium | T1136.003, T1585 |
| [okta_ounc103_oauth_mismatched_redirect_uri](rules/sigma/okta_ounc103_oauth_mismatched_redirect_uri.yml) | low | T1528, T1595 |
| [okta_ounc103_oauth_scope_denied](rules/sigma/okta_ounc103_oauth_scope_denied.yml) (+ correlation) | low | T1595.002, T1528 |
| [okta_ounc103_service_account_session_no_mfa](rules/sigma/okta_ounc103_service_account_session_no_mfa.yml) | medium | T1078.004 |
| [okta_ounc103_reported_asn](rules/sigma/okta_ounc103_reported_asn.yml) | medium | T1078.004, T1583.003 |
| [okta_ounc103_api_token_created](rules/sigma/okta_ounc103_api_token_created.yml) | medium | T1098.001 |
| [okta_ounc103_privileged_reset](rules/sigma/okta_ounc103_privileged_reset.yml) | low | T1098, T1556.006 |
| [okta_ounc103_oauth_client_secret_read](rules/sigma/okta_ounc103_oauth_client_secret_read.yml) | medium | T1528, T1552 |
| [okta_ounc103_sensitive_app_assignment](rules/sigma/okta_ounc103_sensitive_app_assignment.yml) | low | T1098, T1133 |
| [okta_ounc103_unauthorized_app_access_burst](rules/sigma/okta_ounc103_unauthorized_app_access_burst.yml) (+ correlation) | informational base | T1538, T1526 |
| [okta_ounc103_rapid_sso_many_apps](rules/sigma/okta_ounc103_rapid_sso_many_apps.yml) (+ correlation) | informational base | T1538 |
| [okta_ounc103_session_os_change](rules/sigma/okta_ounc103_session_os_change.yml) (+ correlation) | informational base | T1550.004, T1539 |
| [auth0_ounc103_disposable_or_probe_signup](rules/sigma/auth0_ounc103_disposable_or_probe_signup.yml) | medium | T1585, T1136.003 |
| [auth0_ounc103_client_credentials_spray](rules/sigma/auth0_ounc103_client_credentials_spray.yml) (+ correlation) | informational base | T1550.001, T1078.004 |
| [auth0_ounc103_management_secret_read](rules/sigma/auth0_ounc103_management_secret_read.yml) | medium | T1528, T1552 |
| [auth0_ounc103_management_user_or_mfa_change](rules/sigma/auth0_ounc103_management_user_or_mfa_change.yml) | medium | T1136.003, T1098, T1556.006 |
| [web_ounc103_jwt_alg_none](rules/sigma/web_ounc103_jwt_alg_none.yml) (inferred) | high | T1190, T1550.001 |
| [win_ounc103_mailtm_dns_query](rules/sigma/win_ounc103_mailtm_dns_query.yml) | low | T1585.002 |

"informational base" means the single-event rule is there to feed the correlation. Schedule the correlation, not the base rule.

Convert for Splunk with the included pipeline. It maps the Sigma field names to what the Okta add-on produces (Splunk's own `eventtype` field would otherwise clash with Okta's `eventType`), and wraps each Okta query in a full search that starts from `index=okta sourcetype="OktaIM2:log"` and renames the multivalue `target{}` fields first. Auth0 output is the match only, so put your Auth0 index in front of it.

```
sigma convert -t splunk -p pipelines/splunk_okta_auth0.yml rules/sigma/okta_ounc103_oauth_client_secret_read.yml
```

## Detection coverage

| Stage (Okta's wording) | ATT&CK | Okta | Auth0 | Web / wire / host |
| --- | --- | --- | --- | --- |
| Reconnaissance: sign-ups | T1585, T1585.002, T1136.003 | 01, 16, 17 | 20 | mail.tm DNS (Sigma, Suricata via stack) |
| Reconnaissance: OAuth testing | T1595, T1595.002, T1528 | 02, 03 | 21 | - |
| Reconnaissance: JWT signature testing (inferred) | T1190 | - | - | 30, Suricata 9103001-9103003 |
| Initial access: stolen secrets | T1078.004, T1550.001 | 04, 05, 06, 07 | 22 | YARA for secrets on disk (inferred) |
| Foothold: users, resets, secrets, tokens | T1098, T1098.001, T1556.006, T1528, T1552 | 08, 09, 10, 11, 18 | 23, 24 | - |
| Actions on objectives: app access | T1098, T1133, T1526, T1538 | 12, 13, 14, 16 | - | - |
| Actions on objectives: session reuse | T1550.004, T1539 | 15 | - | - |
| Infrastructure | T1583.003 | 06 | - | - |

The Navigator layer [mitre/o-unc-103_navigator_layer.json](mitre/o-unc-103_navigator_layer.json) scores 2 where Okta described the behavior and 1 where we inferred it.

## Telemetry you need

| Source | Why | Notes |
| --- | --- | --- |
| Okta System Log, all event types | Almost every rule | Keep 90 days if you can. The 36-hour recon gap and the 30-day token baseline both need history |
| Auth0 tenant logs, through a log stream | Auth0 rules | Log streams include Management API events (`sapi`, `mgmt_api_read`) |
| Web server or API gateway logs with the query string | JWT rule 30 | IIS W3C (`cs-uri-query`) or App Service HTTP logs. Headers and cookies need the wire |
| DNS: Sysmon EID 22, resolver logs or a sensor | mail.tm lookups | Only tells you someone in your network used mail.tm, which is usually benign |
| A sensor that sees plaintext HTTP | Suricata JWT rules | Behind TLS termination |

Okta logs write calls made with an API token (POST, PUT, DELETE). It does not log GET calls, so an agent listing OAuth clients and connections with a token leaves no trace in the System Log. You'll see what it does next, not the enumeration. Field-by-field maps are in [docs/telemetry.md](docs/telemetry.md).

## Offline hunt over exported logs

[tools/ounc103_hunt.py](tools/ounc103_hunt.py) runs the same checks as the queries over Okta System Log and Auth0 log exports (JSON array or JSON Lines). It needs only the Python standard library, so it works on an IR laptop with no SIEM.

```
python3 tools/ounc103_hunt.py okta_export.jsonl auth0_export.jsonl \
    --admins admins.txt --disposable iocs/lookups/ounc103_disposable_domains.csv --table
```

Exit code 0 means no findings, 1 means findings, 2 means the input couldn't be read. Thresholds have flags (`--burst-apps`, `--probe-clients`, `--chain-hours`). Against the synthetic fixtures in `tests/fixtures` it reports every check, including a recon-to-access chain with a 36-hour gap.

To pull an export: Okta's System Log API (`/api/v1/logs`) or the Admin Console's System Log download; Auth0's Management API `logs` endpoint or a log stream to a file.

## Network and file rules

**Suricata.** [rules/suricata/o-unc-103.rules](rules/suricata/o-unc-103.rules) uses this repo's own SID block, **9103001 to 9103099**. Three rules are in it now (9103001-9103003): a JWT with an `alg none` header in the URI, the `Authorization: Bearer` header or a cookie. These are inferred from Okta saying the agents test whether APIs validate JWT signatures. DNS and TLS SNI rules for mail.tm are generated by velociraptor-detection-stack from `iocs/iocs.csv`, so they're not duplicated here. If you run the rules on their own, [docs/network.md](docs/network.md) has two extra lines for that (9103010, 9103011).

**YARA.** [rules/yara/ounc103_exposed_identity_secrets.yar](rules/yara/ounc103_exposed_identity_secrets.yar) finds Okta SSWS API tokens and Auth0 client secrets left in files. This is inferred: Okta doesn't know how the secrets were stolen, and lists infostealers, accidental exposure and supply chain attacks as the usual routes. A hit is your own hygiene problem, not proof of O-UNC-103. Plan who gets those findings.

## Using it with velociraptor-detection-stack

This repo follows the stack's [repo contract](https://github.com/pjcampbe11/velociraptor-detection-stack/blob/main/docs/repo-contract.md): the `Visibility:` line at the top, `iocs/iocs.csv` with the exact header, a flat `rules/sigma` folder, unique YARA rule names with a `filesize` bound, and Suricata alerts in their own SID block.

```
python scripts/sync_packs.py --sources .. --new ../o-unc-103-detection
python scripts/build.py
```

What to expect, from a test build on 2026-12-18: most of this pack is identity content that lives in a SIEM, not on endpoints. The stack ported 2 Sigma rules (the IIS JWT rule and the Sysmon mail.tm DNS rule), swept mail.tm in the DNS cache and hosts file, generated mail.tm DNS and SNI Suricata rules, copied the 3 JWT Suricata rules and built the 2 YARA rules. It listed the 16 Okta and Auth0 rules as not ported, each with its reason, in its `docs/port-report.md`. The ASNs and email patterns stay in the CSV but aren't swept. The stack's own tests passed with the pack added. The `pack.yaml` and the expected port result are in [docs/velociraptor-pack.md](docs/velociraptor-pack.md).

## Testing and tuning notes

| Check | Result | Rerun |
| --- | --- | --- |
| pytest (53 tests): hunter findings on synthetic data, shared regexes identical across Sigma, SPL, KQL and the hunter, YARA true and false positives, repo self-scan clean, IOC and Sigma metadata, SID block, SPL/KQL parity, Navigator coverage | All pass | `pip install -r requirements-dev.txt` then `pytest` |
| Sigma rules pass pySigma's validators | 18 of 18 (pySigma 2.5.0, sigma-cli 4.2.0). CI runs the full check, including ATT&CK tag validation | `sigma check --fail-on-issues rules/sigma` |
| Sigma rules convert to Splunk | 18 of 18 (Okta/Auth0 with the pipeline). Also a pytest case per rule | `pytest tests/test_sigma_convert.py` |
| Every regex in the SPL and KQL compiles; KQL regexes avoid features RE2 lacks; brackets balance; each file has its header | All pass | `python3 scripts/validate_queries.py` |
| Suricata rules load | Pass, Suricata 7.0.3 | `suricata -T -S rules/suricata/o-unc-103.rules -c /etc/suricata/suricata.yaml` |
| Markdown links and anchors | All pass | `python3 scripts/check_docs.py` |

Not checkable offline: whether each query returns the right rows in your tenant. The KQL wasn't run through Microsoft's Kusto parser for this release. Check field names against your own data before you schedule anything.

Tuning:

- **Disposable sign-ups.** mail.tm rotates its domains. Run `python3 scripts/update_mailtm_domains.py` from a machine that can reach `api.mail.tm` to add the current list to `iocs/lookups/ounc103_disposable_domains.csv`, then copy them into the `DisposableDomains` list in queries 01, 16, 17 and 20.
- **Probe-style names.** `i<digits>` matches real addresses like `i2024@...`. That's why the rules require a disposable domain too, or flag the probe name alone at low level. Keep it that way.
- **Service accounts.** The service-account regex matches names starting `svc`, `srv`, `sa`, `service`, `api`, `integration`, `automation` or `bot`. Replace it with your own naming standard, or better, a list.
- **Admin watchlist.** Query 9 and the hunter's `--admins` need a list of privileged logins. Fill `iocs/lookups/ounc103_admin_watchlist.csv`, or the Sentinel watchlist `OUNC103Admins`.
- **Hosting ASNs.** Hostinger is a large hosting provider. Expect benign traffic from it, such as your own monitoring or a vendor's integration. Baseline before you alert on query 6.
- **Mismatched redirect URIs.** One failure is almost always a developer. The queries roll up per IP and rank by how many clients were tried.
- **Client secret reads.** Okta has turned off viewing client secrets after creation by default. If your org has it back on, every read deserves a look.
- **Session OS change.** Some mobile apps and browser extensions report a different OS than the browser that started the session. Look at the pairs you see in your data before scheduling.

## What we could not verify

Marked **VERIFY** in the files. Check these against your own logs first.

- Okta event types for user creation (`user.lifecycle.create`) and password reset (`user.account.reset_password`). The Okta event type catalog page was cut off before its `user.*` section when we read it. Other event types used here were confirmed from Okta's catalog, Okta's own detections, Elastic's prebuilt rules or Microsoft's Okta table docs.
- Where Okta puts the API token ID. Okta support confirms a token ID is in the System Log; we use `transaction.detail.requestApiTokenId`, but couldn't confirm the exact path.
- `debugContext.debugData.grantType` in Okta token grant events.
- The exact wording of Auth0's callback-mismatch failure description (query 21 matches on "allowed callback").
- Column names in a Sentinel `Auth0Logs_CL` table. Microsoft doesn't publish a schema for it. The Auth0 KQL files start with a small normalizer you can edit in one place.
- The session ID column in `OktaSystemLogs`. The KQL tries `AuthenticationContextExternalSessionId` then `ActorSessionId`.
- Auth0's own disposable-domain detection in its public detection catalog wasn't read for this release.

## Related repos

- [aof-detection-engineering](https://github.com/pjcampbe11/aof-detection-engineering): detection engineering for AOF campaigns in general. This repo is the identity side of one AOF operator.
- [ARTEX-Detection-Playbook](https://github.com/pjcampbe11/ARTEX-Detection-Playbook): how the ARTEX framework itself behaves on hosts and networks.
- [nemesiis-detection](https://github.com/pjcampbe11/nemesiis-detection): same layout, for an IIS RCE.
- [velociraptor-detection-stack](https://github.com/pjcampbe11/velociraptor-detection-stack): turns this repo into fleet hunts, Suricata rules and VirusTotal rulesets.

## Sources

- Okta Threat Intelligence, [State-aligned ARTEX operator targets chipmakers and newsmakers](https://www.okta.com/blog/threat-intelligence/state-aligned-artex-operator-targets-chipmakers-and-newsmakers/), December 17, 2026. The source for every O-UNC-103 statement here.
- Okta Threat Intelligence, [AI agents prefer specific disposable email services during identity attacks](https://www.okta.com/blog/threat-intelligence/ai-agents-prefer-specific-disposable-email-services-during-ident/)
- Okta Threat Intelligence, [Agentic attack tools accelerate reconnaissance of identity flows](https://www.okta.com/blog/threat-intelligence/agentic-attack-tools-used-to-accelerate-reconnaissance-of-identi/)
- Okta Threat Intelligence, [Agentic attacks target overprivileged clients, insecure OAuth grants](https://www.okta.com/blog/threat-intelligence/agentic-attacks-target/)
- Okta Threat Intelligence, [Gift card fraud actors use agents to probe for API misconfigurations](https://www.okta.com/blog/threat-intelligence/ai-agent-led-attack-probed-api-misconfigurations/)
- Okta Security, [Leveraging Okta System Logs for proactive threat detection](https://sec.okta.com/articles/2025/05/leveraging-okta-syslogs-for-proactive-threat-detection/) and the [okta/customer-detections](https://github.com/okta/customer-detections) repo
- Okta Security, [Using Auth0 logs for proactive threat detection](https://sec.okta.com/articles/2025/08/auth0-detection-catalog/) and the [auth0/auth0-customer-detections](https://github.com/auth0/auth0-customer-detections) repo
- Auth0, [Log event type codes](https://auth0.com/docs/deploy-monitor/logs/log-event-type-codes) and [mgmt_api_read](https://auth0.com/docs/tenant-logs/management-success/mgmt-api-read)
- Microsoft, [OktaSystemLogs table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/oktasystemlogs)
- MITRE ATT&CK, [Enterprise techniques](https://attack.mitre.org/techniques/enterprise/)

## License

MIT. See [LICENSE](LICENSE).
