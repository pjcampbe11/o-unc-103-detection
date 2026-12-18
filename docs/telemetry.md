# Telemetry and field maps

What the rules read, where it comes from, and how the same field is named in each place. Items marked **VERIFY** are names we could not confirm from vendor documentation. Check them against a few real events before you schedule anything.

Back to the [README](../README.md).

## Contents

- [Okta System Log](#okta-system-log)
- [Okta field map](#okta-field-map)
- [Okta event types used](#okta-event-types-used)
- [Auth0 tenant logs](#auth0-tenant-logs)
- [Auth0 field map](#auth0-field-map)
- [Web, DNS and file data](#web-dns-and-file-data)
- [VERIFY list](#verify-list)

## Okta System Log

- **Collection.** Splunk Add-on for Okta Identity Cloud (`sourcetype="OktaIM2:log"`), the Microsoft Sentinel Okta connector (`OktaSystemLogs` table), or a pull from `/api/v1/logs`.
- **Retention.** Okta keeps 90 days. Keep at least that in your SIEM: query 5 baselines token source IPs over 30 days and query 17 looks back across days.
- **Blind spot.** Calls made with an API token are logged only for writes (POST, PUT, DELETE). GET calls are not logged, so enumeration with a stolen token is invisible.

## Okta field map

| Meaning | Okta JSON | Sigma (this repo) | Splunk add-on | Sentinel `OktaSystemLogs` |
| --- | --- | --- | --- | --- |
| Event type | `eventType` | `eventtype` | `eventType` | `EventOriginalType` |
| Result | `outcome.result` | `outcome.result` | `outcome.result` | `OriginalOutcomeResult` |
| Reason | `outcome.reason` | `outcome.reason` | `outcome.reason` | `EventOriginalResultDetails` |
| Actor login | `actor.alternateId` | `actor.alternateid` | `actor.alternateId` | `ActorUsername` |
| Actor type | `actor.type` | - | `actor.type` | `ActorUserType` |
| Source IP | `client.ipAddress` | `client.ipaddress` | `client.ipAddress` | `SrcIpAddr` |
| Client OS | `client.userAgent.os` | `client.useragent.os` | `client.userAgent.os` | `SrcDvcOs` |
| User agent | `client.userAgent.rawUserAgent` | - | `client.userAgent.rawUserAgent` | `HttpUserAgent` |
| ASN | `securityContext.asNumber` | `securitycontext.asnumber` | `securityContext.asNumber` | `SecurityContextAsNumber` (int) |
| AS org | `securityContext.asOrg` | - | `securityContext.asOrg` | `SecurityContextAsOrg` |
| Session ID | `authenticationContext.externalSessionId` | `authenticationcontext.externalsessionid` | `authenticationContext.externalSessionId` | `AuthenticationContextExternalSessionId` or `ActorSessionId` (**VERIFY**) |
| Targets | `target[]` | `target.alternateid`, `target.displayname` | `target{}.alternateId`, `target{}.displayName` | `OriginalTarget` (dynamic) |
| Debug data | `debugContext.debugData` | `debugcontext.debugdata.*` | `debugContext.debugData.*` | `DebugData` (dynamic) |
| API token ID | `transaction.detail.requestApiTokenId` (**VERIFY**) | - | same path | `TransactionDetail.requestApiTokenId` (**VERIFY**) |

The Sigma column uses the lowercase dotted names that SigmaHQ's Okta rules use. [pipelines/splunk_okta_auth0.yml](../pipelines/splunk_okta_auth0.yml) maps them to the Splunk names. The most important line in it is `eventtype` to `eventType`: Splunk's own `eventtype` field would otherwise swallow the match. The Splunk backend also refuses field names with braces in a regex match, so the pipeline maps the target fields to `target_alternateId` and `target_displayName` and wraps every Okta query in a search that renames `target{}.alternateId` and `target{}.displayName` to those names first.

## Okta event types used

| Event type | Used for | Confirmed from |
| --- | --- | --- |
| `app.oauth2.token.grant` (FAILURE, `mismatched_redirect_uri`) | Redirect URI tampering | Okta customer detections |
| `app.oauth2.token.grant.access_token`, `app.oauth2.as.token.grant`, `app.oauth2.as.token.grant.access_token` | Client authentication, M2M spraying | Okta event catalog |
| `app.oauth2.as.authorize.scope_denied` | Scope probing | Okta event catalog |
| `app.oauth2.client.read_client_secret` | Client secret reads | Okta event catalog |
| `app.generic.unauth_app_access_attempt` | App-not-assigned failures | Okta event catalog |
| `application.user_membership.add` | App assignment | Okta event catalog |
| `user.authentication.sso` (`initiationType` IDP_INITIATED) | Rapid SSO | Okta customer detections |
| `user.session.start`, `user.authentication.auth_via_mfa`, `user.mfa.factor.deactivate` | Session without MFA, MFA removal | Microsoft's Okta table docs |
| `system.api_token.create`, `user.mfa.factor.reset_all` | New tokens, MFA resets | Elastic prebuilt Okta rules |
| `user.lifecycle.create` | New users | **VERIFY** (catalog section not read) |
| `user.account.reset_password` | Password resets | **VERIFY** (catalog section not read) |

## Auth0 tenant logs

- **Collection.** An Auth0 log stream to your SIEM (Splunk, Sentinel through a custom table, or an event hub). Log streams carry Management API events too.
- **Retention.** Auth0 keeps logs for a short time that depends on your plan. Stream them.
- **Event codes used.** `ss` (sign-up success), `fs` (sign-up failure), `seccft` / `feccft` (client credentials exchange success / failure), `mgmt_api_read` (Management API GET that returned secrets), `sapi` (Management API write), `f` (failed login, for callback mismatch).

## Auth0 field map

| Meaning | Auth0 log | Sigma (this repo) | Splunk (`index=auth0`) | Sentinel `Auth0Logs_CL` normalizer |
| --- | --- | --- | --- | --- |
| Event code | `type` | `type` | `data.type` | `A0Type` |
| Source IP | `ip` | `ip` | `data.ip` | `A0Ip` |
| User | `user_name` | `user_name` | `data.user_name` | `A0User` |
| Client ID | `client_id` | `client_id` | `data.client_id` | `A0ClientId` |
| Client name | `client_name` | - | `data.client_name` | `A0Client` |
| Description | `description` | - | `data.description` | `A0Desc` |
| Request path / method | `details.request.path`, `details.request.method` | same | `data.details.request.*` | `A0Details` |

Microsoft doesn't publish a schema for an Auth0 custom table, and column names depend on how you ingest it. Each Auth0 KQL file starts with the same `let Auth0 = Auth0Logs_CL | extend ...` block that builds the `A0*` columns with `column_ifexists`. Fix that block once per file and the rest of the query works. **VERIFY** all of it.

## Web, DNS and file data

| Rule | Data | Field |
| --- | --- | --- |
| SPL/KQL 30, `web_ounc103_jwt_alg_none` | IIS W3C logs (`W3CIISLog` in Sentinel), Azure App Service HTTP logs, any web log with the query string | `cs-uri-query` / `csUriQuery` |
| Suricata 9103001-9103003 | Plaintext HTTP on a sensor | `http.uri`, `http.header`, `http.cookie` |
| `win_ounc103_mailtm_dns_query` | Sysmon EID 22 | `QueryName` |
| YARA | Files on disk | content |

## VERIFY list

| Item | Where it's used | How to check |
| --- | --- | --- |
| `user.lifecycle.create` | 00, 01, 08, 16, 17, Sigma signup, hunter | Create a test user and look at its event type |
| `user.account.reset_password` | 00, 09, Sigma reset, hunter | Reset a test user's password |
| `transaction.detail.requestApiTokenId` | 05, 08, 09, 10, 12, hunter | Make one write call with a test token and find its ID in the event |
| `debugContext.debugData.grantType` | 07, hunter | Look at a client_credentials token grant |
| Okta session column in Sentinel | 04, 15 | `OktaSystemLogs \| take 10 \| project-keep *Session*` |
| Auth0 callback-mismatch description | 21 | Trigger a login with a wrong `redirect_uri` against a test app |
| `Auth0Logs_CL` columns | 20-24 KQL | `Auth0Logs_CL \| take 10` |
