# Response and hardening

What to do when a query hits, and what to change so the next agent gets less. The hardening list follows the recommendations in Okta's advisory; the containment steps are ours.

Back to the [README](../README.md).

## Contents

- [First hour after a hit](#first-hour-after-a-hit)
- [Scoping](#scoping)
- [Hardening, by stage](#hardening-by-stage)
- [Things that are easy to miss](#things-that-are-easy-to-miss)

## First hour after a hit

Work out which stage you're at first. A recon-only hit (test sign-ups, redirect mismatches) means an agent is mapping you. A foothold or objectives hit means it is already in.

**Recon only (queries 01-03, 16, 20, 21, 30).**

1. Disable or delete the test accounts. Keep their events.
2. Turn off self-service registration if you don't need it, or block disposable domains at sign-up (Okta self-service registration rules or a Workflow; an Auth0 Action, and disable sign-ups through the Authentication API).
3. Fix what they were testing: allow-list callback URLs, check every API validates JWT signatures, remove grant types clients don't need.
4. Watch the same ASN or IP for the next few days. Query 17 does this.

**Access or foothold (queries 04-11, 18, 22-24).**

1. Find the credential. Is it a service account password, an API token, a client secret or a session? The event's actor and transaction tell you.
2. Revoke it: rotate the service account password and require MFA in its policy, revoke the API token, rotate the client secret, end the user's sessions.
3. Rotate every client secret that was read (query 10) and every one that the same actor could read. Reading a secret is persistence, so assume the read secrets are held by the attacker.
4. Revoke tokens created by the actor (query 18) and remove users it created (query 8).
5. Re-check admins whose password or MFA was reset (query 9). Reset again from a trusted device and confirm the factors with the person.

**Objectives (queries 12-15).**

1. Remove app assignments the actor made (query 12). Check the downstream apps (Office 365, cloud console, CI/CD, VPN, databases) for sessions and activity from those accounts, including access that outlives the Okta session.
2. For a session seen on two operating systems (query 15), end the session and treat the user's device as a possible source of a stolen session token.
3. Pull the VPN logs for any account assigned to a VPN app. Okta noted interest in VPN apps for user populations in China.

## Scoping

- Query 00 sorts everything from a source IP into stages. Run it for every IP and ASN that showed up in a hit.
- Query 06 for AS152194 and AS47583 across the full retention.
- Look back at least 90 days for the first test sign-up from the same network.
- If you're an Okta customer, get the advisory's customer-only indicators from your security contact and add the IPs to your own copy of `iocs/iocs.csv`. Don't publish them.
- Okta doesn't know how the secrets were stolen. Look for where yours could have leaked: the YARA rules for SSWS tokens and Auth0 client secrets in files, infostealer logs from your EDR, CI/CD variables, public repos.

## Hardening, by stage

From Okta's recommendations, by stage.

| Stage | Change | Okta | Auth0 |
| --- | --- | --- | --- |
| Recon | Block sign-ups from disposable domains, mail.tm first | Identity Threat Protection self-service registration rules, or a Workflow that checks the email domain | Block sign-ups through the API when you use Universal Login; block disposable domains in an Action |
| Recon | Check apps verify JWT signatures and allow-list callbacks | Ask your CSM for a Threat Exposure Analyzer report | Run CheckMate for Auth0 |
| Access | Phishing-resistant authentication | FastPass or passkeys, phishing resistance in app sign-in policies | Move off passwords to passkeys |
| Access | Block breached credentials | Block sign-in with breached passwords | Same |
| Access | MFA for everything, service accounts included | Deny interactive service account sign-in, or require MFA in the global session policy; ISPM to find paths without MFA; Privileged Access to vault service account credentials | - |
| Access | No long-lived secrets for machines | OAuth API service integrations with public key auth; restrict service credentials by IP | Same idea for M2M apps |
| Access | Bind tokens to the client | DPoP in OIDC apps; if you still use SSWS tokens, restrict the IP ranges they can be used from | DPoP |
| Foothold | Step-up for admin actions | Protected Actions for IdP changes, admin and policy changes, static API token creation | - |
| Foothold | Keep client secrets unreadable | Leave secret viewing off (Okta disabled it by default); if you turned it back on, alert on every read | Restrict Management API scopes that return secrets |
| Foothold | Watch for anomalous access and high failure rates | ITDR, or the queries in this repo | Same |

## Things that are easy to miss

- **Rotating the first credential isn't enough.** Okta says reading client secrets gives the agent a way back in after you rotate the credential it started with. Rotate the read secrets too.
- **GETs aren't logged.** You won't see what a stolen API token listed. Assume it saw every client, connection and user it had scope for.
- **Session tokens.** Ending sessions in Okta doesn't end sessions the downstream apps already issued. Revoke those in each app.
- **API-created users skip the sign-up path.** Disposable-domain blocks at registration don't stop a user created with a token. Query 8 covers that.
