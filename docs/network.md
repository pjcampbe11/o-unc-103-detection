# Network rules

O-UNC-103 is an identity campaign, so the wire is a minor source here. Two things are worth watching: unsigned JWTs sent to your own apps, and your own hosts using mail.tm.

Back to the [README](../README.md).

## Contents

- [SID block](#sid-block)
- [JWT alg none rules (inferred)](#jwt-alg-none-rules-inferred)
- [mail.tm DNS and TLS SNI](#mailtm-dns-and-tls-sni)
- [Testing the rules](#testing-the-rules)

## SID block

This repo uses **9103001 to 9103099**.

| SIDs | Use |
| --- | --- |
| 9103001-9103003 | JWT alg none in URI, Authorization header, cookie ([rules/suricata/o-unc-103.rules](../rules/suricata/o-unc-103.rules)) |
| 9103010-9103011 | mail.tm DNS and TLS SNI, standalone only (below) |
| 9103012-9103099 | Free |

velociraptor-detection-stack generates its own IP and domain rules from 9950000 up, and other packs use their own blocks, so these don't collide.

## JWT alg none rules (inferred)

Okta says the agents tested whether APIs validate JWT signatures. The cheapest test is a token whose header says `"alg":"none"` and has no signature. A JWT header is base64url-encoded JSON, so the header always starts the same way. The rules look for three encodings:

| Base64url prefix | Decodes to |
| --- | --- |
| `eyJhbGciOiJub25lI` | `{"alg":"none"` |
| `eyJhbGciOiAibm9uZSI` | `{"alg": "none"` |
| `eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lI` | `{"typ":"JWT","alg":"none"` |

The tests in `tests/test_patterns.py` decode each prefix to make sure it says what this table says.

They don't catch every variant: `"alg":"None"` or `"NONE"`, extra whitespace, or a different key order encode differently. Add prefixes if your testers find others. A real client should never send `alg none`, so a hit is a probe or a broken client. Your own pen testers and DAST scanners will trigger it too.

The sensor needs plaintext HTTP. Put it behind TLS termination, or on a mirror of the load balancer's backend side.

## mail.tm DNS and TLS SNI

When you run this repo through velociraptor-detection-stack, `build.py` turns the `mail[.]tm` row in `iocs/iocs.csv` into a DNS and a TLS SNI rule in its own SID range. Those rules aren't in this repo's rules file so they don't fire twice.

If you run the rules file on its own, add these two lines. They match `mail.tm` and every subdomain.

```
alert dns $HOME_NET any -> any any (msg:"O-UNC-103 DNS lookup mail.tm (disposable mail service used for test sign-ups)"; dns.query; dotprefix; content:".mail.tm"; nocase; endswith; classtype:policy-violation; sid:9103010; rev:1;)
alert tls $HOME_NET any -> any any (msg:"O-UNC-103 TLS SNI mail.tm (disposable mail service used for test sign-ups)"; tls.sni; dotprefix; content:".mail.tm"; nocase; endswith; classtype:policy-violation; sid:9103011; rev:1;)
```

These tell you that someone inside your network used mail.tm. That's a policy question, not evidence of O-UNC-103: the agent signs up from its own infrastructure, not yours. mail.tm also hands out addresses on other domains that rotate; the DNS rules only see the service's own name.

## Testing the rules

```
suricata -T -c /etc/suricata/suricata.yaml -S rules/suricata/o-unc-103.rules
```

CI installs Suricata from the distribution packages and runs this check on every push.
