# Running it in velociraptor-detection-stack

This repo meets the stack's [repo contract](https://github.com/pjcampbe11/velociraptor-detection-stack/blob/main/docs/repo-contract.md). This page has the `pack.yaml`, the result of a test build, and what that result means.

Back to the [README](../README.md).

## Contents

- [Add the pack](#add-the-pack)
- [pack.yaml](#packyaml)
- [What a build produces](#what-a-build-produces)
- [What doesn't port, and where it runs instead](#what-doesnt-port-and-where-it-runs-instead)
- [Hunting with it](#hunting-with-it)

## Add the pack

Clone this repo next to the stack, then from the stack folder:

```
python scripts/sync_packs.py --sources .. --new ../o-unc-103-detection
python scripts/sync_packs.py --sources .. --pack o-unc-103
python scripts/build.py
python -m pytest -q
```

`--new` reads `Visibility: public` from the README and writes `packs/o-unc-103/pack.yaml`. Set `title` and `upstream` in it before you sync.

## pack.yaml

This is what `--new` writes, with the title and upstream filled in:

```yaml
id: o-unc-103
title: O-UNC-103 (Okta-reported ARTEX operator, identity attacks)
upstream: https://github.com/pjcampbe11/o-unc-103-detection
visibility: public
iocs:
- iocs.csv
sigma:
- sigma/*.yml
yara:
- yara/*.yar
suricata:
- suricata/*.rules
artifacts: []
sync:
  repo_dir: o-unc-103-detection
  files:
    iocs/iocs.csv: iocs.csv
    rules/sigma/*.yml: sigma/
    rules/yara/*.yar: yara/
    rules/suricata/*.rules: suricata/
```

No `ioc_overrides` are needed. The only host-swept IOC is the mail.tm domain.

## What a build produces

From a test build on 2026-12-18 with the stack's five existing public packs plus this one. The stack's own tests passed afterwards (47 passed; the VirusTotal ruleset test was skipped because YARA-X wasn't installed on the build machine).

| Output | From this pack |
| --- | --- |
| Sigma ported into `Custom.Stack.Sigma` | 2: `web_ounc103_jwt_alg_none` (IIS W3C logs) and `win_ounc103_mailtm_dns_query` (Sysmon EID 22) |
| Sigma not ported | 16: the 12 Okta and 4 Auth0 rules |
| IOCs swept on hosts (`Custom.Stack.IOCSweep`) | 1: mail.tm in the DNS cache and hosts file |
| IOCs kept but not swept | 5: two ASNs, three email patterns |
| YARA rules (`Custom.Stack.Yara`) | 2 |
| Suricata | the 3 JWT rules copied as-is, plus a generated DNS and TLS SNI rule for mail.tm. `suricata -T` loads the combined file |

The numbers move as the stack and this repo change. `build.py` prints them every time and writes the details to the stack's `docs/port-report.md`.

## What doesn't port, and where it runs instead

The stack asks endpoints questions. O-UNC-103 lives in Okta and Auth0, which aren't on any endpoint. That's why 16 of 18 rules don't port, and the port report says so for each: "Cloud audit log (okta/okta). Lives in the SIEM, not on an endpoint" for Okta, and "No log source defined" for Auth0.

Run those where the logs are:

- Splunk: the files in `queries/spl/`, or the Sigma rules converted with `pipelines/splunk_okta_auth0.yml`.
- Sentinel: the files in `queries/kql/`.
- No SIEM: `tools/ounc103_hunt.py` over exports.

ASNs and email patterns are kept in `iocs.csv` because they are the advisory's indicators, but there's nothing on a host to sweep for them.

## Hunting with it

The host side of this pack is narrow, so treat it as part of a wider sweep rather than its own hunt:

- **YARA** finds Okta API tokens and Auth0 client secrets left in files on admin workstations, jump hosts and build servers. Okta lists accidental exposure and infostealers as the usual ways secrets get stolen. Scope `FileGlobs` to user profiles, repos and CI workspaces; a whole-disk scan is expensive.
- **mail.tm in DNS** tells you who inside your network uses the service. It isn't evidence of O-UNC-103, whose agents sign up from their own infrastructure.
- **JWT alg none in IIS logs** only fires on IIS servers that host your own apps or APIs.

Canary first, as always:

```
python scripts/respond.py --repo ../o-unc-103-detection --api api.config.yaml --wait-minutes 10
```
