# Changelog

## 2026-12-18

First release, from Okta Threat Intelligence's December 17, 2026 advisory on O-UNC-103.

- 18 Sigma rules: 12 Okta, 4 Auth0, 1 webserver, 1 Windows DNS. Five carry `value_count` correlations.
- 25 Splunk searches and 25 Sentinel queries with the same names.
- pySigma pipeline for the Splunk Okta add-on and Auth0 fields.
- Offline hunter for exported Okta and Auth0 logs, standard library only.
- YARA for Okta SSWS tokens and Auth0 client secrets in files (inferred).
- Suricata for JWT alg none in URI, header and cookie (inferred), SIDs 9103001-9103003.
- IOC list in the velociraptor-detection-stack format: mail.tm, AS152194, AS47583 and the probe-style email patterns. No IPs: Okta shared those with its customers only.
- Lookups, ATT&CK Navigator layer, tests, CI.
