/*
   O-UNC-103 - exposed Okta and Auth0 secrets on disk

   Okta reported O-UNC-103 using static Okta API (SSWS) tokens and Auth0
   machine-to-machine client secrets. The advisory does not say how the actor got
   them. These rules are our inference: they find the secrets lying in files on
   developer laptops, build agents and shared drives, which is where stolen
   tokens usually come from. A hit means "rotate this secret and find out who
   could read the file", not "this host is compromised".

   Okta API tokens are 42 characters and start with 00. Auth0 client secrets are
   long base64url strings; on their own they look like any random string, so the
   Auth0 rule also needs an Auth0 tenant domain in the same file.

   Rule names are prefixed OUNC103_ so they stay unique inside
   velociraptor-detection-stack. Test fixtures are generated at test time
   (tests/test_yara.py) so no token-shaped string is committed to the repo.
*/

rule OUNC103_Okta_SSWS_Token_In_File
{
    meta:
        description = "Okta API token (SSWS) written in a file: header form or OKTA_*TOKEN variable"
        author = "o-unc-103-detection contributors"
        reference = "https://www.okta.com/blog/threat-intelligence/state-aligned-artex-operator-targets-chipmakers-and-newsmakers/"
        date = "2026-12-18"
        severity = "medium"
    strings:
        // Authorization header as written in scripts, curl history, Postman exports
        $hdr = /SSWS[ \t]+00[A-Za-z0-9_\-]{40}/
        // Environment or config variable named like OKTA_API_TOKEN / okta.client.token
        $var = /okta[A-Za-z_.\-]{0,24}token["' \t]{0,3}[:=]["' \t]{0,3}00[A-Za-z0-9_\-]{40}/ nocase
    condition:
        filesize < 5MB and any of them
}

rule OUNC103_Auth0_Client_Secret_In_File
{
    meta:
        description = "Auth0 client secret stored next to an Auth0 tenant domain in the same file"
        author = "o-unc-103-detection contributors"
        reference = "https://www.okta.com/blog/threat-intelligence/state-aligned-artex-operator-targets-chipmakers-and-newsmakers/"
        date = "2026-12-18"
        severity = "medium"
    strings:
        // Tenant domain: <tenant>.<region>.auth0.com or <tenant>.auth0.com
        $domain = /[a-z0-9\-]{3,64}(\.[a-z]{2,3})?\.auth0\.com/ nocase
        // AUTH0_CLIENT_SECRET=..., "client_secret": "...", clientSecret: '...'
        $secret = /(auth0_)?client[_\-]?secret["' \t]{0,3}[:=]["' \t]{0,3}[A-Za-z0-9_\-]{48,96}/ nocase
    condition:
        filesize < 5MB and $domain and $secret
}
