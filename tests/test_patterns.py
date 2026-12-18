"""One set of patterns, used everywhere.

The regexes in tools/ounc103_hunt.py PATTERNS must appear unchanged in the
Sigma rules, and the probe-email logic must agree with the SPL and KQL
versions. If someone edits one copy and not the others, this fails.
"""
import re

import yaml

import ounc103_hunt as hunt
from conftest import REPO

SIGMA = REPO / "rules" / "sigma"


def sigma_regexes():
    out = []
    for f in SIGMA.glob("*.yml"):
        for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")):
            for sel in (doc.get("detection") or {}).values():
                if isinstance(sel, dict):
                    for k, v in sel.items():
                        if k.endswith("|re"):
                            out.append((f.name, v))
    return out


def test_every_sigma_regex_is_a_shared_pattern():
    shared = set(hunt.PATTERNS.values())
    for name, pat in sigma_regexes():
        if pat == ".+":
            continue  # "field is present" check in the session rule
        assert pat in shared, f"{name}: regex not in tools/ounc103_hunt.py PATTERNS: {pat}"


def test_probe_email_pattern_in_spl_and_kql():
    # SPL and KQL split the address and test the local part, so they carry the
    # local-part form of the same pattern. Check both forms agree on samples.
    local_form = re.compile(r"^(zzz.*|i[0-9]+|.*pentest.*)$", re.I)
    for q in ("spl/01_okta_disposable_or_probe_signup.spl", "kql/01_okta_disposable_or_probe_signup.kql",
              "spl/20_auth0_disposable_or_probe_signup.spl", "kql/20_auth0_disposable_or_probe_signup.kql"):
        assert "^(zzz.*|i[0-9]+|.*pentest.*)$" in (REPO / "queries" / q).read_text(), q
    samples = {
        "zzz@mail.tm": True, "zzz123abc@mail.tm": True, "i4821@mail.tm": True, "i7@example.com": True,
        "red-pentest-01@x.io": True, "PENTEST@x.io": True,
        "ian@example.com": False, "i4821x@example.com": False, "jane.doe@example.com": False, "azzz@x.io": False,
    }
    for addr, want in samples.items():
        full = bool(hunt.RX["probe_email"].search(addr))
        local = bool(local_form.search(addr.split("@")[0]))
        assert full == want == local, addr


def test_service_account_pattern():
    rx = hunt.RX["service_account"]
    for good in ("svc-backup@example.com", "SA_reporting@x.io", "integration.sync@x.io", "bot-deploy@x.io"):
        assert rx.search(good), good
    for bad in ("sam.jones@x.io", "service@x.io", "apiary@x.io", "botanist@x.io"):
        assert not rx.search(bad), bad


def test_sensitive_and_vpn_app_patterns():
    for app in ("Corp GlobalProtect VPN", "Cisco AnyConnect", "AWS SSO", "GitHub Enterprise", "Snowflake"):
        assert hunt.RX["sensitive_app"].search(app), app
    assert hunt.RX["vpn_app"].search("Zscaler Private Access")
    assert not hunt.RX["vpn_app"].search("Workday")


def test_auth0_mfa_path_pattern():
    rx = hunt.RX["auth0_mfa_path"]
    for p in ("/api/v2/users/auth0|abc/authenticators", "/api/v2/users/x/multifactor/actions/invalidate-remember-browser",
              "/api/v2/tickets/password-change", "/api/v2/guardian/enrollments/abc",
              "/api/v2/users/x/authentication-methods"):
        assert rx.search(p), p
    for p in ("/api/v2/clients/abc", "/api/v2/users", "/api/v2/users/x/roles"):
        assert not rx.search(p), p


def test_jwt_alg_none_strings_really_decode_to_alg_none():
    import base64
    rule = yaml.safe_load((SIGMA / "web_ounc103_jwt_alg_none.yml").read_text())
    for s in rule["detection"]["selection"]["cs-uri-query|contains"]:
        # The prefixes stop mid-character; pad and decode what is complete.
        chunk = s[: len(s) - len(s) % 4]
        decoded = base64.urlsafe_b64decode(chunk).decode()
        # A 17-character prefix decodes to '{"alg":"non'; the next character completes "none".
        assert '"alg"' in decoded and decoded.replace(" ", "").endswith(('"non', '"none')), (s, decoded)
    rules = (REPO / "rules/suricata/o-unc-103.rules").read_text()
    for s in rule["detection"]["selection"]["cs-uri-query|contains"]:
        assert s in rules
