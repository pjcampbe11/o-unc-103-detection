"""YARA rules: compile, hit generated secrets, miss look-alikes, and do not hit
anything in the repo itself (the stack's contract).

Fixtures with token-shaped strings are generated here in a temp folder and
never written into the repo, so GitHub secret scanning has nothing to block.
"""
import random
import string

import pytest

yara = pytest.importorskip("yara")
from conftest import REPO  # noqa: E402

RULES = REPO / "rules" / "yara" / "ounc103_exposed_identity_secrets.yar"
ALPHABET = string.ascii_letters + string.digits + "_-"


def rand(n):
    rng = random.Random(1031)          # fixed seed: same fake values every run
    return "".join(rng.choice(ALPHABET) for _ in range(n))


@pytest.fixture(scope="module")
def rules():
    return yara.compile(filepath=str(RULES))


def names(rules, data: str):
    return {m.rule for m in rules.match(data=data.encode())}


def test_rule_names_are_prefixed(rules):
    for r in rules:
        assert r.identifier.startswith("OUNC103_")


def test_okta_token_forms(rules):
    tok = "00" + rand(40)
    assert "OUNC103_Okta_SSWS_Token_In_File" in names(rules, f"curl -H 'Authorization: SSWS {tok}' https://x")
    assert "OUNC103_Okta_SSWS_Token_In_File" in names(rules, f"OKTA_API_TOKEN={tok}\n")
    assert "OUNC103_Okta_SSWS_Token_In_File" in names(rules, f'okta.client.token: "{tok}"')


def test_okta_lookalikes_do_not_match(rules):
    assert not names(rules, "Authorization: SSWS ${OKTA_API_TOKEN}")          # placeholder, no token
    assert not names(rules, "SSWS 00" + rand(20))                               # too short
    assert not names(rules, "OKTA_API_TOKEN=<your token here>")


def test_auth0_secret_needs_tenant_domain(rules):
    sec = rand(64)
    with_domain = f"AUTH0_DOMAIN=acme-prod.us.auth0.com\nAUTH0_CLIENT_SECRET={sec}\n"
    assert "OUNC103_Auth0_Client_Secret_In_File" in names(rules, with_domain)
    assert not names(rules, f"CLIENT_SECRET={sec}\n")                         # generic secret, no Auth0 context
    assert not names(rules, "AUTH0_DOMAIN=acme.auth0.com\nAUTH0_CLIENT_SECRET=changeme\n")


def test_repo_does_not_match_its_own_rules(rules):
    hits = []
    for f in REPO.rglob("*"):
        if f.is_file() and ".git" not in f.parts and "fixtures" not in f.parts and f.stat().st_size < 5_000_000:
            m = rules.match(data=f.read_bytes())
            if m:
                hits.append((str(f.relative_to(REPO)), [x.rule for x in m]))
    assert not hits, hits
