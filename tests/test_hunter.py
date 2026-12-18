"""The offline hunter finds every planted O-UNC-103 behaviour in the synthetic
fixtures, and stays quiet on the benign events mixed in with them.

The fixtures are made up: IPs come from the documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24), users are @example.* or @mail.tm test names.
They are not taken from the advisory, which keeps its IP indicators for Okta
customers only.
"""
import json

import ounc103_hunt as hunt
from conftest import FIXTURES


def run(capsys, *extra):
    files = [str(FIXTURES / "okta_system_log_synthetic.jsonl"), str(FIXTURES / "auth0_logs_synthetic.jsonl")]
    code = hunt.main([*extra, *files])
    lines = [json.loads(l) for l in capsys.readouterr().out.splitlines() if l.strip()]
    return code, lines


def checks(findings):
    return {f["check"] for f in findings}


def by(findings, check):
    return [f for f in findings if f["check"] == check]


def test_every_check_fires(capsys):
    code, found = run(capsys, "--admins", str(FIXTURES / "admins.txt"))
    assert code == 1
    expected = {
        "okta_disposable_or_probe_signup", "okta_oauth_mismatched_redirect_uri", "okta_oauth_probe_burst",
        "okta_reported_asn", "okta_client_secret_read", "okta_api_token_created", "okta_user_created_by_api_token",
        "okta_client_credentials_many_clients", "okta_privileged_reset", "okta_sensitive_app_assignment",
        "okta_unauth_app_access_burst", "okta_vpn_app_interest", "okta_session_os_change",
        "okta_service_account_session_no_mfa", "okta_recon_to_access_chain",
        "auth0_disposable_or_probe_signup", "auth0_client_credentials_spray", "auth0_management_secret_read",
        "auth0_management_user_or_mfa_change", "auth0_secret_read_then_m2m",
    }
    assert expected <= checks(found), expected - checks(found)


def test_benign_events_stay_quiet(capsys):
    _, found = run(capsys, "--admins", str(FIXTURES / "admins.txt"))
    text = json.dumps(found)
    # Normal user with MFA, help-desk reset of a non-admin, HR-created hire, real customer sign-up.
    for benign in ("jane.doe@example.com", "bob.smith@example.com", "new.hire@example.com", "real.customer@example.com"):
        assert benign not in text, benign
    # Auth0 client update is not a user/MFA change.
    assert not [f for f in by(found, "auth0_management_user_or_mfa_change") if "clients" in f["key"]]


def test_recon_chain_measures_the_gap_between_waves(capsys):
    _, found = run(capsys)
    chain = by(found, "okta_recon_to_access_chain")
    assert len(chain) == 1
    # The fixture's second wave starts 36 hours after the first sign-up, as in the advisory.
    assert chain[0]["gap_hours"] == 36.0
    assert chain[0]["key"] == "AS152194"


def test_redirect_mismatch_is_rolled_up_per_ip(capsys):
    _, found = run(capsys)
    rows = {f["key"]: f for f in by(found, "okta_oauth_mismatched_redirect_uri")}
    assert rows["203.0.113.10"]["clients"] == 6
    assert rows["192.0.2.70"]["clients"] == 1     # the lone developer typo is visible but small


def test_privileged_reset_needs_watchlist_or_token(capsys):
    _, without = run(capsys)
    assert not by(without, "okta_privileged_reset")
    _, with_admins = run(capsys, "--admins", str(FIXTURES / "admins.txt"))
    assert [f["key"] for f in by(with_admins, "okta_privileged_reset")] == ["it.admin@example.com"]


def test_thresholds_can_be_raised(capsys):
    _, found = run(capsys, "--burst-apps", "50", "--probe-clients", "50")
    assert not by(found, "okta_unauth_app_access_burst")
    assert not by(found, "okta_client_credentials_many_clients")
    assert not by(found, "auth0_client_credentials_spray")


def test_json_array_input_and_empty_file(tmp_path, capsys):
    events = [json.loads(l) for l in (FIXTURES / "okta_system_log_synthetic.jsonl").read_text().splitlines()]
    arr = tmp_path / "okta.json"
    arr.write_text(json.dumps(events))
    empty = tmp_path / "empty.json"
    empty.write_text("")
    assert hunt.main([str(arr), str(empty)]) == 1
    capsys.readouterr()
    assert hunt.main([str(empty)]) == 0


def test_bad_input_exit_code(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert hunt.main([str(bad)]) == 2
