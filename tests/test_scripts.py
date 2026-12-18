"""The helper scripts: the mail.tm domain updater (offline, from a saved
response) and the query validator (catches a broken regex)."""
import json
import shutil
import subprocess
import sys

import update_mailtm_domains as upd
from conftest import REPO


def test_domains_from_api_accepts_jsonld_and_plain_list():
    jsonld = {"hydra:member": [{"domain": "Example-Disposable.test", "isActive": True},
                               {"domain": "inactive.test", "isActive": False},
                               {"domain": "bad domain;drop", "isActive": True}]}
    assert upd.domains_from_api(jsonld) == ["example-disposable.test"]
    assert upd.domains_from_api([{"domain": "a1b2.test"}]) == ["a1b2.test"]


def test_update_merges_without_duplicates(tmp_path):
    lookup = tmp_path / "lookup.csv"
    shutil.copy(REPO / "iocs/lookups/ounc103_disposable_domains.csv", lookup)
    saved = tmp_path / "resp.json"
    saved.write_text(json.dumps({"hydra:member": [{"domain": "mail.tm"}, {"domain": "rotated-example.test"}]}))
    assert upd.main(["--from-file", str(saved), "--lookup", str(lookup)]) == 0
    assert upd.main(["--from-file", str(saved), "--lookup", str(lookup)]) == 0
    lines = lookup.read_text().splitlines()
    assert lines[0] == "domain,is_disposable,source,retrieved"
    assert sum(1 for l in lines if l.startswith("rotated-example.test,")) == 1
    assert sum(1 for l in lines if l.startswith("mail.tm,")) == 1


def test_validate_queries_passes_on_repo():
    r = subprocess.run([sys.executable, str(REPO / "scripts/validate_queries.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_validate_queries_catches_broken_regex(tmp_path):
    copy = tmp_path / "repo"
    shutil.copytree(REPO / "queries", copy / "queries")
    shutil.copytree(REPO / "scripts", copy / "scripts")
    bad = copy / "queries/kql/01_okta_disposable_or_probe_signup.kql"
    bad.write_text(bad.read_text().replace(r'@"^(zzz.*|i[0-9]+|.*pentest.*)$"', r'@"^(zzz.*|i[0-9]+"'))
    r = subprocess.run([sys.executable, str(copy / "scripts/validate_queries.py")], capture_output=True, text=True)
    assert r.returncode == 1 and "BAD REGEX" in r.stdout, r.stdout


def test_check_docs_passes():
    r = subprocess.run([sys.executable, str(REPO / "scripts/check_docs.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout
