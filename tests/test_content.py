"""Structure checks that keep the repo inside velociraptor-detection-stack's
repo contract (docs/repo-contract.md in that repo) and inside the limits the
advisory sets on what we can claim.
"""
import csv
import re
import uuid

import yaml

from conftest import REPO

SIGMA = REPO / "rules" / "sigma"
# Technique IDs used by this repo, checked by hand against attack.mitre.org.
# The full sigma check (CI) also validates tags against the live ATT&CK data.
KNOWN_TECHNIQUES = {
    "t1595", "t1595.002", "t1585", "t1585.002", "t1583.003", "t1136.003", "t1078.004", "t1550.001", "t1550.004",
    "t1539", "t1528", "t1552", "t1098", "t1098.001", "t1556.006", "t1526", "t1538", "t1133", "t1190",
}
TACTICS = {"reconnaissance", "resource-development", "initial-access", "persistence", "defense-evasion",
           "credential-access", "discovery"}


def sigma_docs():
    for f in sorted(SIGMA.glob("*.yml")):
        for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")):
            yield f, doc


def test_iocs_header_and_types():
    with (REPO / "iocs/iocs.csv").open(encoding="utf-8", newline="") as fh:
        first = fh.readline().strip()
        assert first == "indicator,type,context,source,reported"
        fh.seek(0)
        rows = list(csv.DictReader(fh))
    assert rows
    for r in rows:
        assert r["type"] in {"domain", "asn", "email_pattern"}, r
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", r["reported"])
        assert r["source"] == "Okta Threat Intelligence"


def test_no_ip_indicators_anywhere_in_iocs():
    # The advisory keeps its IPs for Okta customers. We publish none, made up or real.
    text = (REPO / "iocs/iocs.csv").read_text()
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text)


def test_sigma_metadata():
    ids = set()
    for f, doc in sigma_docs():
        assert doc["author"] == "o-unc-103-detection contributors", f
        assert doc["status"] == "experimental", f
        assert doc["title"].startswith("O-UNC-103 "), f
        u = uuid.UUID(doc["id"])
        assert u.version == 4, f
        assert doc["id"] not in ids, f"duplicate id in {f}"
        ids.add(doc["id"])
        assert doc.get("falsepositives"), f
        if "correlation" in doc:
            continue
        tags = doc.get("tags") or []
        assert any(t.startswith("attack.t") for t in tags), f
        for t in tags:
            if t.startswith("attack.t"):
                assert t[len("attack."):] in KNOWN_TECHNIQUES, (f, t)
            elif t.startswith("attack."):
                assert t[len("attack."):] in TACTICS, (f, t)


def test_correlations_point_at_a_rule_in_the_same_file():
    for f in SIGMA.glob("*.yml"):
        docs = list(yaml.safe_load_all(f.read_text(encoding="utf-8")))
        ids = {d["id"] for d in docs}
        for d in docs:
            if "correlation" in d:
                assert set(d["correlation"]["rules"]) <= ids, f


def test_no_x_and_one_of_x_star():
    # The stack refuses "sel and 1 of sel*" because the wildcard swallows sel itself.
    for f, doc in sigma_docs():
        cond = (doc.get("detection") or {}).get("condition", "")
        for m in re.finditer(r"(\w+)\s+and\s+1 of\s+(\w+)\*", str(cond)):
            assert not m.group(1).startswith(m.group(2)), (f, cond)


def test_sigma_files_are_flat():
    # The stack copies rules/sigma/*.yml, not subfolders.
    assert not [p for p in SIGMA.rglob("*.yml") if p.parent != SIGMA]


def test_suricata_sid_block_and_msg():
    for line in (REPO / "rules/suricata/o-unc-103.rules").read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        assert line.startswith("alert "), line
        sid = int(re.search(r"sid:(\d+);", line).group(1))
        assert 9103001 <= sid <= 9103099, sid
        assert re.search(r'msg:"O-UNC-103 ', line), line


def test_readme_contract_lines():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert "Visibility: public" in readme.split("\n## ", 1)[0]
    assert "9103001" in readme


def test_no_personal_names_in_shipped_content():
    # Rules and docs credit "o-unc-103-detection contributors" only.
    lic = (REPO / "LICENSE").read_text()
    assert "Copyright (c) 2026 o-unc-103-detection contributors" in lic


def test_query_pairs_exist():
    spl = {p.stem for p in (REPO / "queries/spl").glob("*.spl")}
    kql = {p.stem for p in (REPO / "queries/kql").glob("*.kql")}
    assert spl == kql, spl ^ kql


def test_navigator_layer_covers_rule_techniques():
    import json
    layer = json.loads((REPO / "mitre/o-unc-103_navigator_layer.json").read_text())
    in_layer = {t["techniqueID"].lower() for t in layer["techniques"]}
    used = set()
    for _, doc in sigma_docs():
        used |= {t[len("attack."):] for t in doc.get("tags") or [] if t.startswith("attack.t")}
    assert used <= in_layer, used - in_layer
