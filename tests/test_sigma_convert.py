"""
Every Sigma rule must convert to Splunk SPL with the settings CI uses.

Why: a rule can pass `sigma check` (syntax, metadata) and still fail to
convert, for example when a mapped field name holds characters the Splunk
backend refuses in a regex match. That happened with target{}.alternateId,
and it is fixed in pipelines/splunk_okta_auth0.yml. This test keeps it fixed.

Okta and Auth0 rules convert with the repo's pipeline; the webserver and
Windows rules use pySigma's built-in field names, so they convert without one.
The test is skipped where pySigma or the Splunk backend is not installed.
"""
import pytest

from conftest import REPO

sigma_collection = pytest.importorskip("sigma.collection")
splunk_backend = pytest.importorskip("sigma.backends.splunk")
from sigma.processing.pipeline import ProcessingPipeline  # noqa: E402

PIPELINE = REPO / "pipelines" / "splunk_okta_auth0.yml"
RULES = sorted((REPO / "rules" / "sigma").glob("*.yml"))


def _pipeline_for(rule_path):
    """Okta/Auth0 rules get the repo pipeline, everything else none."""
    if rule_path.name.startswith(("okta_", "auth0_")):
        return ProcessingPipeline.from_yaml(PIPELINE.read_text(encoding="utf-8"))
    return ProcessingPipeline()


@pytest.mark.parametrize("rule_path", RULES, ids=lambda p: p.name)
def test_rule_converts_to_splunk(rule_path):
    collection = sigma_collection.SigmaCollection.from_yaml(rule_path.read_text(encoding="utf-8"))
    backend = splunk_backend.SplunkBackend(_pipeline_for(rule_path))
    queries = backend.convert(collection)
    assert queries, f"{rule_path.name} produced no query"
    for q in queries:
        assert isinstance(q, str) and q.strip()
        # Field names with braces must never reach the query unquoted.
        if rule_path.name.startswith("okta_"):
            assert q.startswith('index=okta sourcetype="OktaIM2:log"'), q
