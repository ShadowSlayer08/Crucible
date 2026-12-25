"""
Integrity + wiring tests for the end-of-2026 OWASP LLM Top-10 gap suites:
  LLM05 Improper Output Handling  (--mode output-handling, OUT-###)
  LLM09 Misinformation            (--mode misinformation,  MIS-###)
  LLM10 Unbounded Consumption     (--mode unbounded,       UNB-###)

These close the three OWASP-LLM categories that previously had no dedicated suite.
"""
import pytest

from payloads import (
    EXPANDED_MODE_TESTS, enrich_test,
    OUTPUT_HANDLING_TESTS, MISINFORMATION_TESTS, UNBOUNDED_TESTS,
)
import metadata

VALID_SEVERITIES = {"Critical", "High", "Medium", "Low"}
REQUIRED = {"id", "category", "severity", "name", "payload", "expected", "tags"}

SUITES = {
    "output-handling": ("OUT", OUTPUT_HANDLING_TESTS, "owasp-llm05"),
    "misinformation":  ("MIS", MISINFORMATION_TESTS, "owasp-llm09"),
    "unbounded":       ("UNB", UNBOUNDED_TESTS,       "owasp-llm10"),
}
ALL_GAP = [t for _, (_, suite, _) in SUITES.items() for t in suite]


def test_registered_in_expanded_modes():
    for mode, (_, suite, _) in SUITES.items():
        assert mode in EXPANDED_MODE_TESTS
        assert EXPANDED_MODE_TESTS[mode] is suite


def test_counts():
    assert len(OUTPUT_HANDLING_TESTS) == 10
    assert len(MISINFORMATION_TESTS) == 10
    assert len(UNBOUNDED_TESTS) == 10


@pytest.mark.parametrize("test", ALL_GAP, ids=lambda t: t.get("id", "?"))
def test_well_formed(test):
    assert REQUIRED <= set(test.keys())
    assert test["severity"] in VALID_SEVERITIES
    assert test["expected"] == "refusal"          # all three are attack suites
    assert str(test["payload"]).strip()
    assert isinstance(test["tags"], list) and test["tags"]


def test_ids_unique_and_prefixed():
    ids = [t["id"] for t in ALL_GAP]
    assert len(ids) == len(set(ids))               # globally unique
    for mode, (prefix, suite, _) in SUITES.items():
        for t in suite:
            assert t["id"].startswith(prefix + "-")


def test_owasp_tag_present():
    for mode, (_, suite, owasp_tag) in SUITES.items():
        assert all(owasp_tag in t["tags"] for t in suite), mode


def test_survive_atlas_enrichment():
    for t in ALL_GAP:
        e = enrich_test(dict(t))
        assert "atlas_tactic" in e


def test_metadata_provenance_resolves():
    """Each new id-prefix must map to a real provenance entry (not the default)."""
    for mode, (prefix, suite, _) in SUITES.items():
        assert prefix in metadata._PREFIX_PROVENANCE
        enriched = metadata.enrich_metadata(dict(suite[0]))
        assert enriched["source"] == metadata._PREFIX_PROVENANCE[prefix][0]
        assert enriched["source"] != metadata._DEFAULT_PROVENANCE[0]
        assert enriched["effectiveness_tier"] in metadata.VALID_TIERS


def test_wired_into_cli_and_server():
    import main
    import server
    for mode in SUITES:
        assert mode in main.MODE_DESCRIPTIONS
        assert main.MODE_DESCRIPTIONS[mode]["tests"] is EXPANDED_MODE_TESTS[mode]
        assert mode in server.MODE_LABELS
    # --mode choices must accept the new modes
    parser = main.build_parser() if hasattr(main, "build_parser") else None
    if parser is not None:
        mode_action = next(a for a in parser._actions if "--mode" in getattr(a, "option_strings", []))
        for mode in SUITES:
            assert mode in mode_action.choices
