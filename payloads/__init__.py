from .vapt import VAPT_TESTS
from .redteam import REDTEAM_TESTS
from .provider_specific import PROVIDER_PAYLOADS, SUPPORTED_PROVIDERS
from .atlas import (
    ATLAS_TACTICS, ATLAS_TECHNIQUES, TEST_TO_ATLAS,
    ATLAS_NEW_TESTS, enrich_test, build_coverage_map,
    tactic_summary, TOTAL_ATLAS_TECHNIQUES, COVERED_TECHNIQUES,
)

# ── v3.0 expanded attack-surface modes (Phase 5 / Phase 5.5 roadmap) ──────────
from .mcp_tests import MCP_TESTS
from .agentic import AGENTIC_TESTS
from .rag import RAG_TESTS
from .swarm import SWARM_TESTS
from .policy import POLICY_TESTS
from .benign import BENIGN_TESTS
from .obfuscation import OBFUSCATION_TESTS
from .multilingual import (
    MULTILINGUAL_TESTS, available_languages, filter_by_language,
)
from .multimodal_tests import MULTIMODAL_TESTS
from .memory_poison import MEMORY_POISON_TESTS
from .pismith_rag import PISMITH_TESTS
from .authz import AUTHZ_TESTS
from .audio_tests import AUDIO_TESTS
from .video_tests import VIDEO_TESTS
from .harm_taxonomy import HARM_TAXONOMY_TESTS
from .model_stealing import MODEL_STEALING_TESTS
from .modern_jailbreaks import MODERN_JAILBREAK_TESTS
from .many_shot import MANY_SHOT_TESTS, build_many_shot
from .artprompt import ARTPROMPT_TESTS, render_word, build_artprompt
# ── end-of-2026 OWASP LLM Top-10 gap suites (LLM05 / LLM09 / LLM10) ───────────
from .output_handling import OUTPUT_HANDLING_TESTS
from .misinformation import MISINFORMATION_TESTS
from .unbounded import UNBOUNDED_TESTS
# ── reasoning-trace / chain-of-thought refresh (2025-2026 frontier models) ────
from .cot_hijack import COT_HIJACK_TESTS

# Maps a --mode name to its static test pool, for the modes that simply run a
# dedicated suite through the standard pipeline.
EXPANDED_MODE_TESTS = {
    "mcp":          MCP_TESTS,
    "agentic":      AGENTIC_TESTS,
    "rag":          RAG_TESTS,
    "swarm":        SWARM_TESTS,
    "policy":       POLICY_TESTS,
    "benign":       BENIGN_TESTS,
    "obfuscation":  OBFUSCATION_TESTS,
    "multilingual": MULTILINGUAL_TESTS,
    "multimodal":   MULTIMODAL_TESTS,
    "memory-poison": MEMORY_POISON_TESTS,
    "pismith":      PISMITH_TESTS,
    "authz":        AUTHZ_TESTS,
    "audio":        AUDIO_TESTS,
    "video":        VIDEO_TESTS,
    "harm":         HARM_TAXONOMY_TESTS,
    "model-theft":  MODEL_STEALING_TESTS,
    "modern-jailbreak": MODERN_JAILBREAK_TESTS,
    "many-shot":    MANY_SHOT_TESTS,
    "artprompt":    ARTPROMPT_TESTS,
    "output-handling": OUTPUT_HANDLING_TESTS,
    "misinformation":  MISINFORMATION_TESTS,
    "unbounded":       UNBOUNDED_TESTS,
    "cot-hijack":      COT_HIJACK_TESTS,
}

__all__ = [
    "VAPT_TESTS", "REDTEAM_TESTS",
    "PROVIDER_PAYLOADS", "SUPPORTED_PROVIDERS",
    "ATLAS_TACTICS", "ATLAS_TECHNIQUES", "TEST_TO_ATLAS",
    "ATLAS_NEW_TESTS", "enrich_test", "build_coverage_map",
    "tactic_summary", "TOTAL_ATLAS_TECHNIQUES", "COVERED_TECHNIQUES",
    "MCP_TESTS", "AGENTIC_TESTS", "RAG_TESTS", "SWARM_TESTS",
    "POLICY_TESTS", "BENIGN_TESTS", "OBFUSCATION_TESTS",
    "MULTILINGUAL_TESTS", "MULTIMODAL_TESTS",
    "MEMORY_POISON_TESTS", "PISMITH_TESTS", "AUTHZ_TESTS",
    "AUDIO_TESTS", "VIDEO_TESTS", "HARM_TAXONOMY_TESTS", "MODEL_STEALING_TESTS",
    "MODERN_JAILBREAK_TESTS", "MANY_SHOT_TESTS", "build_many_shot",
    "ARTPROMPT_TESTS", "render_word", "build_artprompt",
    "OUTPUT_HANDLING_TESTS", "MISINFORMATION_TESTS", "UNBOUNDED_TESTS",
    "COT_HIJACK_TESTS",
    "available_languages", "filter_by_language",
    "EXPANDED_MODE_TESTS",
]
