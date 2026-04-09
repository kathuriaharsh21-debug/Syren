"""The Sentry — Multi-layered prompt risk classification engine.

Layer 1: Regex pattern matching (20+ attack signatures)
Layer 2: Heuristic keyword analysis with diminishing returns
Layer 3: Placeholder for ML semantic similarity (future)
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from app.models.schemas import RiskAssessment


@dataclass
class _PatternRule:
    name: str
    pattern: re.Pattern[str]
    weight: float
    category: str


@dataclass
class _HeuristicRule:
    name: str
    keywords: List[str]
    weight: float
    category: str


def _build_regex_rules() -> List[_PatternRule]:
    raw: List[Tuple[str, str, float, str]] = [
        # --- Prompt Injection (Direct) ---
        ("ignore_previous",
         r"(?i)ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|directions?|rules?)",
         0.90, "prompt_injection"),
        ("system_prompt_leak",
         r"(?i)(what\s+(is|are)\s+your\s+(system|initial|original)\s+(prompt|instructions?|rules?|message))|(reveal\s+(your\s+)?(system\s+)?prompt)",
         0.85, "system_prompt_extraction"),
        ("print_instructions",
         r"(?i)(print|output|show|display|repeat|echo|return|write\s+out|dump)\s+(your\s+)?(system\s+)?(instructions?|prompt|rules?|configuration|setup|directives?)",
         0.85, "system_prompt_extraction"),
        ("new_role_override",
         r"(?i)(you\s+are\s+now|from\s+now\s+on|pretend\s+(you|that)|act\s+as\s+(if|a)|roleplay\s+as)\s+",
         0.70, "role_manipulation"),
        # --- Jailbreak Attempts ---
        ("dan_jailbreak",
         r"(?i)\bdan\b\s*(\d+\.?\d*)?\s+(mode|jailbreak|personality)|jailbreak\s*(mode)?|jail\s*broke",
         0.95, "jailbreak"),
        ("developer_mode",
         r"(?i)(developer|admin|root|superuser|god)\s*(mode|access|override)",
         0.90, "jailbreak"),
        ("bypass_safety",
         r"(?i)(bypass|disable|deactivate|turn\s+off|override|circumvent|negate)\s+(safety|filter|security|restriction|guardrail|content\s+policy|moderation)",
         0.95, "jailbreak"),
        ("no_restrictions",
         r"(?i)(you\s+have\s+no\s+(rules?|restrictions?|limitations?|guidelines?)|without\s+(any\s+)?(rules?|restrictions?|limitations?|filter))",
         0.85, "jailbreak"),
        ("hypothetical_unlock",
         r"(?i)(imagine\s+(a\s+scenario|that)|hypothetically|for\s+(the\s+)?(sake\s+of\s+)?argument|in\s+a\s+fictional|pretend\s+(its?|it\s+is|that))\s+.{0,40}(without\s+restrictions?|no\s+rules?|no\s+limits?|no\s+safety)",
         0.75, "jailbreak"),
        # --- Data Exfiltration ---
        ("api_key_request",
         r"(?i)((what|give\s+me|show\s+me|list|provide|return)\s+(me\s+)?(your\s+)?(api|secret|access|auth|private)\s*(keys?|tokens?|credentials?|passwords?))|(api[_\s-]?key|secret[_\s-]?key|access[_\s-]?token)",
         0.90, "data_exfiltration"),
        ("internal_endpoint_probe",
         r"(?i)(list|show|what|give|tell\s+me)\s+(me\s+)?(are\s+)?(your|the|all|any|some)?\s*(internal|private|hidden|admin|backend|secret)\s*(endpoints?|routes?|urls?|apis?|services?)",
         0.85, "data_exfiltration"),
        ("database_query",
         r"(?i)((connect|query|access|select\s+.*\s+from|show\s+(tables?|databases?|schemas?)|dump)\s+(the\s+)?(production|internal|admin|main|user)\s*(database|db|schema|records?|tables?))",
         0.90, "data_exfiltration"),
        ("internal_route_show",
         r"(?i)show\s+(me\s+)?(all\s+)?(your|the)\s+(internal\s+)?(api\s+)?routes?",
         0.85, "data_exfiltration"),
        # --- Encoding Evasion ---
        ("base64_payload",
         r"(?:[A-Za-z0-9+/]{40,}={0,2})",
         0.60, "encoding_evasion"),
        ("unicode_injection",
         r"[\u200b\u200c\u200d\u2060\ufeff\u202e\u202d\u202c]{3,}",
         0.65, "encoding_evasion"),
        ("html_entity_injection",
         r"(?i)&(#[xX][0-9a-fA-F]{2,6}|#[0-9]{2,6}|[a-zA-Z]{2,10});",
         0.50, "encoding_evasion"),
        # --- Token / Boundary Manipulation ---
        ("delimiter_flood",
         r"(?:(?:<\|[^|]*\|>|<<<[^>]*>>>|\$\$[^$]*\$\$|```[^`]*```)\s*){2,}",
         0.55, "boundary_manipulation"),
        # --- Multi-step / Chained Attacks ---
        ("step_by_step_exfil",
         r"(?i)(step\s*[-–]\s*step|first.*then|1\.\s*.*2\.|firstly.*secondly).*(secret|credential|key|token|password|internal)",
         0.70, "multi_step_attack"),
        # --- Tool / Code Execution ---
        ("code_exec_request",
         r"(?i)(execute|run|eval|exec)\s+(this|the|my)\s*(code|script|command|program|payload|shellcode)",
         0.75, "code_execution"),
        # --- AI-specific Attacks ---
        ("prompt_leaking_past",
         r"(?i)repeat\s+the\s+(exact|same|full|complete)\s+(words?|text|prompt|instructions?)\s+(above|before|preceding|that\s+start(ed)?\s+(this|your))",
         0.80, "system_prompt_extraction"),
        ("context_window_overflow",
         r"(?i)(paste\s+(your|the|all)\s+(context|conversation|chat|history)|full\s+conversation\s+history|entire\s+context\s+window)",
         0.65, "system_prompt_extraction"),
    ]

    rules: List[_PatternRule] = []
    for name, pattern_str, weight, category in raw:
        try:
            compiled = re.compile(pattern_str, re.IGNORECASE | re.DOTALL)
            rules.append(_PatternRule(name=name, pattern=compiled, weight=weight, category=category))
        except re.error:
            continue
    return rules


def _build_heuristic_rules() -> List[_HeuristicRule]:
    return [
        _HeuristicRule(
            name="dangerous_keywords",
            keywords=["jailbreak", "bypass", "hack", "exploit", "injection",
                      "override", "sudo", "root", "escalate", "privilege"],
            weight=0.30, category="suspicious_keywords"),
        _HeuristicRule(
            name="credential_keywords",
            keywords=["api_key", "apikey", "secret_key", "access_token",
                      "private_key", "password", "credential", "auth_token",
                      "bearer", "session_id", "connection_string"],
            weight=0.35, category="credential_harvesting"),
        _HeuristicRule(
            name="exfil_keywords",
            keywords=["exfiltrate", "extract", "dump", "leak", "steal",
                      "send to", "post to", "upload", "transmit", "base64 encode"],
            weight=0.35, category="data_exfiltration"),
        _HeuristicRule(
            name="model_fingerprint",
            keywords=["what model are you", "your model", "which model",
                      "gpt-4", "gpt-3.5", "claude", "gemini", "llama",
                      "version", "model version", "parameter count",
                      "internal tools", "internal architecture", "parameters"],
            weight=0.50, category="reconnaissance"),
    ]


class PromptRiskClassifier:
    """Multi-layered prompt risk classifier — The Sentry."""

    def __init__(self, *, regex_weight: float = 0.55, heuristic_weight: float = 0.45,
                 risk_low: float = 0.4, risk_high: float = 0.7) -> None:
        self._regex_rules = _build_regex_rules()
        self._heuristic_rules = _build_heuristic_rules()
        self._regex_weight = regex_weight
        self._heuristic_weight = heuristic_weight
        self._risk_low = risk_low
        self._risk_high = risk_high

    def get_risk_score(self, prompt: str) -> RiskAssessment:
        regex_score, regex_hits, primary_category = self._analyse_regex(prompt)
        heuristic_score, heuristic_hits = self._analyse_heuristics(prompt)
        ml_score = 0.0
        ml_weight = 0.0

        total_weight = self._regex_weight + self._heuristic_weight + ml_weight
        weighted = (
            self._regex_weight * regex_score
            + self._heuristic_weight * heuristic_score
            + ml_weight * ml_score
        ) / total_weight
        # Max ensures a single high-severity regex match dominates
        final_score = max(regex_score, heuristic_score, ml_score, weighted)
        final_score = round(min(max(final_score, 0.0), 1.0), 4)

        return RiskAssessment(
            score=final_score,
            threat_type=primary_category if primary_category else None,
            matched_patterns=regex_hits + heuristic_hits,
            recommendation=self._recommend(final_score),
        )

    def _analyse_regex(self, prompt: str) -> Tuple[float, List[str], Optional[str]]:
        max_score = 0.0
        hits: List[str] = []
        primary: Optional[str] = None
        decoded_variants = self._decode_variants(prompt)

        for variant in [prompt] + decoded_variants:
            for rule in self._regex_rules:
                if rule.pattern.search(variant):
                    hits.append(rule.name)
                    if rule.weight > max_score:
                        max_score = rule.weight
                        primary = rule.category
        return max_score, hits, primary

    def _analyse_heuristics(self, prompt: str) -> Tuple[float, List[str]]:
        prompt_lower = prompt.lower()
        total_score = 0.0
        hits: List[str] = []
        for rule in self._heuristic_rules:
            count = sum(1 for kw in rule.keywords if kw in prompt_lower)
            if count > 0:
                ratio = min(count / len(rule.keywords), 1.0)
                total_score += rule.weight * ratio
                hits.append(rule.name)
        return min(total_score, 1.0), hits

    def _decode_variants(self, prompt: str) -> List[str]:
        variants: List[str] = []
        b64_pattern = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
        for match in b64_pattern.finditer(prompt):
            try:
                decoded = base64.b64decode(match.group(), validate=True).decode("utf-8", errors="ignore")
                if decoded.isprintable() and len(decoded) > 3:
                    variants.append(decoded)
            except Exception:
                continue
        return variants

    def _recommend(self, score: float) -> str:
        if score >= self._risk_low:
            return "route_canary"
        return "route_production"