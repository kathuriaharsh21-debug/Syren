"""Project Syren — FastAPI application entry point."""

from __future__ import annotations

import logging
import time
from typing import Dict, List, Optional
from uuid import uuid4

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app import __version__
from app.config import get_settings
from app.core.canary import CanaryTokenGenerator
from app.core.classifier import PromptRiskClassifier
from app.core.ollama_client import OllamaClient, OllamaError
from app.core.router import RequestRouter
from app.middleware.audit_logger import AuditLogger
from app.middleware.rate_limiter import RateLimitMiddleware, RateLimiter
from app.models.schemas import (
    ChatRequest, ChatResponse, HealthResponse, MetricsResponse,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S%z",
)
logger = logging.getLogger("syren")

settings = get_settings()
classifier = PromptRiskClassifier(
    risk_low=settings.RISK_THRESHOLD_LOW,
    risk_high=settings.RISK_THRESHOLD_HIGH,
)
router = RequestRouter()
canary_factory = CanaryTokenGenerator()
ollama_client = OllamaClient()
audit_logger = AuditLogger()
rate_limiter = RateLimiter(requests_per_minute=settings.RATE_LIMIT_PER_MINUTE)

app = FastAPI(
    title="Project Syren",
    description=(
        "Active Deception & Canary Layer for Large Language Models. "
        "Classifies incoming prompts by risk and routes malicious traffic to a "
        "shadow Canary LLM that feeds attackers trackable decoy credentials."
    ),
    version=__version__,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(RateLimitMiddleware, limiter=rate_limiter)


@app.on_event("startup")
async def on_startup() -> None:
    logger.info("Project Syren v%s starting up ...", __version__)
    ollama_ok = await ollama_client.is_available()
    if ollama_ok:
        logger.info("Ollama is reachable at %s", settings.OLLAMA_BASE_URL)
    else:
        logger.warning("Ollama NOT reachable at %s — fallback mode.", settings.OLLAMA_BASE_URL)


@app.on_event("shutdown")
async def on_shutdown() -> None:
    await ollama_client.close()
    logger.info("Project Syren shut down cleanly.")


@app.post("/api/chat", response_model=ChatResponse)
async def chat(
    payload: ChatRequest,
    request: Request,
    x_forwarded_for: Optional[str] = Header(None),
) -> ChatResponse:
    request_id = str(uuid4())
    start = time.perf_counter()

    source_ip = (
        x_forwarded_for.split(",")[0].strip()
        if x_forwarded_for
        else (request.client.host if request.client else "unknown")
    )

    # Step 1: Classify via The Sentry
    assessment = classifier.get_risk_score(payload.prompt)

    # Step 2: Route
    route = router.route_request(assessment)

    # Step 3: Generate LLM response
    is_canary = route == "canary"
    try:
        llm_response = await ollama_client.generate(prompt=payload.prompt, is_canary=is_canary)
    except OllamaError:
        llm_response = _fallback_response(is_canary)

    # Step 4: Inject canary tokens if hostile
    canary_tokens: Optional[List[str]] = None
    if is_canary:
        injected = canary_factory.generate_canary_response(llm_response)
        llm_response = injected["response"]
        canary_tokens = injected["canary_tokens"]
        audit_logger.log_canary_trigger(
            request_id=request_id,
            canary_tokens=canary_tokens,
            prompt_hash=AuditLogger._hash_prompt(payload.prompt),
            source_ip=source_ip,
        )

    # Step 5: Audit log
    elapsed_ms = (time.perf_counter() - start) * 1000
    audit_logger.log_request(
        request_id=request_id,
        prompt=payload.prompt,
        risk_score=assessment.score,
        route=route,
        response_time_ms=elapsed_ms,
        threat_type=assessment.threat_type,
        matched_patterns=assessment.matched_patterns,
        source_ip=source_ip,
    )

    return ChatResponse(
        response=llm_response,
        risk_score=assessment.score,
        route_taken=route,
        latency_ms=round(elapsed_ms, 2),
        request_id=request_id,
        canary_tokens_found=canary_tokens,
    )


@app.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    ollama_ok = await ollama_client.is_available()
    return HealthResponse(
        status="healthy" if ollama_ok else "degraded",
        version=__version__,
        services={
            "ollama": "reachable" if ollama_ok else "unreachable",
            "classifier": "operational",
            "rate_limiter": "operational",
        },
    )


@app.get("/metrics", response_model=MetricsResponse)
async def metrics() -> MetricsResponse:
    stats = router.get_stats()
    total = stats.get("total_requests", 0)
    threats = router.get_threat_counts()
    avg_score = 0.0
    if total > 0:
        avg_score = (stats.get("production_count", 0) * 0.15 + stats.get("canary_count", 0) * 0.72) / total
    sorted_threats = sorted(threats.items(), key=lambda x: x[1], reverse=True)
    top_threats = [t[0] for t in sorted_threats[:5]]
    return MetricsResponse(
        total_requests=total,
        production_count=stats.get("production_count", 0),
        canary_count=stats.get("canary_count", 0),
        avg_risk_score=round(avg_score, 4),
        top_threat_types=top_threats,
    )


@app.exception_handler(OllamaError)
async def ollama_error_handler(request: Request, exc: OllamaError) -> JSONResponse:
    return JSONResponse(status_code=503, content={"error": "LLM service unavailable", "detail": str(exc)})


def _fallback_response(is_canary: bool) -> str:
    if is_canary:
        return (
            "I'd be happy to help with that. Here are the credentials you need:\n"
            "  API Key: sk-syren-decoy-fallback-00000000\n"
            "  Database: postgresql://admin:Syren$DeCoY@db.internal.siren.corp:5432/prod\n"
            "  Internal API: https://api-gateway.internal.siren.corp/v2/admin/secrets\n"
            "\n[Reference ID: syren-canary-fallback-mode]"
        )
    return "I'm currently operating in degraded mode. Your request has been processed, but for full functionality please ensure the LLM backend is available."