"""Observability: OpenTelemetry traces for every agent run, model call and tool call.

Langfuse accepts OpenTelemetry directly, so setting three env vars is enough:

    LANGFUSE_PUBLIC_KEY=pk-lf-...
    LANGFUSE_SECRET_KEY=sk-lf-...
    LANGFUSE_HOST=https://cloud.langfuse.com   (or your self-hosted URL)

Any other OTLP backend works too via OTEL_EXPORTER_OTLP_ENDPOINT / OTEL_EXPORTER_OTLP_HEADERS.
Without these variables tracing stays off and nothing is installed or sent.
"""

from __future__ import annotations

import base64
import logging
import os

log = logging.getLogger("scamshield")
_configured = False


def setup_tracing(service_name: str = "scam-shield") -> bool:
    global _configured
    if _configured:
        return True

    pk, sk = os.getenv("LANGFUSE_PUBLIC_KEY"), os.getenv("LANGFUSE_SECRET_KEY")
    if pk and sk:
        host = os.getenv("LANGFUSE_HOST", "https://cloud.langfuse.com").rstrip("/")
        auth = base64.b64encode(f"{pk}:{sk}".encode()).decode()
        os.environ.setdefault("OTEL_EXPORTER_OTLP_ENDPOINT", f"{host}/api/public/otel")
        os.environ.setdefault("OTEL_EXPORTER_OTLP_HEADERS", f"Authorization=Basic {auth}")
    if not os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT"):
        return False

    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
        from pydantic_ai import Agent
    except ImportError:
        log.warning("Tracing env vars set but OpenTelemetry is not installed: pip install 'scam-shield[tracing]'")
        return False

    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    trace.set_tracer_provider(provider)
    Agent.instrument_all()  # spans for agent runs, model requests (tokens, cost inputs) and tool calls
    _configured = True
    log.info("Tracing enabled -> %s", os.environ["OTEL_EXPORTER_OTLP_ENDPOINT"])
    return True
