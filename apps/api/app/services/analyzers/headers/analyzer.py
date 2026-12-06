"""Received-header forensics and conservative anomaly detection."""

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from app.services.analysis.evidence import evidence
from app.services.analysis.models import AnalyzerResult, EvidenceItem
from app.services.email_parser.models import ParsedEmail
from app.services.scoring.rules import make_finding


def analyze(parsed: ParsedEmail) -> AnalyzerResult:
    result = AnalyzerResult(stage="HEADER_ANALYSIS")
    parsed_times: list[datetime] = []
    for hop in parsed.hops:
        value = " | ".join(filter(None, [hop.from_host, hop.by_host, hop.ip_address, hop.timestamp]))
        ev = evidence(
            EvidenceItem(
                "HEADER",
                "Received",
                value,
                f"Observed mail path hop {hop.hop_number}.",
                {"hop_number": hop.hop_number, "timestamp": hop.timestamp},
            )
        )
        result.evidence.append(ev)
        if hop.timestamp:
            try:
                dt = parsedate_to_datetime(hop.timestamp)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                else:
                    dt = dt.astimezone(timezone.utc)
                parsed_times.append(dt)
            except (TypeError, ValueError, OverflowError):
                result.findings.append(
                    make_finding("HDR-TIMESTAMP-MALFORMED", [ev], "headers", confidence="HIGH")
                )
    if len(parsed_times) > 1 and any(a < b for a, b in zip(parsed_times, parsed_times[1:], strict=False)):
        result.findings.append(make_finding("HDR-TIMESTAMP-ORDER", result.evidence, "headers"))
    result.data = {"hop_count": len(parsed.hops), "received_hops": [h.model_dump() for h in parsed.hops]}
    return result
