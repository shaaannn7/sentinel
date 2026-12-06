"""SIEM & SOAR export formatters: STIX 2.1 bundles, ArcSight CEF, and Splunk/Sentinel JSONL."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import re
from typing import Any, Literal
import uuid

from app.models.email_artifact import Indicator
from app.models.investigation import Investigation
from app.services.outbound.defang import (
    bounded_risk_score,
    defang_email,
    defang_indicator_value,
    defang_text,
    extract_top_evidence,
    investigation_url,
    resolve_model_version,
    sanitize_single_line,
)

ExportFormat = Literal["stix", "cef", "jsonl"]

_SENTINEL_STIX_NS = uuid.uuid5(uuid.NAMESPACE_DNS, "sentinel.security.local")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9_.\-]+")


def _stix_ts(dt: datetime | None) -> str:
    target = dt or datetime.now(timezone.utc)
    if target.tzinfo is None:
        target = target.replace(tzinfo=timezone.utc)
    return target.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _stix_id(sdo_type: str, seed: str) -> str:
    return f"{sdo_type}--{uuid.uuid5(_SENTINEL_STIX_NS, f'{sdo_type}:{seed}')}"


def _escape_stix_pattern_literal(value: str) -> str:
    cleaned = sanitize_single_line(value, max_len=1024)
    return cleaned.replace("\\", "\\\\").replace("'", "\\'")


def _indicator_stix_pattern(ind: Indicator) -> str:
    kind = str(ind.type or "").strip().upper()
    raw = str(ind.normalized_value or ind.raw_value or "")
    escaped = _escape_stix_pattern_literal(raw)
    if kind == "URL":
        return f"[url:value = '{escaped}']"
    if kind == "DOMAIN":
        return f"[domain-name:value = '{escaped}']"
    if kind == "IP":
        sco_type = "ipv6-addr" if ":" in raw else "ipv4-addr"
        return f"[{sco_type}:value = '{escaped}']"
    if kind == "EMAIL":
        return f"[email-addr:value = '{escaped}']"
    if kind == "HASH":
        length = len(raw.strip())
        algo = "SHA-256" if length == 64 else "SHA-1" if length == 40 else "MD5" if length == 32 else "SHA-256"
        return f"[file:hashes.'{algo}' = '{escaped}']"
    return f"[x-sentinel-indicator:value = '{escaped}']"


def export_stix_bundle(investigations: list[Investigation]) -> dict[str, Any]:
    """Serialize one or more investigations and their IOCs into a STIX 2.1 Bundle without raw email bodies."""
    objects_by_id: dict[str, dict[str, Any]] = {}
    identity_id = _stix_id("identity", "sentinel-email-analyzer-v1")
    identity_ts = _stix_ts(datetime(2026, 1, 1, tzinfo=timezone.utc))
    objects_by_id[identity_id] = {
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": identity_ts,
        "modified": identity_ts,
        "name": "SENTINEL Email Security Analyzer",
        "identity_class": "system",
    }

    for inv in investigations:
        inv_ts = _stix_ts(inv.updated_at or inv.created_at)
        created_ts = _stix_ts(inv.created_at)
        verdict = sanitize_single_line(inv.verdict, max_len=32).lower() or "unknown"
        score = bounded_risk_score(inv.risk_score)
        subject_def = defang_text(inv.subject, max_len=200) or "(no subject)"
        sender_def = defang_email(inv.sender) if inv.sender else "(unknown sender)"

        object_refs: list[str] = [identity_id]
        for ind in list(getattr(inv, "indicators", []) or []):
            kind = str(ind.type or "OTHER").strip().upper()
            raw_val = str(ind.normalized_value or ind.raw_value or "")
            defanged_val = defang_indicator_value(kind, raw_val)
            ind_id = _stix_id("indicator", f"{inv.tenant_id}:{kind}:{raw_val}")
            ind_verdict = sanitize_single_line(ind.threat_verdict, max_len=32).lower()
            objects_by_id[ind_id] = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": created_ts,
                "modified": inv_ts,
                "created_by_ref": identity_id,
                "name": f"[{kind}] {defanged_val}",
                "description": f"Extracted {kind} indicator (verdict={ind_verdict}): {defanged_val}",
                "indicator_types": (
                    ["malicious-activity"] if ind_verdict == "malicious" else ["anomalous-activity"]
                ),
                "pattern": _indicator_stix_pattern(ind),
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": created_ts,
                "confidence": int(round(max(0.0, min(100.0, float(ind.reputation_score or inv.confidence or 0.0))))),
                "x_sentinel_tenant_id": inv.tenant_id,
                "x_sentinel_investigation_id": inv.id,
                "x_sentinel_defanged_value": defanged_val,
            }
            if ind_id not in object_refs:
                object_refs.append(ind_id)

        evidence_items = extract_top_evidence(inv, limit=3)
        evidence_summary = "; ".join(
            f"[{item['type']}] {item['description'] or item['value']}" for item in evidence_items
        )
        report_id = _stix_id("report", inv.id)
        objects_by_id[report_id] = {
            "type": "report",
            "spec_version": "2.1",
            "id": report_id,
            "created": created_ts,
            "modified": inv_ts,
            "created_by_ref": identity_id,
            "name": f"SENTINEL {sanitize_single_line(inv.external_id, max_len=64)}: {verdict.upper()} ({score}/100)",
            "description": (
                f"Sender: {sender_def} | Subject: {subject_def} | Evidence: {evidence_summary or 'none'}"
            ),
            "report_types": ["threat-report"],
            "published": inv_ts,
            "object_refs": object_refs,
            "labels": [f"verdict:{verdict}", f"score_version:{inv.score_version}"],
            "confidence": int(round(max(0.0, min(100.0, float(inv.confidence or 0.0))))),
            "x_sentinel_tenant_id": inv.tenant_id,
            "x_sentinel_investigation_id": inv.id,
            "x_sentinel_external_id": sanitize_single_line(inv.external_id, max_len=64),
            "x_sentinel_verdict": verdict,
            "x_sentinel_risk_score": score,
            "x_sentinel_score_version": sanitize_single_line(inv.score_version, max_len=32),
            "x_sentinel_model_version": resolve_model_version(inv),
            "x_sentinel_investigation_url": investigation_url(inv.id),
        }

    bundle_seed = ",".join(inv.id for inv in investigations) or "empty"
    return {
        "type": "bundle",
        "id": _stix_id("bundle", bundle_seed),
        "spec_version": "2.1",
        "objects": list(objects_by_id.values()),
    }


def _escape_cef_header(value: str, *, max_len: int = 256) -> str:
    cleaned = sanitize_single_line(value, max_len=max_len)
    return cleaned.replace("\\", "\\\\").replace("|", "\\|")


def _escape_cef_ext(value: str, *, max_len: int = 512) -> str:
    cleaned = sanitize_single_line(value, max_len=max_len)
    return cleaned.replace("\\", "\\\\").replace("=", "\\=")


def _cef_severity(risk_score: float) -> int:
    return min(10, max(0, round(bounded_risk_score(risk_score) / 10.0)))


def _format_cef_line(*, sig_id: str, name: str, severity: int, extensions: dict[str, str]) -> str:
    ext_parts = [f"{key}={_escape_cef_ext(val)}" for key, val in extensions.items() if val != ""]
    return (
        f"CEF:0|SENTINEL|EmailSecurity|1.0|{_escape_cef_header(sig_id, max_len=64)}|"
        f"{_escape_cef_header(name, max_len=200)}|{severity}|{' '.join(ext_parts)}"
    )


def export_cef_lines(investigations: list[Investigation]) -> str:
    """Render investigations and extracted indicators as strictly escaped ArcSight CEF lines."""
    lines: list[str] = []
    for inv in investigations:
        score = bounded_risk_score(inv.risk_score)
        severity = _cef_severity(score)
        verdict = sanitize_single_line(inv.verdict, max_len=32).lower() or "unknown"
        ext_id = sanitize_single_line(inv.external_id, max_len=64)
        subject_def = defang_text(inv.subject, max_len=160) or "(no subject)"
        sender_def = defang_email(inv.sender) if inv.sender else "(unknown sender)"

        lines.append(
            _format_cef_line(
                sig_id=f"sentinel.investigation.{verdict}",
                name=f"Email Investigation {ext_id}: {subject_def}",
                severity=severity,
                extensions={
                    "externalId": ext_id,
                    "suser": sender_def,
                    "msg": subject_def,
                    "outcome": verdict,
                    "cn1Label": "RiskScore",
                    "cn1": str(score),
                    "cs1Label": "TenantID",
                    "cs1": inv.tenant_id,
                    "cs2Label": "InvestigationID",
                    "cs2": inv.id,
                    "cs3Label": "InvestigationURL",
                    "cs3": investigation_url(inv.id),
                },
            )
        )
        for ind in list(getattr(inv, "indicators", []) or []):
            kind = str(ind.type or "OTHER").strip().upper()
            raw_val = str(ind.normalized_value or ind.raw_value or "")
            defanged_val = defang_indicator_value(kind, raw_val)
            lines.append(
                _format_cef_line(
                    sig_id=f"sentinel.indicator.{kind.lower()}",
                    name=f"Indicator {kind} in {ext_id}",
                    severity=severity,
                    extensions={
                        "externalId": ext_id,
                        "outcome": sanitize_single_line(ind.threat_verdict, max_len=32) or "unknown",
                        "cs1Label": "TenantID",
                        "cs1": inv.tenant_id,
                        "cs2Label": "InvestigationID",
                        "cs2": inv.id,
                        "cs4Label": "IndicatorType",
                        "cs4": kind,
                        "cs5Label": "IndicatorDefanged",
                        "cs5": defanged_val,
                    },
                )
            )
    return "\n".join(lines) + ("\n" if lines else "")


def export_jsonl_lines(investigations: list[Investigation]) -> str:
    """Render investigations and indicators as Splunk HEC & Microsoft Sentinel compatible JSON-Lines."""
    rows: list[str] = []
    for inv in investigations:
        ts = _stix_ts(inv.updated_at or inv.created_at)
        verdict = sanitize_single_line(inv.verdict, max_len=32).lower() or "unknown"
        score = bounded_risk_score(inv.risk_score)
        ext_id = sanitize_single_line(inv.external_id, max_len=64)
        model_ver = resolve_model_version(inv)
        rows.append(
            json.dumps(
                {
                    "TimeGenerated": ts,
                    "sourcetype": "sentinel:investigation",
                    "record_type": "investigation",
                    "tenant_id": inv.tenant_id,
                    "investigation_id": inv.id,
                    "external_id": ext_id,
                    "status": sanitize_single_line(inv.status, max_len=32),
                    "verdict": verdict,
                    "risk_score": score,
                    "confidence": round(max(0.0, min(100.0, float(inv.confidence or 0.0))), 1),
                    "confidence_level": sanitize_single_line(inv.confidence_level, max_len=16),
                    "score_version": sanitize_single_line(inv.score_version, max_len=32),
                    "model_version": model_ver,
                    "subject_defanged": defang_text(inv.subject, max_len=256),
                    "sender_defanged": defang_email(inv.sender) if inv.sender else "",
                    "investigation_url": investigation_url(inv.id),
                    "evidence_top3": extract_top_evidence(inv, limit=3),
                },
                separators=(",", ":"),
            )
        )
        for ind in list(getattr(inv, "indicators", []) or []):
            kind = str(ind.type or "OTHER").strip().upper()
            raw_val = str(ind.normalized_value or ind.raw_value or "")
            rows.append(
                json.dumps(
                    {
                        "TimeGenerated": ts,
                        "sourcetype": "sentinel:indicator",
                        "record_type": "indicator",
                        "tenant_id": inv.tenant_id,
                        "investigation_id": inv.id,
                        "external_id": ext_id,
                        "indicator_type": kind,
                        "defanged_value": defang_indicator_value(kind, raw_val),
                        "threat_verdict": sanitize_single_line(ind.threat_verdict, max_len=32) or "unknown",
                        "reputation_score": float(ind.reputation_score or 0.0),
                    },
                    separators=(",", ":"),
                )
            )
    return "\n".join(rows) + ("\n" if rows else "")


def safe_export_filename(stem: str, ext: str) -> str:
    """Sanitize Content-Disposition export filenames cleanly."""
    clean = _SAFE_FILENAME_RE.sub("_", stem).strip("._") or "export"
    return f"sentinel-{clean}.{ext}"
