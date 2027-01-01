"""Static attachment metadata checks. Attachments are never executed or unpacked."""

from app.services.analysis.evidence import evidence
from app.services.analysis.models import AnalyzerResult, EvidenceItem
from app.services.email_parser.models import ParsedEmail
from app.services.scoring.rules import make_finding

EXECUTABLE = {"exe", "com", "bat", "cmd", "dll", "msi", "scr", "vbs", "js", "jse", "wsf", "ps1", "jar", "hta", "lnk"}
MIME_EXT = {
    "pdf": {"application/pdf"},
    "png": {"image/png"},
    "jpg": {"image/jpeg"},
    "jpeg": {"image/jpeg"},
    "zip": {"application/zip", "application/x-zip-compressed"},
    "exe": {"application/octet-stream", "application/x-msdownload"},
}


def analyze(parsed: ParsedEmail) -> AnalyzerResult:
    result = AnalyzerResult(stage="ATTACHMENT_ANALYSIS")
    data = []
    for attachment in parsed.attachments:
        filename = attachment.filename.lower()
        ext = (attachment.extension or "").lower()
        ev = evidence(
            EvidenceItem(
                "ATTACHMENT",
                "attachment metadata",
                attachment.filename,
                f"Observed attachment {attachment.filename} ({attachment.mime_type}, {attachment.size} bytes).",
                {
                    "sha256": attachment.sha256,
                    "mime_type": attachment.mime_type,
                    "magic_bytes": attachment.magic_bytes,
                    "smuggling_indicators": list(getattr(attachment, "smuggling_indicators", []) or []),
                },
            )
        )
        hash_ev = evidence(
            EvidenceItem(
                "ATTACHMENT",
                "SHA-256",
                attachment.sha256,
                f"SHA-256 for attachment {attachment.filename}.",
            )
        )
        result.evidence.extend([ev, hash_ev])
        if ext in EXECUTABLE:
            result.findings.append(
                make_finding(
                    "ATT-EXECUTABLE",
                    [ev],
                    "attachments",
                    description_override=f"The attachment filename ends with .{ext}; no execution was performed.",
                    confidence="HIGH",
                )
            )
        if filename.count(".") >= 2 and ext in EXECUTABLE:
            result.findings.append(make_finding("ATT-DOUBLE-EXT", [ev], "attachments"))
        expected = MIME_EXT.get(ext)
        if expected and attachment.mime_type not in expected:
            result.findings.append(
                make_finding(
                    "ATT-MIME-MISMATCH",
                    [ev],
                    "attachments",
                    description_override=f"The .{ext} extension does not match observed MIME type {attachment.mime_type}.",
                )
            )
        if not ext:
            result.findings.append(make_finding("ATT-NO-EXT", [ev], "attachments"))
        smuggling = list(getattr(attachment, "smuggling_indicators", []) or [])
        form_cues = list(getattr(attachment, "form_indicators", []) or [])
        is_active_markup = (
            ext in {"html", "htm", "svg"}
            or (attachment.mime_type or "").lower() in {"text/html", "image/svg+xml"}
            or (attachment.magic_bytes or "") in {"HTML", "SVG"}
        )
        if is_active_markup:
            result.findings.append(
                make_finding(
                    "ATT-ACTIVE-MARKUP",
                    [ev],
                    "attachments",
                    description_override=f"Attachment {attachment.filename} contains active browser markup (.{ext or 'markup'}); no code was executed.",
                )
            )
        if form_cues:
            result.findings.append(
                make_finding(
                    "ATT-CREDENTIAL-FORM",
                    [ev],
                    "attachments",
                    description_override=f"Static HTML/SVG inspection found credential form or script cues in {attachment.filename}: {', '.join(form_cues)}.",
                    confidence="HIGH",
                )
            )
        if smuggling:
            result.findings.append(
                make_finding(
                    "ATT-HTML-SMUGGLED",
                    [ev],
                    "attachments",
                    description_override=f"HTML smuggling payload cues detected in {attachment.filename}: {', '.join(smuggling)}.",
                    confidence="HIGH",
                )
            )
        data.append(
            {
                "filename": attachment.filename,
                "sha256": attachment.sha256,
                "mime_type": attachment.mime_type,
                "size": attachment.size,
                "smuggling_indicators": smuggling,
                "form_indicators": form_cues,
            }
        )
    result.data = {"attachments": data}
    return result
