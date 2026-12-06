"""Safe URL normalization, HTML anchor mismatch checks, and signal analysis; no URLs are fetched."""

from __future__ import annotations

from html.parser import HTMLParser
import ipaddress
import re
from urllib.parse import urlsplit

from app.services.analysis.evidence import evidence
from app.services.analysis.models import AnalyzerResult, EvidenceItem
from app.services.email_parser.models import ParsedEmail
from app.services.scoring.rules import make_finding

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly"}
_TRAILING = ".,;:!?)>]}'\""
_TEXT_DOMAIN_RE = re.compile(r"(?i)\b(?:https?://)?([a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.[a-z]{2,24})\b")


def normalize(raw: str) -> dict:
    raw = raw.strip().rstrip(_TRAILING)
    candidate = raw if "://" in raw else f"http://{raw}"
    p = urlsplit(candidate)
    host = (p.hostname or "").lower().rstrip(".")
    return {
        "raw_url": raw,
        "normalized_url": f"{p.scheme.lower()}://{host}{(':' + str(p.port)) if p.port else ''}{p.path or ''}{('?' + p.query) if p.query else ''}{('#' + p.fragment) if p.fragment else ''}",
        "scheme": p.scheme.lower(),
        "hostname": host,
        "port": p.port,
        "path": p.path,
        "query": p.query,
        "fragment": p.fragment,
    }


def _registrable(host: str) -> str:
    parts = [p for p in host.lower().strip(".").split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


class _AnchorExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self._current_href: str | None = None
        self._text_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            href = next((v for k, v in attrs if k.lower() == "href" and v), None)
            self._current_href = href
            self._text_buf = []

    def handle_data(self, data: str) -> None:
        if self._current_href is not None:
            self._text_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._current_href is not None:
            self.links.append((self._current_href.strip(), "".join(self._text_buf).strip()))
            self._current_href = None
            self._text_buf = []


def analyze(parsed: ParsedEmail) -> AnalyzerResult:
    result = AnalyzerResult(stage="URL_ANALYSIS")
    urls = [i.raw_value for i in parsed.indicators if i.type == "URL"]
    normalized = []
    signal_keys: set[str] = set()
    for raw in urls:
        try:
            item = normalize(raw)
        except ValueError:
            result.warnings.append("A URL with an invalid port was ignored")
            continue
        host = item["hostname"]
        if not host:
            continue
        ev = evidence(
            EvidenceItem(
                "URL",
                "email content",
                item["normalized_url"],
                f"Observed URL: {item['normalized_url']}.",
                item,
            )
        )
        result.evidence.append(ev)
        normalized.append(item)
        try:
            ipaddress.ip_address(host)
            if "ip" not in signal_keys:
                result.findings.append(make_finding("URL-IP-LITERAL", [ev], "urls"))
                signal_keys.add("ip")
        except ValueError:
            pass
        if item["port"] and item["port"] not in {80, 443} and "port" not in signal_keys:
            result.findings.append(
                make_finding(
                    "URL-NONSTANDARD-PORT",
                    [ev],
                    "urls",
                    description_override=f"The URL uses port {item['port']}; a non-standard port is a signal, not proof of maliciousness.",
                )
            )
            signal_keys.add("port")
        if host in SHORTENERS and "shortener" not in signal_keys:
            result.findings.append(make_finding("URL-SHORTENER", [ev], "urls"))
            signal_keys.add("shortener")
        if (host.startswith("xn--") or ".xn--" in host) and "punycode" not in signal_keys:
            result.findings.append(make_finding("DOM-PUNYCODE", [ev], "urls"))
            signal_keys.add("punycode")
        if host.count(".") >= 3 and "subdomains" not in signal_keys:
            result.findings.append(make_finding("DOM-SUBDOMAINS", [ev], "urls"))
            signal_keys.add("subdomains")
        if sum(1 for c in raw if c == "%") >= 3 and "encoding" not in signal_keys:
            result.findings.append(make_finding("URL-ENCODED", [ev], "urls"))
            signal_keys.add("encoding")

    # Inspect HTML anchor visible text vs actual href destination
    if parsed.html_body and "anchor_mismatch" not in signal_keys:
        extractor = _AnchorExtractor()
        try:
            extractor.feed(parsed.html_body)
            extractor.close()
        except Exception:
            extractor.links = []
        for href, visible_text in extractor.links:
            if not visible_text:
                continue
            try:
                href_host = (urlsplit(href).hostname or "").lower()
            except ValueError:
                continue
            if not href_host:
                continue
            vis_match = _TEXT_DOMAIN_RE.search(visible_text)
            if not vis_match:
                continue
            vis_host = vis_match.group(1).lower()
            if _registrable(vis_host) != _registrable(href_host):
                ev_anchor = evidence(
                    EvidenceItem(
                        "URL",
                        "html anchor",
                        f"{visible_text[:80]} -> {href[:160]}",
                        f"Anchor displays {vis_host} while href targets unrelated host {href_host}.",
                        {"visible_host": vis_host, "href_host": href_host},
                    )
                )
                result.evidence.append(ev_anchor)
                result.findings.append(make_finding("URL-TEXT-MISMATCH", [ev_anchor], "urls", confidence="HIGH"))
                signal_keys.add("anchor_mismatch")
                break

    result.data = {"urls": normalized}
    return result
