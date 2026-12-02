# Data Flow & Trust Boundaries

```text
Client / CLI / Watcher
  -> API Key Auth (salted SHA-256 / hashed env) + SlowAPI Rate Limiter + X-Request-ID
  -> Upload / Size Bound (MAX_UPLOAD_SIZE)
  -> Bounded Email Parser (iterative MIME depth & parts, header caps, ZIP/GZIP ratio guard, timeout)
  -> ArtifactStorage (SHA-256 identity; persisted only when STORE_RAW_EMAIL=true)
  -> Deterministic Analyzers (shared ParsedEmail -> Evidence, Finding, AnalysisStage, TimelineEvent)
  -> Authoritative Deterministic Scoring (verdict, risk_score, score_breakdown, score_version)
  -> Optional Advisory Brain v2 (verified skops model -> summary enrichment + feature attributions)
  -> Persistent DB Rows (PostgreSQL / SQLite) + Runtime Threat Memory (THREAT_MEMORY_PATH)
  -> Sanitized API / Report / HTML Output (CSP sandboxed; optional AI Audit via allowlisted evidence projection)
```

## Boundary Rules

- Email HTML is scrubbed via `_SafeHTMLParser` (`script`, `style`, `svg`, `math`, `iframe`, event handlers, control-char `javascript:` URIs stripped) and isolated in UI/report rendering (`sandbox` / CSP).
- Attachments are inspected only for size, SHA-256 digest, extension, magic bytes, and archive decompression metadata/ratio bounds — never extracted to disk or executed.
- Extracted URLs are never crawled automatically. Private, loopback, link-local (`169.254.169.254`), `fec0::`, IPv4-mapped IPv6, credentialed URLs (`user:pass@`), and `inet_aton`-encoded IPs (`127.1`, `0177.0.0.1`, `0x7f.0.0.1`) are blocked prior to any external threat-intel lookup.
