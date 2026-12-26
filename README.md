# Bulk OWASP 2025 HTTP Security & AI Perimeter Auditor

Zero-Playwright, zero-proxy passive **OWASP 2025 HTTP security & AI crawler perimeter auditor** for 1 to 500 websites per run.

Designed for DevSecOps teams, agencies, and AI visibility engineers who need fast, strictly non-destructive HTTP perimeter audits at scale without browser overhead.

## What It Checks

1. **OWASP 2025 Security Headers (50 pts)**: `Strict-Transport-Security` (HSTS), `Content-Security-Policy` (CSP), `X-Frame-Options` / CSP `frame-ancestors`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy`.
2. **HTTPS & `/.git/HEAD` Exposure Check (20 pts)**: Strictly passive non-destructive `GET` verifying `/.git/HEAD` does not leak Git refs (with soft-404 protection). Any real `.git/HEAD` leak immediately caps the grade at `F`.
3. **AI Crawler & Discovery Perimeter (30 pts)**:
   - `robots.txt` parsing for `GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, and `CCBot`.
   - `llms.txt` discovery and validation.
   - `sitemap.xml` discovery and XML signature validation.
4. **Deterministic `0–100` Score & `A–F` Grade** with prioritized remediation findings.

## Input Example

```json
{
  "urls": ["https://explorablepress.com", "https://example.com"],
  "concurrency": 5,
  "timeoutMs": 10000
}
```

## Output Example

```json
{
  "url": "https://explorablepress.com/",
  "reachable": true,
  "httpStatus": 200,
  "httpsEnforced": true,
  "score": 94,
  "grade": "A",
  "subscores": {
    "securityHeaders": 44,
    "perimeterHygiene": 20,
    "aiCrawlPerimeter": 30
  },
  "gitExposure": { "exposed": false, "httpStatus": 404 },
  "robotsTxt": { "present": true },
  "llmsTxt": { "present": true },
  "sitemapXml": { "present": true }
}
```

## Local Smoke Test

```bash
node test/smoke.mjs
```

## License

MIT
