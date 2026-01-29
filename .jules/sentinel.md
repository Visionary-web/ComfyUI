# Sentinel Security Journal

## 2026-01-29 - Command-line Argument Information Disclosure
**Vulnerability:** The `/system_stats` endpoint was exposing the full `sys.argv` array.
**Learning:** Exposing `sys.argv` can leak sensitive information like API keys, tokens, or local file paths passed as command-line arguments during server startup.
**Prevention:** Always restrict `sys.argv` exposure in APIs to `sys.argv[:1]` (only the script name) or a curated list of non-sensitive arguments.

## 2026-01-29 - Stored XSS via High-Risk Content-Types
**Vulnerability:** User-uploaded files like SVGs or XMLs could be served with their original content-type, allowing for Stored XSS.
**Learning:** Browsers render SVGs and XMLs as documents, which can execute embedded JavaScript.
**Prevention:** Force high-risk MIME types (`image/svg+xml`, `text/html`, `application/xml`, etc.) to `application/octet-stream` when serving user-uploaded content to ensure they are downloaded instead of rendered.
