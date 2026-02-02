## 2026-02-02 - Security Hardening of File Serving and System Info Endpoints
**Vulnerability:** Information disclosure via `sys.argv`, Stored XSS via SVG/HTML/JS file uploads, and HTTP header injection via `Content-Disposition`.
**Learning:** Diagnostic endpoints like `/system_stats` often leak more environment info than necessary. File serving endpoints must explicitly set `Content-Type` and `Content-Disposition` for all types of user-provided content, especially for high-risk mimetypes like SVG.
**Prevention:** 1) Truncate `sys.argv` to `sys.argv[:1]` in API responses. 2) Force download for dangerous mimetypes (`image/svg+xml`, `text/html`, etc.). 3) Always sanitize filenames in headers by replacing `"` with `_`.
