## 2026-01-28 - Multiple security hardening (sys.argv, Header Injection, Stored XSS)
**Vulnerability:** Information disclosure via `sys.argv`, potential HTTP header injection via `Content-Disposition`, and Stored XSS via high-risk mimetypes (SVG, HTML, XML).
**Learning:** Even if some protections exist (like some restricted mimetypes), they may be incomplete or missing in secondary endpoints (like `UserManager`).
**Prevention:** Always centralize security-critical logic (like filename sanitization and mimetype restriction) or ensure it's applied consistently across all endpoints serving user-provided files.
