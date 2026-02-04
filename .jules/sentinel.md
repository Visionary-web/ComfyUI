## 2026-02-04 - [Hardening File Serving and System Stats]
**Vulnerability:** Information disclosure via `sys.argv`, Stored XSS via dangerous mimetypes in `/view` and `/userdata`, and HTTP Header Injection in `Content-Disposition`.
**Learning:** ComfyUI serves user-generated files through multiple endpoints. While some had basic XSS protection, it was incomplete (missing SVG/XML) and entirely absent in newer endpoints like `/userdata`. `Content-Disposition` was also constructed using string formatting with unsanitized user input.
**Prevention:** Centralize file serving logic or ensure consistent application of security headers. Always sanitize filenames when used in headers. Restrict system info APIs to minimal necessary data.
