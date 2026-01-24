## 2025-05-15 - [Security Hardening of File Serving and System Stats]
**Vulnerability:** Information disclosure via `sys.argv`, Stored XSS via high-risk MIME types (SVG, HTML, XML), and HTTP Header Injection in `Content-Disposition`.
**Learning:** Legacy endpoints often lacked modern security headers and strict content-type enforcement. Specifically, the `/view` and `/userdata` endpoints were vulnerable to XSS by allowing browsers to render potentially malicious files.
**Prevention:** Always force high-risk MIME types to `application/octet-stream` when serving user-controlled files. Sanitize filenames in HTTP headers (like `Content-Disposition`) to prevent injection. Limit system information exposure in API responses.
