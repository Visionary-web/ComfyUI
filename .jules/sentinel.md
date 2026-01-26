## 2025-05-15 - [Defense in Depth] Hardening File Serving and System Stats
**Vulnerability:** Information disclosure via `sys.argv`, potential Stored XSS via risky mimetypes (SVG, XML), and HTTP header injection in `Content-Disposition`.
**Learning:** Even if some security checks exist, they might be incomplete or regress. For example, some HTML types were blocked but SVG and XML were missed. Headers like `Content-Disposition` need consistent sanitization across all endpoints that serve files.
**Prevention:** Use a centralized file-serving utility that automatically handles security headers and mimetype filtering. Always restrict system statistics to the absolute minimum necessary data.
