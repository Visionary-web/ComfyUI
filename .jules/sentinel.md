## 2025-02-05 - Security Hardening of File and System Endpoints
**Vulnerability:** Information disclosure via `sys.argv`, Stored XSS via user-uploaded files, and HTTP Header Injection via unsanitized filenames in `Content-Disposition`.
**Learning:** File-serving endpoints in `app/user_manager.py` lacked the security headers present in `server.py`, and even `server.py` had insufficient filename sanitization in headers.
**Prevention:** Use a consistent set of security headers for all file-serving endpoints, including `Content-Type` overrides for risky types and sanitized `Content-Disposition` with `attachment;`. Restrict system info responses to minimum necessary data.
