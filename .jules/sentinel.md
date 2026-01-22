## 2026-01-22 - [Security Hardening: XSS, Header Injection, and Info Disclosure]
**Vulnerability:**
1. Stored XSS via user-uploaded SVG/HTML/XML files.
2. HTTP Header Injection in `Content-Disposition` via double quotes in filenames.
3. Information Disclosure of full `sys.argv` command-line arguments.

**Learning:**
- User-uploaded content must always be treated as untrusted, especially regarding Content-Type and filenames.
- Exposing system internal state like `sys.argv` can leak sensitive environment details or secrets.
- Incomplete sanitization (e.g., only sanitizing some file types) leaves gaps for exploitation (like SVGs being used for XSS).

**Prevention:**
- Force download (`application/octet-stream`) for all high-risk MIME types from user-upload endpoints.
- Sanitize all user-provided data used in HTTP headers.
- Filter system information to only expose the absolute minimum required.
