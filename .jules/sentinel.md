## 2025-05-22 - [Multiple Security Hardening Fixes]
**Vulnerability:**
1. Stored XSS via user-uploaded SVG/HTML/XML files in `/userdata` and `/view` endpoints.
2. HTTP Header Injection in `Content-Disposition` header via filenames containing double quotes.
3. Information Disclosure of sensitive command-line arguments via `sys.argv` in `/system_stats` endpoint.

**Learning:**
- `aiohttp.web.FileResponse` and `web.static` might serve files with their original mimetypes, which can lead to XSS for certain file types.
- Manually constructing headers like `Content-Disposition: filename="..."` requires explicit sanitization of the filename to prevent escaping the quotes.
- Exposing `sys.argv` is a common but risky practice that can leak environment secrets or paths.

**Prevention:**
- Always force high-risk mimetypes (HTML, JS, SVG, XML) to `application/octet-stream` when serving user-uploaded content generically.
- Always sanitize filenames when used in HTTP headers.
- Filter `sys.argv` to only include the script name before exposing it in APIs.
