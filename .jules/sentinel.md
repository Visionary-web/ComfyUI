# Sentinel's Security Journal

## 2026-02-03 - [Cross-Site Scripting (XSS) and Header Injection in File Serving Endpoints]
**Vulnerability:** User-uploaded files like HTML, SVG, or XML could be served with their original content types, allowing for Stored XSS. Additionally, filenames in the `Content-Disposition` header were not sanitized, leading to potential HTTP header injection.
**Learning:** ComfyUI serves various user-provided files (inputs, outputs, user data). Standard `web.FileResponse` or manual responses without strict content-type enforcement or header sanitization can be exploited if they handle user-controlled filenames or file contents.
**Prevention:** Force `application/octet-stream` for risky MIME types (`text/html`, `image/svg+xml`, etc.) and always sanitize the `filename` in the `Content-Disposition` header by replacing `"` with `_`.
