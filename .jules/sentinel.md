## 2025-05-15 - [XSS via SVG and Header Injection]
**Vulnerability:** User-uploaded SVG files were served with `image/svg+xml`, allowing for XSS. Also, `Content-Disposition` headers used unescaped filenames, leading to potential header injection.
**Learning:** Even when some file-serving endpoints have security checks, newer or different endpoints (like `/userdata`) might miss them.
**Prevention:** Always use a consistent set of dangerous mimetypes and sanitize filenames in headers. Better yet, centralize file-serving security logic.
