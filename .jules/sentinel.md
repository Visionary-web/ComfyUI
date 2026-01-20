## 2025-05-15 - [Secure File Serving & Info Leak Prevention]
**Vulnerability:** Potential HTTP Header Injection via Content-Disposition, Stored XSS via SVG/XML files, and Information Leak via sys.argv.
**Learning:** The application manually constructed Content-Disposition headers without sanitizing filenames, and lacked protection for certain executable types like SVG in some endpoints. It also exposed full command-line arguments which can contain secrets.
**Prevention:** Always sanitize filenames used in headers by replacing double quotes. Force "dangerous" mimetypes (HTML, JS, SVG, XML) to 'application/octet-stream' when served from user-controlled directories. Never expose full sys.argv in public APIs.
