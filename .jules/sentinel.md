# Sentinel's Security Journal

## 2026-02-01 - Content-Disposition Header Injection and Stored XSS in File Serving
**Vulnerability:** Filenames were not sanitized in the 'Content-Disposition' header across several endpoints (/view, /userdata/{file}), and certain risky content types (like SVG, HTML, JS) were not consistently forced to download, leading to potential Header Injection and Stored XSS.
**Learning:** Security controls applied to one file-serving endpoint (like /view) were missing in others (like /userdata/{file}), and the list of risky content types was incomplete (missing SVG).
**Prevention:** Centralize file-serving logic or ensure consistent application of security headers and content-type forcing across all endpoints that serve user-provided files. Always sanitize filename attributes in headers by replacing double quotes with underscores.
