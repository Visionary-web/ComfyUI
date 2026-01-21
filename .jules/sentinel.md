## 2026-01-21 - [Information Leak & Header Injection]
**Vulnerability:** The `/system_stats` endpoint leaked the full `sys.argv`, which could contain sensitive information such as API keys or paths. Additionally, the `/view` endpoint did not sanitize double quotes in filenames when setting the `Content-Disposition` header, allowing for potential header injection.
**Learning:** System statistics endpoints and file serving endpoints are common places for data leaks and injection vulnerabilities if input/output is not strictly controlled.
**Prevention:** Always restrict system information exposure to the absolute minimum required and sanitize all variables used in HTTP headers.
