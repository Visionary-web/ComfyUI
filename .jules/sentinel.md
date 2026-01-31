## 2025-01-30 - Information Disclosure in /system_stats
**Vulnerability:** The /system_stats endpoint was exposing the full sys.argv list, which could leak sensitive command-line arguments such as API keys or internal file paths.
**Learning:** Returning raw system state like sys.argv or sys.environ in API responses is a common pattern for diagnostics but poses a high risk of accidental data exposure.
**Prevention:** Always whitelist specific elements of system state that are safe to expose (e.g., sys.argv[:1]) rather than returning the entire collection.
