# HTTP Header Analyzer

A Python 3 tool that analyzes a web server's HTTP response headers for missing or misconfigured security headers, information disclosure, and assigns an overall security grade.

## Requirements

```bash
pip install -r requirements.txt
```

## Usage

```bash
python3 http_header_analyzer.py -u http://example.com
python3 http_header_analyzer.py -u http://example.com --all-headers -o report.json
```

| Argument | Description |
|---|---|
| `-u`, `--url` | Target URL |
| `--all-headers` | Print all response headers |
| `--timeout` | Request timeout in seconds |
| `-o`, `--output` | Save report to JSON file |

## Checks

**Security headers:**
- `Strict-Transport-Security` (HSTS)
- `Content-Security-Policy`
- `X-Frame-Options`
- `X-Content-Type-Options`
- `Referrer-Policy`
- `Permissions-Policy`
- `X-XSS-Protection`
- `Cache-Control`

**Information disclosure headers:**
- `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator`, and more

**Grading:** A / B+ / B / C / D / F based on missing headers by severity.
