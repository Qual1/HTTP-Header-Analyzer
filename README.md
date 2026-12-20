# 🛡️ HTTP Header Analyzer

A **Python 3** command-line utility that analyzes a web server's HTTP response headers for missing or misconfigured security headers, detects information-disclosure headers, and assigns an overall security grade.

---

## ✨ What It Does

* **Fetches Target Responses:** Sends an HTTP/HTTPS `GET` request to the target URL (`-u`) while following redirects and respecting configurable timeouts (`--timeout`).
* **Audits Security Headers:** Checks presence and expected values for 8 security headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `X-XSS-Protection`, and `Cache-Control`), providing remediation recommendations.
* **Detects Information Disclosure:** Flags exposed headers that leak server or framework details (`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator`, `X-Drupal-Cache`, `X-Varnish`, and `Via`).
* **Assigns Security Grade:** Rates the server `A`, `B+`, `B`, `C`, `D`, or `F` based on missing headers by severity.
* **Full Output & JSON Export:** Optionally prints every raw response header (`--all-headers`) and saves a structured report to JSON (`-o`).

---

## 🛠️ Requirements

* **🐍 Python:** Python 3
* **📦 Dependencies:** `requests`, `urllib3` (plus Python standard library modules `argparse`, `sys`, `json`, and `datetime`)

```bash
pip install -r requirements.txt
```

---

## 🚀 Usage

```bash
# Analyze response headers
python3 http_header_analyzer.py -u http://example.com

# Print all headers and save JSON report
python3 http_header_analyzer.py -u http://example.com --all-headers -o report.json
```

| Flag | Option | Description |
| :--- | :--- | :--- |
| 🌐 `-u` | `--url` | Target URL (for example, `http://example.com`) |
| 📋 `--all-headers` | `--all-headers` | Print all response headers |
| ⏱️ `--timeout` | `--timeout` | Request timeout in seconds (default: `10.0`) |
| 💾 `-o` | `--output` | Save report to JSON file |

---

## 🔍 Checks

### 🔐 Security Headers

| Header | Severity | Recommendation / Expected Check |
| :--- | :--- | :--- |
| 🔒 `Strict-Transport-Security` | 🔴 High | Forces HTTPS; expects `max-age` directive (`max-age=31536000; includeSubDomains`) |
| 🛡️ `Content-Security-Policy` | 🔴 High | Prevents XSS and injection; expects non-empty policy (`default-src 'self'`) |
| 🖼️ `X-Frame-Options` | 🟡 Medium | Prevents clickjacking; expects `DENY` or `SAMEORIGIN` |
| 📄 `X-Content-Type-Options` | 🟡 Medium | Prevents MIME sniffing; expects `nosniff` |
| 🔗 `Referrer-Policy` | 🔵 Low | Controls referrer leakage; expects non-empty value |
| 🎛️ `Permissions-Policy` | 🔵 Low | Controls browser features; expects non-empty value |
| 🧹 `X-XSS-Protection` | 🔵 Low | Legacy XSS filter check; expects `1` (`1; mode=block`) |
| 🗄️ `Cache-Control` | 🔵 Low | Controls caching behavior; expects non-empty value |

### 🕵️ Information Disclosure Headers

* `Server`
* `X-Powered-By`
* `X-AspNet-Version`
* `X-AspNetMvc-Version`
* `X-Generator`
* `X-Drupal-Cache`
* `X-Varnish`
* `Via`

### 🎓 Grading Criteria

* **F:** 2 or more `high`-severity headers missing
* **D:** 1 `high`-severity header missing
* **C:** 2 or more `medium`-severity headers missing
* **B:** 1 `medium`-severity header missing
* **B+:** 1 or more `low`-severity headers missing (with no high/medium missing)
* **A:** All checked security headers present and valid

---

## 📝 Notes

* ⚠️ **TLS Verification Disabled:** Uses `verify=False` and suppresses `urllib3` `InsecureRequestWarning` messages.
* 🔒 **Authorized Testing Only:** Only scan targets you own or have explicit permission to test.