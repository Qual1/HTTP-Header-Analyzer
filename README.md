# 🛡️ HTTP Header Analyzer

A **Python 3** command-line utility that inspects HTTP response headers from a target web server, checks for missing or weak security headers, flags information-disclosure headers, and assigns an overall security grade.

---

## ✨ What It Does

* **Fetches Target Responses:** Sends an HTTP/HTTPS `GET` request to the target URL (`-u`) while following redirects and supporting configurable request timeouts (`--timeout`).
* **Audits Security Headers:** Evaluates key security headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `X-XSS-Protection`, and `Cache-Control`) for presence and expected values, providing remediation guidance for missing or weak configurations.
* **Detects Information Leakage:** Checks for headers that reveal server or framework details (such as `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator`, `X-Drupal-Cache`, `X-Varnish`, and `Via`).
* **Calculates Security Grade:** Assigns an overall grade (`A`, `B+`, `B`, `C`, `D`, or `F`) based on the count and severity of missing security headers.
* **Prints Full Headers & Exports JSON:** Optionally prints every raw response header (`--all-headers`) and saves a structured JSON report (`-o`) containing the URL, status code, headers, missing headers, and leaky headers.

---

## 🛠️ Requirements

* **🐍 Python:** Python 3
* **📦 Dependencies:** `requests`, `urllib3` (plus Python standard library modules `argparse`, `sys`, `json`, and `datetime`)

```bash
pip install -r requirements.txt
```

🚀 Usage

Analyze a target URL directly, or print all response headers and save a JSON report:

# Analyze a web server's response headers
python3 http_header_analyzer.py -u [http://example.com](http://example.com)

# Print all response headers and save results to a JSON file
python3 http_header_analyzer.py -u [http://example.com](http://example.com) --all-headers -o report.json

  Flag              Option            Description
🌐 -u              --url            Target URL to inspect (for example, http://example.com)
📋 --all-headers   --all-headers    Print all response headers returned by the server
⏱️ --timeout       --timeout        Request timeout in seconds (default: 10.0)
💾 -o              --output         Save the analysis report to a JSON file

  Header                          Severity         What It Checks
🔒 Strict-Transport-Security      🔴 High          Enforces HTTPS; checks for max-age directive
🛡️ Content-Security-Policy        🔴 High          Mitigates XSS and injection risks; checks that header value is non-empty
🖼️ X-Frame-Options                🟡 Medium        Helps prevent clickjacking; expects DENY or SAMEORIGIN
📄 X-Content-Type-Options         🟡 Medium        Helps prevent MIME sniffing; expects nosniff
🔗 Referrer-Policy                🔵 Low           Controls referrer information shared on requests; checks non-empty value
🎛️ Permissions-Policy             🔵 Low           Restricts browser features (such as camera, microphone, geolocation); checks non-empty value
🧹 X-XSS-Protection               🔵 Low           Legacy browser XSS filter check; looks for 1
🗄️ Cache-Control                  🔵 Low           Controls response caching behavior; checks non-empty value

🕵️ Information Disclosure Headers
Flags exposed headers that may leak stack or infrastructure details:

Server
X-Powered-By
X-AspNet-Version
X-AspNetMvc-Version
X-Generator
X-Drupal-Cache
X-Varnish
Via

🎓 Grading Criteria
F: 2 or more high-severity headers missing
D: 1 high-severity header missing
C: 2 or more medium-severity headers missing
B: 1 medium-severity header missing
B+: 1 or more low-severity headers missing (with no high/medium missing)
A: All checked security headers present and passing validation

📝 Notes

⚠️ TLS Verification Disabled: Requests pass verify=False and suppress urllib3 InsecureRequestWarning messages.
🔒 Authorized Testing Only: Only scan targets you own or have explicit authorization to test.
