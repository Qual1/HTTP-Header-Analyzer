#!/usr/bin/env python3

import argparse
import requests
import sys
import json
from datetime import datetime
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Security headers: name -> { description, severity, check_fn }
SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "high",
        "description": "Forces HTTPS. Missing allows downgrade attacks.",
        "recommendation": "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "check": lambda v: "max-age" in v.lower(),
        "check_fail_msg": "Present but missing max-age directive.",
    },
    "Content-Security-Policy": {
        "severity": "high",
        "description": "Prevents XSS and data injection. Missing allows script injection.",
        "recommendation": "Content-Security-Policy: default-src 'self'",
        "check": lambda v: len(v) > 0,
        "check_fail_msg": "Header is empty.",
    },
    "X-Frame-Options": {
        "severity": "medium",
        "description": "Prevents clickjacking. Missing allows your page to be iframed.",
        "recommendation": "X-Frame-Options: DENY",
        "check": lambda v: v.upper() in ("DENY", "SAMEORIGIN"),
        "check_fail_msg": "Value should be DENY or SAMEORIGIN.",
    },
    "X-Content-Type-Options": {
        "severity": "medium",
        "description": "Prevents MIME sniffing. Missing allows content-type confusion attacks.",
        "recommendation": "X-Content-Type-Options: nosniff",
        "check": lambda v: v.lower() == "nosniff",
        "check_fail_msg": "Value should be 'nosniff'.",
    },
    "Referrer-Policy": {
        "severity": "low",
        "description": "Controls how much referrer info is shared. Missing leaks URLs.",
        "recommendation": "Referrer-Policy: no-referrer-when-downgrade",
        "check": lambda v: len(v) > 0,
        "check_fail_msg": "Header is empty.",
    },
    "Permissions-Policy": {
        "severity": "low",
        "description": "Controls browser features (camera, mic, geolocation).",
        "recommendation": "Permissions-Policy: geolocation=(), microphone=(), camera=()",
        "check": lambda v: len(v) > 0,
        "check_fail_msg": "Header is empty.",
    },
    "X-XSS-Protection": {
        "severity": "low",
        "description": "Legacy XSS filter for older browsers. Largely superseded by CSP.",
        "recommendation": "X-XSS-Protection: 1; mode=block",
        "check": lambda v: "1" in v,
        "check_fail_msg": "Should be set to '1; mode=block'.",
    },
    "Cache-Control": {
        "severity": "low",
        "description": "Controls caching. Missing may expose sensitive data in caches.",
        "recommendation": "Cache-Control: no-store (for sensitive pages)",
        "check": lambda v: len(v) > 0,
        "check_fail_msg": "Header is empty.",
    },
}

# Headers that should NOT be present (info leakage)
LEAKY_HEADERS = [
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Generator",
    "X-Drupal-Cache",
    "X-Varnish",
    "Via",
]

SEVERITY_COLORS = {
    "high":   "\033[91m",
    "medium": "\033[93m",
    "low":    "\033[94m",
    "info":   "\033[0m",
    "good":   "\033[92m",
}
RESET = "\033[0m"


def get_arguments():
    parser = argparse.ArgumentParser(description="Analyze HTTP security headers of a web server")
    parser.add_argument("-u", "--url", dest="url", required=True,
                        help="Target URL (e.g. http://example.com)")
    parser.add_argument("-o", "--output", dest="output", default=None,
                        help="Save results to a JSON file")
    parser.add_argument("--timeout", dest="timeout", type=float, default=10.0,
                        help="Request timeout in seconds (default: 10)")
    parser.add_argument("--all-headers", dest="all_headers", action="store_true",
                        help="Print all response headers")
    return parser.parse_args()


def grade(missing_high, missing_medium, missing_low):
    if missing_high >= 2:
        return "F", "\033[91m"
    if missing_high == 1:
        return "D", "\033[91m"
    if missing_medium >= 2:
        return "C", "\033[93m"
    if missing_medium == 1:
        return "B", "\033[93m"
    if missing_low > 0:
        return "B+", "\033[93m"
    return "A", "\033[92m"


if __name__ == "__main__":
    options = get_arguments()

    print(f"\n{'='*65}")
    print(f"  HTTP Header Analyzer")
    print(f"  Target  : {options.url}")
    print(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*65}\n")

    try:
        response = requests.get(options.url, timeout=options.timeout, verify=False, allow_redirects=True)
    except Exception as e:
        print(f"[-] Request failed: {e}")
        sys.exit(1)

    headers = {k.lower(): v for k, v in response.headers.items()}
    report = {"url": options.url, "status": response.status_code, "headers": {}, "missing": [], "leaky": []}

    if options.all_headers:
        print("  [All Response Headers]")
        for k, v in response.headers.items():
            print(f"  {k}: {v}")
        print()

    # Check security headers
    print("  [Security Headers]\n")
    missing_high = missing_medium = missing_low = 0

    for header, info in SECURITY_HEADERS.items():
        value = headers.get(header.lower(), None)
        sev = info["severity"]
        color = SEVERITY_COLORS[sev]

        if value is None:
            # Missing
            if sev == "high":
                missing_high += 1
            elif sev == "medium":
                missing_medium += 1
            else:
                missing_low += 1
            print(f"  {color}[MISSING - {sev.upper()}]{RESET} {header}")
            print(f"    {info['description']}")
            print(f"    Fix: {info['recommendation']}\n")
            report["missing"].append({"header": header, "severity": sev})
        else:
            # Present — validate value
            if info["check"](value):
                print(f"  {SEVERITY_COLORS['good']}[OK]{RESET} {header}: {value}")
            else:
                print(f"  {color}[WEAK - {sev.upper()}]{RESET} {header}: {value}")
                print(f"    {info['check_fail_msg']}")
                print(f"    Fix: {info['recommendation']}\n")
            report["headers"][header] = value

    # Check for leaky headers
    print(f"\n  [Information Disclosure Headers]\n")
    leaky_found = False
    for header in LEAKY_HEADERS:
        value = headers.get(header.lower(), None)
        if value:
            leaky_found = True
            print(f"  {SEVERITY_COLORS['medium']}[EXPOSED]{RESET} {header}: {value}")
            print(f"    Remove or obscure this header to avoid revealing server details.\n")
            report["leaky"].append({"header": header, "value": value})
    if not leaky_found:
        print(f"  {SEVERITY_COLORS['good']}[OK]{RESET} No information disclosure headers found.\n")

    # Overall grade
    letter, color = grade(missing_high, missing_medium, missing_low)
    print(f"\n{'='*65}")
    print(f"  Overall Security Grade: {color}{letter}{RESET}")
    print(f"  Missing: {missing_high} high, {missing_medium} medium, {missing_low} low")
    print(f"  Leaky headers: {len(report['leaky'])}")
    print(f"{'='*65}\n")

    if options.output:
        with open(options.output, "w") as f:
            json.dump(report, f, indent=4)
        print(f"[+] Report saved to {options.output}")
