DEFAULT_CVSS_VERSION = "CVSS v4.0 estimado"
DEFAULT_CVSS_VECTOR = "N/A"


CVSS_MAP = {
    "Command Injection": {
        "score": 9.8,
        "severity": "Critical",
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
    },
    "Code Injection": {"score": 9.8, "severity": "Critical", "vector": "N/A"},
    "SQL Injection": {"score": 9.1, "severity": "Critical", "vector": "N/A"},
    "Insecure Deserialization": {"score": 8.8, "severity": "High", "vector": "N/A"},
    "SSRF": {"score": 8.1, "severity": "High", "vector": "N/A"},
    "Path Traversal": {"score": 7.5, "severity": "High", "vector": "N/A"},
    "DOM XSS": {"score": 7.1, "severity": "High", "vector": "N/A"},
    "Hardcoded Secret": {"score": 7.5, "severity": "High", "vector": "N/A"},
    "Default Credentials": {"score": 8.1, "severity": "High", "vector": "N/A"},
    "Mass Assignment": {"score": 8.0, "severity": "High", "vector": "N/A"},
    "Broken Authentication": {"score": 8.1, "severity": "High", "vector": "N/A"},
    "Broken Object Level Authorization": {"score": 8.1, "severity": "High", "vector": "N/A"},
    "BOLA": {"score": 8.1, "severity": "High", "vector": "N/A"},
    "IDOR": {"score": 8.1, "severity": "High", "vector": "N/A"},
    "Prompt Injection Risk": {"score": 7.5, "severity": "High", "vector": "N/A"},
    "Insecure LLM Output Handling": {"score": 7.1, "severity": "High", "vector": "N/A"},
    "Sensitive Information Disclosure in Prompt": {"score": 7.5, "severity": "High", "vector": "N/A"},
    "Excessive Agency": {"score": 8.8, "severity": "High", "vector": "N/A"},
    "CSRF Risk": {"score": 6.5, "severity": "Medium", "vector": "N/A"},
    "Insecure Form": {"score": 5.3, "severity": "Medium", "vector": "N/A"},
    "Mixed Content": {"score": 5.3, "severity": "Medium", "vector": "N/A"},
    "Insecure Target Blank": {"score": 3.7, "severity": "Low", "vector": "N/A"},
    "Weak Cryptography": {"score": 7.4, "severity": "High", "vector": "N/A"},
    "TLS Verification Disabled": {"score": 7.4, "severity": "High", "vector": "N/A"},
    "Insecure Randomness": {"score": 6.5, "severity": "Medium", "vector": "N/A"},
    "Insecure Cookie": {"score": 5.4, "severity": "Medium", "vector": "N/A"},
    "Unrestricted File Upload": {"score": 8.1, "severity": "High", "vector": "N/A"},
    "Excessive Data Exposure": {"score": 7.5, "severity": "High", "vector": "N/A"},
    "Sensitive Data in URL": {"score": 7.5, "severity": "High", "vector": "N/A"},
    "Insecure Sensitive Data Transport": {"score": 8.1, "severity": "High", "vector": "N/A"},
    "Sensitive Data to External Origin": {"score": 6.5, "severity": "Medium", "vector": "N/A"},
    "Insecure Client-Side Storage": {"score": 7.1, "severity": "High", "vector": "N/A"},
    "Third-Party Script Without Integrity": {"score": 6.5, "severity": "Medium", "vector": "N/A"},
    "Exposed Source Map": {"score": 5.3, "severity": "Medium", "vector": "N/A"},
    "Missing Content Security Policy": {"score": 5.3, "severity": "Medium", "vector": "N/A"},
    "Weak Content Security Policy": {"score": 6.5, "severity": "Medium", "vector": "N/A"},
    "Missing HSTS": {"score": 5.3, "severity": "Medium", "vector": "N/A"},
    "Client-Side Open Redirect Risk": {"score": 6.1, "severity": "Medium", "vector": "N/A"},
}


def estimate_cvss(vuln_type):
    cvss = CVSS_MAP.get(vuln_type, {})
    return {
        "cvss_score": cvss.get("score", 0.0),
        "cvss_severity": cvss.get("severity", "Unknown"),
        "cvss_vector": cvss.get("vector", DEFAULT_CVSS_VECTOR),
        "cvss_version": DEFAULT_CVSS_VERSION,
    }
