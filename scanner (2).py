import hashlib
import re
import urllib.parse
import ipaddress
from pathlib import Path


# ── Threat intelligence feeds (no API key needed) ──────────────────────────

KNOWN_MALICIOUS_DOMAINS = {
    "malware.testing.google.test",
    "testsafebrowsing.appspot.com",
    "eicar.org",
    "wicar.org",
    "amtso.org",
}

SUSPICIOUS_TLDS = {".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".click", ".download", ".zip"}

SUSPICIOUS_KEYWORDS = [
    "free-download", "crack", "keygen", "torrent", "warez",
    "malware", "virus", "trojan", "ransomware", "phish",
    "win-prize", "you-won", "claim-reward", "verify-account",
    "update-your", "confirm-password", "secure-login",
]

SAFE_DOMAINS = {
    "google.com", "youtube.com", "github.com", "microsoft.com",
    "apple.com", "amazon.com", "wikipedia.org", "cloudflare.com",
    "stackoverflow.com", "reddit.com", "twitter.com", "x.com",
    "facebook.com", "linkedin.com", "instagram.com", "anthropic.com",
}

# Known dangerous file extensions
DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".com", ".msi", ".scr", ".pif",
    ".vbs", ".vbe", ".js", ".jse", ".ws", ".wsf", ".wsc", ".wsh",
    ".ps1", ".ps1xml", ".ps2", ".ps2xml", ".psc1", ".psc2",
    ".msh", ".msh1", ".msh2", ".mshxml", ".msh1xml", ".msh2xml",
    ".jar", ".dll", ".so", ".dylib", ".elf",
    ".hta", ".cpl", ".msc", ".reg",
}

SUSPICIOUS_EXTENSIONS = {
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2",
    ".iso", ".img", ".dmg",
    ".pdf", ".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm",
}

# EICAR test string (safe anti-malware test)
EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

KNOWN_MALWARE_HASHES_MD5 = {
    "44d88612fea8a8f36de82e1278abb02f",  # EICAR test file MD5
}

KNOWN_MALWARE_HASHES_SHA256 = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",  # EICAR SHA256
}


# ── URL Scanner ─────────────────────────────────────────────────────────────

def scan_url(url: str) -> dict:
    url = url.strip()
    if not url.startswith(("http://", "https://", "ftp://")):
        url = "http://" + url

    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return _error_result("Could not parse URL")

    hostname = parsed.hostname or ""
    scheme = parsed.scheme
    path = parsed.path.lower()
    full = url.lower()
    score = 0
    checks = []

    # 1. Protocol
    if scheme == "https":
        checks.append({"name": "HTTPS", "status": "pass", "detail": "Connection is encrypted"})
    elif scheme == "http":
        checks.append({"name": "HTTPS", "status": "warn", "detail": "Unencrypted HTTP connection"})
        score += 10
    else:
        checks.append({"name": "Protocol", "status": "fail", "detail": f"Unusual scheme: {scheme}"})
        score += 25

    # 2. Known safe/malicious domain
    root = _root_domain(hostname)
    if root in SAFE_DOMAINS:
        checks.append({"name": "Domain reputation", "status": "pass", "detail": f"{hostname} is a trusted domain"})
        # Fix: don't subtract below 0; just skip decrement to avoid confusion
    elif hostname in KNOWN_MALICIOUS_DOMAINS or root in KNOWN_MALICIOUS_DOMAINS:
        checks.append({"name": "Domain reputation", "status": "fail", "detail": "Domain is on malware blacklist"})
        score += 80
    else:
        checks.append({"name": "Domain reputation", "status": "info", "detail": "Domain not in known-good list"})
        score += 5

    # 3. Suspicious TLD
    tld = _get_tld(hostname)
    if tld in SUSPICIOUS_TLDS:
        checks.append({"name": "TLD check", "status": "fail", "detail": f"High-risk TLD: {tld}"})
        score += 30
    else:
        checks.append({"name": "TLD check", "status": "pass", "detail": f"TLD {tld!r} is common"})

    # 4. IP address as hostname
    try:
        ipaddress.ip_address(hostname)
        checks.append({"name": "IP hostname", "status": "warn", "detail": "URL uses raw IP address instead of domain"})
        score += 20
    except ValueError:
        checks.append({"name": "IP hostname", "status": "pass", "detail": "Uses proper domain name"})

    # 5. Suspicious keywords
    kw_hits = [k for k in SUSPICIOUS_KEYWORDS if k in full]
    if kw_hits:
        checks.append({"name": "Keyword scan", "status": "fail",
                        "detail": f"Suspicious keywords: {', '.join(kw_hits[:3])}"})
        score += 15 * len(kw_hits)
    else:
        checks.append({"name": "Keyword scan", "status": "pass", "detail": "No suspicious keywords detected"})

    # 6. URL length
    if len(url) > 200:
        checks.append({"name": "URL length", "status": "warn", "detail": f"Unusually long URL ({len(url)} chars)"})
        score += 10
    else:
        checks.append({"name": "URL length", "status": "pass", "detail": f"URL length OK ({len(url)} chars)"})

    # 7. Punycode / homograph
    if "xn--" in hostname:
        checks.append({"name": "Homograph check", "status": "warn",
                        "detail": "Punycode domain — possible homograph attack"})
        score += 25
    else:
        checks.append({"name": "Homograph check", "status": "pass", "detail": "No punycode detected"})

    # 8. Redirect chains in URL
    encoded_url_count = full.count("http%3a") + full.count("https%3a")
    if encoded_url_count > 0:
        checks.append({"name": "Redirect check", "status": "warn",
                        "detail": "URL contains encoded redirect target"})
        score += 15
    else:
        checks.append({"name": "Redirect check", "status": "pass", "detail": "No embedded redirects"})

    # 9. Subdomain depth
    parts = hostname.split(".")
    if len(parts) > 4:
        checks.append({"name": "Subdomain depth", "status": "warn",
                        "detail": f"{len(parts)-2} subdomains — often used in phishing"})
        score += 15
    else:
        checks.append({"name": "Subdomain depth", "status": "pass", "detail": "Normal subdomain depth"})

    score = max(0, min(score, 100))
    verdict, color = _score_to_verdict(score)

    return {
        "type": "url",
        "target": url,
        "score": score,
        "verdict": verdict,
        "color": color,
        "checks": checks,
        "meta": {
            "hostname": hostname,
            "scheme": scheme,
            "path": parsed.path,
        },
    }


# ── File Scanner ─────────────────────────────────────────────────────────────

def scan_file(filename: str, data: bytes) -> dict:
    score = 0
    checks = []
    ext = Path(filename).suffix.lower()
    size = len(data)

    # 1. File size
    if size == 0:
        checks.append({"name": "File size", "status": "warn", "detail": "Empty file"})
        score += 5
    elif size > 50 * 1024 * 1024:
        checks.append({"name": "File size", "status": "warn",
                        "detail": f"Large file: {size / 1024 / 1024:.1f} MB"})
        score += 5
    else:
        checks.append({"name": "File size", "status": "pass",
                        "detail": f"Size: {_human_size(size)}"})

    # 2. Extension check
    if ext in DANGEROUS_EXTENSIONS:
        checks.append({"name": "Extension", "status": "fail",
                        "detail": f"{ext!r} is a high-risk executable type"})
        score += 40
    elif ext in SUSPICIOUS_EXTENSIONS:
        checks.append({"name": "Extension", "status": "warn",
                        "detail": f"{ext!r} can carry embedded threats"})
        score += 15
    else:
        checks.append({"name": "Extension", "status": "pass",
                        "detail": f"{ext!r} is a common benign extension"})

    # 3. Hash check
    md5 = hashlib.md5(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()
    sha256 = hashlib.sha256(data).hexdigest()

    if md5 in KNOWN_MALWARE_HASHES_MD5 or sha256 in KNOWN_MALWARE_HASHES_SHA256:
        checks.append({"name": "Hash reputation", "status": "fail",
                        "detail": "File hash matches known malware database"})
        score += 100
    else:
        checks.append({"name": "Hash reputation", "status": "pass",
                        "detail": "Hash not found in local malware database"})

    # 4. Magic bytes detection
    detected_type = _detect_magic(data)
    checks.append({"name": "File magic", "status": "info",
                    "detail": f"Detected type: {detected_type}"})

    if detected_type == "PE Executable" and ext not in {".exe", ".dll", ".scr"}:
        checks.append({"name": "Magic/extension mismatch", "status": "fail",
                        "detail": "PE executable disguised with wrong extension"})
        score += 50
    elif detected_type == "ELF Binary" and ext not in {".elf", ".so", ""}:
        checks.append({"name": "Magic/extension mismatch", "status": "warn",
                        "detail": "ELF binary with unexpected extension"})
        score += 30
    else:
        checks.append({"name": "Magic/extension mismatch", "status": "pass",
                        "detail": "Extension matches file content"})

    # 5. EICAR test string
    if EICAR_SIGNATURE in data:
        checks.append({"name": "EICAR test", "status": "fail",
                        "detail": "EICAR anti-malware test string detected"})
        score += 80

    # 6. Entropy analysis
    entropy = _calc_entropy(data)
    if entropy > 7.5:
        checks.append({"name": "Entropy", "status": "warn",
                        "detail": f"Very high entropy ({entropy:.2f}/8) — possible packing or encryption"})
        score += 20
    elif entropy > 6.5:
        checks.append({"name": "Entropy", "status": "info",
                        "detail": f"Elevated entropy ({entropy:.2f}/8)"})
        score += 5
    else:
        checks.append({"name": "Entropy", "status": "pass",
                        "detail": f"Normal entropy ({entropy:.2f}/8)"})

    # 7. Suspicious strings
    suspicious_str_hits = _scan_strings(data)
    if suspicious_str_hits:
        checks.append({"name": "String analysis", "status": "warn",
                        "detail": f"Suspicious strings: {', '.join(suspicious_str_hits[:4])}"})
        score += 10 * len(suspicious_str_hits)
    else:
        checks.append({"name": "String analysis", "status": "pass",
                        "detail": "No suspicious strings found"})

    score = max(0, min(score, 100))
    verdict, color = _score_to_verdict(score)

    return {
        "type": "file",
        "target": filename,
        "score": score,
        "verdict": verdict,
        "color": color,
        "checks": checks,
        "meta": {
            "size": _human_size(size),
            "md5": md5,
            "sha1": sha1,
            "sha256": sha256,
            "entropy": round(entropy, 2),
            "detected_type": detected_type,
        },
    }


# ── Helpers ──────────────────────────────────────────────────────────────────

def _score_to_verdict(score: int):
    if score <= 10:
        return "Clean", "green"
    elif score <= 35:
        return "Low Risk", "yellow"
    elif score <= 65:
        return "Suspicious", "orange"
    else:
        return "Malicious", "red"


def _root_domain(hostname: str) -> str:
    parts = hostname.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else hostname


def _get_tld(hostname: str) -> str:
    parts = hostname.split(".")
    return "." + parts[-1] if parts else ""


def _human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _detect_magic(data: bytes) -> str:
    if data[:2] == b"MZ":           return "PE Executable"
    if data[:4] == b"\x7fELF":     return "ELF Binary"
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"): return "ZIP Archive"
    if data[:3] == b"\xff\xd8\xff": return "JPEG Image"
    if data[:8] == b"\x89PNG\r\n\x1a\n": return "PNG Image"
    if data[:4] == b"%PDF":         return "PDF Document"
    if data[:4] == b"Rar!":         return "RAR Archive"
    if data[:6] in (b"GIF87a", b"GIF89a"): return "GIF Image"
    try:
        data[:512].decode("utf-8")
        return "Text / Script"
    except Exception:
        return "Binary / Unknown"


def _calc_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    import math
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def _scan_strings(data: bytes) -> list:
    SUSPICIOUS = [
        b"cmd.exe", b"powershell", b"WScript", b"CreateObject",
        b"eval(", b"exec(", b"base64_decode", b"shell_exec",
        b"wget ", b"curl ", b"/etc/passwd", b"HKEY_LOCAL_MACHINE",
        b"RegOpenKey", b"VirtualAlloc", b"WriteProcessMemory",
        b"CreateRemoteThread", b"keylogger", b"ransomware",
    ]
    return [s.decode(errors="replace") for s in SUSPICIOUS if s.lower() in data.lower()]


def _error_result(msg: str) -> dict:
    # Fix: was "gray" — frontend has no "gray" key in its color map, causing a
    # fallback to the "warning" style with a "?" icon. Changed to "orange"
    # so the UI shows ⚠ SUSPICIOUS which is the closest meaningful verdict.
    return {
        "type": "error", "target": "", "score": 0,
        "verdict": "Error", "color": "orange",
        "checks": [{"name": "Parse error", "status": "fail", "detail": msg}],
        "meta": {},
    }
