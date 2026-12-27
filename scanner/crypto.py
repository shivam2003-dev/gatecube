"""Builds a CycloneDX 1.6 CBOM from source patterns and certificate files.

Detection is pattern based: it reports algorithms named in code that is about cryptography.
It does not prove that the code runs.
"""
import os
import re
import uuid
from datetime import datetime, timezone

from quality import CODE_EXT, read, walk

# name, primitive, weak today, broken by a quantum computer, pattern
ALGORITHMS = [
    ("MD5", "hash", True, False, r"(?<![a-z0-9])md5(?![a-z0-9])"),
    ("SHA-1", "hash", True, False, r"(?<![a-z0-9])sha-?1(?![a-z0-9])"),
    ("SHA-256", "hash", False, False, r"(?<![a-z0-9])sha-?_?256(?![a-z0-9])"),
    ("SHA-384", "hash", False, False, r"(?<![a-z0-9])sha-?_?384(?![a-z0-9])"),
    ("SHA-512", "hash", False, False, r"(?<![a-z0-9])sha-?_?512(?![a-z0-9])"),
    ("SHA-3", "hash", False, False, r"(?<![a-z0-9])(?:sha-?3|keccak)(?:[-_]?\d{3})?(?![a-z0-9])"),
    ("bcrypt", "kdf", False, False, r"(?<![a-z])bcrypt"),
    ("scrypt", "kdf", False, False, r"(?<![a-z])scrypt"),
    ("Argon2", "kdf", False, False, r"argon2"),
    ("PBKDF2", "kdf", False, False, r"pbkdf2"),
    ("DES", "block-cipher", True, False, r"['\"]des(?:[-/][a-z0-9/-]+)?['\"]|\bdes\.new\b|\bdes\.newcipher\b"),
    ("3DES", "block-cipher", True, False, r"desede|triple_?des|des-ede3|(?<![a-z0-9])3des"),
    ("RC4", "stream-cipher", True, False, r"(?<![a-z0-9])(?:rc4|arc4|arcfour)(?![a-z0-9])"),
    ("AES", "block-cipher", False, False, r"(?<![a-z])aes(?![a-z])"),
    ("ChaCha20", "stream-cipher", False, False, r"chacha20"),
    ("RSA", "pke", False, True, r"(?<![a-z])rsa(?![a-z])|['\"](?:rs|ps)(?:256|384|512)['\"]"),
    ("ECDSA", "signature", False, True, r"ecdsa|['\"]es(?:256|384|512)k?['\"]|secp\d{3}[rk]1"),
    ("ECDH", "key-agree", False, True, r"(?<![a-z])ecdhe?(?![a-z])|x25519|curve25519"),
    ("Ed25519", "signature", False, True, r"ed25519|['\"]eddsa['\"]"),
    ("Diffie-Hellman", "key-agree", False, True, r"diffie-?_?hellman|\bdhparam"),
    ("DSA", "signature", True, True, r"(?<![a-z])dsa(?![a-z])"),
    ("ML-KEM", "kem", False, False, r"ml-?_?kem|kyber"),
    ("ML-DSA", "signature", False, False, r"ml-?_?dsa|dilithium"),
    ("HMAC", "mac", False, False, r"hmac|['\"]hs(?:256|384|512)['\"]"),
]
ALGORITHMS = [(n, p, w, q, re.compile(rx, re.I)) for n, p, w, q, rx in ALGORITHMS]
PROTOCOLS = [
    ("SSL", "3.0", True, re.compile(r"sslv?3|ssl_?v23_|protocol_sslv", re.I)),
    ("TLS", "1.0", True, re.compile(r"tls_?v?1[._]0|tlsv1(?![._\d])|versiontls10", re.I)),
    ("TLS", "1.1", True, re.compile(r"tls_?v?1[._]1|versiontls11", re.I)),
    ("TLS", "1.2", False, re.compile(r"tls_?v?1[._]2|versiontls12", re.I)),
    ("TLS", "1.3", False, re.compile(r"tls_?v?1[._]3|versiontls13", re.I)),
]
CONTEXT = re.compile(r"hash|cipher|crypt|digest|hmac|sign|verif|secret|ssl|tls|jwt|jws|jose|algorithm|"
                     r"keypair|privatekey|publickey|private_key|public_key|getinstance|\.new\(|pbkdf|x509", re.I)
COMMENT = ("//", "#", "*", "/*", "--", "<!--")
EXTRA_EXT = {".tf", ".yaml", ".yml", ".conf", ".properties", ".toml", ".sh"}
CERT_EXT = {".pem", ".crt", ".cer", ".der", ".pub"}


def scan_text(text):
    """Yield (kind, name, detail, weak, quantum, line)."""
    for number, line in enumerate(text.splitlines(), 1):
        if len(line) > 1000 or line.lstrip().startswith(COMMENT) or not CONTEXT.search(line):
            continue
        for name, primitive, weak, quantum, rx in ALGORITHMS:
            if rx.search(line):
                yield "algorithm", name, primitive, weak, quantum, number
        for name, version, weak, rx in PROTOCOLS:
            if rx.search(line):
                yield "protocol", name, version, weak, False, number


def read_certificates(path):
    from cryptography import x509

    with open(path, "rb") as fh:
        data = fh.read()
    try:
        certs = x509.load_pem_x509_certificates(data) if b"BEGIN CERTIFICATE" in data else [x509.load_der_x509_certificate(data)]
    except Exception:
        return []
    out = []
    for c in certs:
        key = c.public_key()
        out.append({"subject": c.subject.rfc4514_string()[:300], "issuer": c.issuer.rfc4514_string()[:300],
                    "not_before": c.not_valid_before_utc, "not_after": c.not_valid_after_utc,
                    "key": type(key).__name__.lstrip("_").replace("PublicKey", ""),
                    "bits": getattr(key, "key_size", None)})
    return out


def run(root):
    assets, findings, now = {}, [], datetime.now(timezone.utc)
    for path, rel in walk(root, CODE_EXT | EXTRA_EXT):
        for kind, name, detail, weak, quantum, line in scan_text(read(path)):
            a = assets.setdefault((kind, name, detail if kind == "protocol" else ""),
                                  {"kind": kind, "name": name, "detail": detail, "weak": weak,
                                   "quantum": quantum, "where": []})
            a["where"].append((rel, line))
    components = []
    for a in assets.values():
        if a["kind"] == "algorithm":
            title = a["name"]
            props = {"assetType": "algorithm", "algorithmProperties": {"primitive": a["detail"]}}
            if a["quantum"]:
                props["algorithmProperties"]["nistQuantumSecurityLevel"] = 0
        else:
            title = f"{a['name']} {a['detail']}"
            props = {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": a["detail"]}}
        components.append({
            "type": "cryptographic-asset", "bom-ref": f"crypto/{title}".replace(" ", "-"), "name": title,
            "cryptoProperties": props,
            "properties": [{"name": "gatecube:weak", "value": str(a["weak"]).lower()},
                           {"name": "gatecube:quantumVulnerable", "value": str(a["quantum"]).lower()},
                           {"name": "gatecube:occurrences", "value": str(len(a["where"]))}],
            "evidence": {"occurrences": [{"location": f, "line": n} for f, n in a["where"][:100]]}})
        if a["weak"]:
            for f in sorted({f for f, _ in a["where"]}):
                line = min(n for g, n in a["where"] if g == f)
                findings.append({
                    "category": "crypto", "rule": f"weak-{title.lower().replace(' ', '-')}", "file": f, "line": line,
                    "severity": "low" if a["detail"] == "hash" else "medium", "key": "",
                    "title": f"{title} is no longer secure",
                    "description": f"{title} is named in cryptographic code here. Replace it if it protects data, "
                                   "passwords or signatures. Checksums that are not a security control can be ignored."})
    for path, rel in walk(root, CERT_EXT):
        for i, c in enumerate(read_certificates(path)):
            weak = c["key"] == "RSA" and (c["bits"] or 0) < 2048
            components.append({
                "type": "cryptographic-asset", "bom-ref": f"cert/{rel}#{i}", "name": c["subject"] or rel,
                "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                    "subjectName": c["subject"], "issuerName": c["issuer"],
                    "notValidBefore": c["not_before"].isoformat(), "notValidAfter": c["not_after"].isoformat()}},
                "properties": [{"name": "gatecube:weak", "value": str(weak).lower()},
                               {"name": "gatecube:quantumVulnerable", "value": "true"},
                               {"name": "gatecube:key", "value": f"{c['key']} {c['bits'] or ''}".strip()},
                               {"name": "gatecube:occurrences", "value": "1"}],
                "evidence": {"occurrences": [{"location": rel}]}})
            if weak or c["not_after"] < now:
                findings.append({
                    "category": "crypto", "rule": "weak-certificate" if weak else "expired-certificate",
                    "severity": "medium", "file": rel, "line": 1, "key": str(i),
                    "title": f"Certificate uses a {c['bits']}-bit RSA key" if weak
                             else f"Certificate expired on {c['not_after']:%d %b %Y}",
                    "description": f"Subject: {c['subject']}. Replace this certificate if anything still uses it."})
    components.sort(key=lambda c: c["bom-ref"])
    return {"findings": findings, "cbom": {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": now.isoformat(timespec="seconds"),
                     "tools": {"components": [{"type": "application", "name": "gatecube"}]}},
        "components": components}}
