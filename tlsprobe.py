#!/usr/bin/env python3
"""
tlsprobe - TLS certificate chain, cipher and security header scanner.
Zero dependencies. Python 3.8+.

  python tlsprobe.py rbxlctr.com
  python tlsprobe.py rbxlctr.com --full
  python tlsprobe.py rbxlctr.com --ports 443,8443,2053
  python tlsprobe.py --file hosts.txt
  python tlsprobe.py rbxlctr.com --json out.json
"""

import argparse
import json
import socket
import ssl
import sys
import time
from datetime import datetime, timezone

# ---------------------------------------------------------------- TLS probes

# Cipher suites worth naming. (openssl_name, tls_version, bits, note)
WEAK_CIPHERS = {
    "TLS_RSA_EXPORT_WITH_RC4_40_MD5": ("EXPORT", 40, "export-grade RC4"),
    "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA": ("EXPORT", 40, "export-grade DES"),
    "TLS_RSA_WITH_RC4_128_MD5": ("TLSv1.2", 128, "RC4 stream cipher"),
    "TLS_RSA_WITH_RC4_128_SHA": ("TLSv1.2", 128, "RC4 stream cipher"),
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA": ("TLSv1.2", 112, "3DES, Sweet32"),
    "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA": ("TLSv1.2", 112, "3DES, Sweet32"),
    "TLS_RSA_WITH_NULL_SHA": ("TLSv1.2", 0, "no encryption"),
    "TLS_RSA_WITH_NULL_MD5": ("TLSv1.2", 0, "no encryption"),
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256": ("TLSv1.2", 128, "CBC, no AEAD"),
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA": ("TLSv1.2", 256, "CBC, no AEAD"),
    "TLS_RSA_WITH_AES_128_CBC_SHA": ("TLSv1.2", 128, "no forward secrecy"),
    "TLS_RSA_WITH_AES_256_CBC_SHA": ("TLSv1.2", 256, "no forward secrecy"),
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": ("TLSv1.2", 128, "AEAD, ok"),
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384": ("TLSv1.2", 256, "AEAD, ok"),
    "TLS_AES_128_GCM_SHA256": ("TLSv1.3", 128, "AEAD, ok"),
    "TLS_AES_256_GCM_SHA384": ("TLSv1.3", 256, "AEAD, ok"),
    "TLS_CHACHA20_POLY1305_SHA256": ("TLSv1.3", 256, "AEAD, ok"),
}

# Protocol versions we probe for, newest first.
PROBE_VERSIONS = [
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1", ssl.TLSVersion.SSLv3 if hasattr(ssl, "TLSVersion") else None),
]

# Cipher suites to offer when probing for a specific version.
PROBE_SUITES = {
    "TLSv1.3": None,  # let the library pick
    "TLSv1.2": [
        "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-RSA-AES256-SHA384",
        "AES256-GCM-SHA384",
        "AES128-SHA256",
        "AES256-SHA256",
    ],
    "TLSv1.1": ["AES256-SHA", "AES128-SHA", "DES-CBC3-SHA"],
    "TLSv1": ["AES256-SHA", "DES-CBC3-SHA", "RC4-SHA"],
}

HEADER_CHECKS = [
    ("strict-transport-security", "HSTS",
     "browser will refuse plain HTTP for this host"),
    ("content-security-policy", "CSP",
     "no script/style injection policy"),
    ("x-content-type-options", "nosniff",
     "browser may sniff the response type"),
    ("x-frame-options", "frame guard",
     "clickjacking: page can be framed"),
    ("referrer-policy", "referrer policy",
     "full URL leaks to third parties"),
    ("permissions-policy", "permissions policy",
     "no restriction on camera/mic/geolocation"),
    ("cross-origin-opener-policy", "COOP",
     "no isolation from cross-origin windows"),
    ("cross-origin-resource-policy", "CORP",
     "resource can be embedded anywhere"),
    ("content-security-policy-report-only", "CSP report-only",
     "policy is monitored but not enforced"),
]

CT_REQUIRED = "ct"  # certificate transparency


# ---------------------------------------------------------------- helpers

def parse_host_port(target, default_port=443):
    if "://" in target:
        target = target.split("://", 1)[1]
    target = target.split("/", 1)[0]
    if ":" in target:
        host, port = target.rsplit(":", 1)
        return host, int(port)
    return target, default_port


def grab_cert(host, port, timeout, servername=None, insecure=True):
    """Return (peer_cert_dict, negotiated_version, cipher_name) or raise."""
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=servername or host) as tls:
            cert = tls.getpeercert(binary_form=False)
            der = tls.getpeercert(binary_form=True)
            ver = tls.version()
            cipher = tls.cipher()
    return {
        "peercert": cert,
        "der": der,
        "version": ver,
        "cipher": cipher,
    }


def cert_summary(cert):
    if not cert:
        return None
    def flat(name):
        out = []
        for rdn in cert.get(name, []):
            for k, v in rdn:
                out.append(v)
        return out
    not_before = cert.get("notBefore")
    not_after = cert.get("notAfter")
    days = None
    if not_after:
        try:
            dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            dt = dt.replace(tzinfo=timezone.utc)
            days = (dt - datetime.now(timezone.utc)).days
        except ValueError:
            pass
    return {
        "subject": ", ".join(flat("subject")),
        "issuer": ", ".join(flat("issuer")),
        "serial": cert.get("serialNumber"),
        "not_before": not_before,
        "not_after": not_after,
        "days_left": days,
        "sans": [v for _, v in cert.get("subjectAltName", [])],
        "ocsp": [v for k, v in cert.get("OCSP", [])] if cert.get("OCSP") else [],
        "ca_issuers": [v for _, v in cert.get("caIssuers", [])] if cert.get("caIssuers") else [],
    }


def probe_version(host, port, label, timeout, servername=None):
    """Try to negotiate one specific protocol version. Returns dict."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    try:
        ctx.maximum_version = ctx.minimum_version = PROBE_VERSIONS[
            [p[0] for p in PROBE_VERSIONS].index(label)][1]
    except (ValueError, AttributeError):
        return {"version": label, "supported": False, "error": "not available in this build"}
    suites = PROBE_SUITES.get(label)
    if suites:
        try:
            ctx.set_ciphers(":".join(suites) + ":@SECLEVEL=0")
        except ssl.SSLError:
            pass
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=servername or host) as tls:
                return {
                    "version": label,
                    "supported": True,
                    "cipher": tls.cipher()[0] if tls.cipher() else None,
                }
    except ssl.SSLError as e:
        msg = str(e)
        if "no protocols available" in msg or "unsupported protocol" in msg:
            return {"version": label, "supported": False, "error": "rejected"}
        return {"version": label, "supported": False, "error": msg[:80]}
    except (socket.timeout, OSError) as e:
        return {"version": label, "supported": False, "error": str(e)[:80]}


def fetch_headers(host, port, path, timeout, use_tls=True, servername=None):
    """Minimal HTTP GET, returns (status, headers_dict, body_head)."""
    if use_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = socket.create_connection((host, port), timeout=timeout)
        sock = ctx.wrap_socket(sock, server_hostname=servername or host)
    else:
        sock = socket.create_connection((host, port), timeout=timeout)
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {servername or host}\r\n"
        "User-Agent: tlsprobe/1.0\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n"
    )
    try:
        sock.sendall(req.encode())
        chunks = []
        while True:
            b = sock.recv(65536)
            if not b:
                break
            chunks.append(b)
            if sum(len(c) for c in chunks) > 262144:
                break
    finally:
        sock.close()
    data = b"".join(chunks)
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = 0
    if lines and lines[0].startswith("HTTP/"):
        try:
            status = int(lines[0].split()[1])
        except (IndexError, ValueError):
            status = 0
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, body[:4096]


def chain_from_der(der):
    """Split a DER blob into its certificates (crude but works for single certs)."""
    if not der:
        return []
    certs = []
    i = 0
    n = len(der)
    while i < n:
        if der[i] != 0x30:
            break
        if i + 2 > n:
            break
        l = der[i + 1]
        if l & 0x80:
            nb = l & 0x7F
            if nb == 0 or i + 1 + nb > n:
                break
            length = int.from_bytes(der[i + 2:i + 2 + nb], "big")
            hdr = 2 + nb
        else:
            length = l
            hdr = 2
        end = i + hdr + length
        if end > n:
            break
        certs.append(der[i:end])
        i = end
    return certs


# ---------------------------------------------------------------- checks

def run_checks(host, port, timeout, servername, full):
    result = {"host": host, "port": port, "findings": [], "ok": []}
    add = result["findings"].append
    ok = result["ok"].append

    # --- certificate
    try:
        info = grab_cert(host, port, timeout, servername)
    except Exception as e:
        result["error"] = f"TLS handshake failed: {e}"
        return result

    cert = cert_summary(info["peercert"])
    result["negotiated"] = info["version"]
    result["cipher"] = info["cipher"]
    result["cert"] = cert
    result["chain_len"] = len(chain_from_der(info["der"]))

    if cert:
        if cert["days_left"] is not None:
            if cert["days_left"] < 0:
                add(("CRIT", f"certificate expired {-cert['days_left']} days ago"))
            elif cert["days_left"] < 14:
                add(("WARN", f"certificate expires in {cert['days_left']} days"))
            else:
                ok(f"certificate valid for {cert['days_left']} more days")
        if not cert["sans"]:
            add(("WARN", "no Subject Alternative Name extension"))
        if cert["issuer"].lower().startswith("common-name=") or "self" in cert["subject"].lower():
            add(("WARN", "certificate appears self-signed"))
        if not cert["ocsp"]:
            add(("INFO", "no OCSP responder in certificate"))
        if len(cert["sans"]) > 12:
            add(("INFO", f"SAN list is large ({len(cert['sans'])} names) - broad coverage"))

    # --- protocol versions
    versions = []
    for label, _ in PROBE_VERSIONS:
        r = probe_version(host, port, label, timeout, servername)
        versions.append(r)
        if r["supported"]:
            ok(f"{label} supported")
        else:
            add(("INFO", f"{label} not offered ({r.get('error', 'rejected')})"))
    result["versions"] = versions
    supported = [v["version"] for v in versions if v["supported"]]
    if "TLSv1" in supported or "TLSv1.1" in supported:
        add(("CRIT", "legacy protocol enabled: " + ", ".join(
            v for v in supported if v in ("TLSv1", "TLSv1.1"))))

    # --- cipher strength
    cipher = info["cipher"]
    if cipher:
        name, ver, bits, note = cipher
        result["cipher_detail"] = {"name": name, "version": ver, "bits": bits, "note": note}
        if bits and bits < 128:
            add(("CRIT", f"negotiated cipher is only {bits}-bit: {name}"))
        elif name in WEAK_CIPHERS and WEAK_CIPHERS[name][3] != "AEAD, ok":
            add(("WARN", f"weak cipher negotiated: {name} ({note})"))
        else:
            ok(f"cipher {name} ({ver}, {bits} bit, {note})")
        if "RSA_WITH" in name and "ECDHE" not in name:
            add(("WARN", "no forward secrecy - RSA key exchange in use"))

    # --- HTTP security headers
    try:
        status, headers, body = fetch_headers(
            host, port, "/", timeout, use_tls=True, servername=servername)
        result["http_status"] = status
        result["headers"] = headers
        for key, label, why in HEADER_CHECKS:
            if key not in headers:
                sev = "CRIT" if key == "strict-transport-security" else "WARN"
                add((sev, f"missing {label}: {why}"))
            else:
                ok(f"{label} present: {headers[key][:90]}")
        hsts = headers.get("strict-transport-security", "")
        if hsts:
            if "max-age=" not in hsts:
                add(("WARN", "HSTS has no max-age"))
            else:
                try:
                    ma = int(hsts.split("max-age=")[1].split(";")[0].strip())
                    if ma < 15552000:
                        add(("WARN", f"HSTS max-age only {ma}s (want >= 15552000)"))
                    else:
                        ok(f"HSTS max-age {ma}s")
                except ValueError:
                    add(("WARN", "HSTS max-age is not a number"))
            if "includeSubDomains" not in hsts:
                add(("INFO", "HSTS does not cover subdomains"))
        csp = headers.get("content-security-policy", "")
        if csp:
            if "default-src" not in csp and "script-src" not in csp:
                add(("WARN", "CSP has no default-src or script-src"))
            if "unsafe-inline" in csp:
                add(("WARN", "CSP allows unsafe-inline"))
            if "report-uri" not in csp and "report-to" not in csp:
                add(("INFO", "CSP has no violation reporting"))
        if "server" in headers:
            add(("INFO", f"server banner exposed: {headers['server']}"))
        if "x-powered-by" in headers:
            add(("INFO", f"x-powered-by exposed: {headers['x-powered-by']}"))
        # certificate transparency
        if not cert or not cert.get("ocsp"):
            add(("INFO", "cannot confirm Certificate Transparency from the cert alone"))
        else:
            ok("OCSP stapling endpoint advertised")
    except Exception as e:
        add(("INFO", f"HTTP probe failed: {str(e)[:90]}"))

    # --- extra ports
    if full:
        for extra in (80, 8443, 2053, 2083, 2087, 2096):
            if extra == port:
                continue
            try:
                grab_cert(host, extra, timeout, servername)
                ok(f"port {extra} also serves TLS")
                result.setdefault("alt_tls_ports", []).append(extra)
            except Exception:
                pass
    return result


# ---------------------------------------------------------------- output

C = {
    "CRIT": "\033[91m", "WARN": "\033[93m", "INFO": "\033[96m",
    "OK": "\033[92m", "B": "\033[1m", "D": "\033[2m", "0": "\033[0m",
}


def colour(text, key):
    if not sys.stdout.isatty():
        return text
    return f"{C.get(key, '')}{text}{C['0']}"


def report(r):
    host, port = r["host"], r["port"]
    print()
    print(colour(f"=== {host}:{port} ===", "B"))
    if r.get("error"):
        print("  " + colour(r["error"], "CRIT"))
        return
    cert = r.get("cert") or {}
    print(f"  negotiated   {r.get('negotiated')}  {r.get('cipher')}")
    if cert:
        print(f"  subject      {cert['subject']}")
        print(f"  issuer       {cert['issuer']}")
        print(f"  serial       {cert['serial']}")
        print(f"  valid        {cert['not_before']}  ->  {cert['not_after']}"
              f"  ({cert['days_left']} days)")
        sans = cert.get("sans") or []
        print(f"  SANs         {len(sans)}" + (f": {', '.join(sans[:8])}" if sans else ""))
        if cert.get("ocsp"):
            print(f"  OCSP         {', '.join(cert['ocsp'])}")
    print(f"  chain certs  {r.get('chain_len')}")
    vs = r.get("versions") or []
    if vs:
        print("  protocols    " + "  ".join(
            colour(v["version"], "OK" if v["supported"] else "D") for v in vs))
    if r.get("http_status"):
        print(f"  HTTP         {r['http_status']}")
    print()
    for sev, msg in r["findings"]:
        print(f"  {colour(sev.ljust(4), sev)} {msg}")
    for msg in r["ok"]:
        print(f"  {colour('ok  ', 'OK')} {msg}")
    counts = {}
    for sev, _ in r["findings"]:
        counts[sev] = counts.get(sev, 0) + 1
    print()
    print("  " + colour(
        f"{counts.get('CRIT', 0)} critical, {counts.get('WARN', 0)} warning, "
        f"{counts.get('INFO', 0)} info, {len(r['ok'])} passed", "B"))


def main():
    ap = argparse.ArgumentParser(description="TLS cert, cipher and header scanner")
    ap.add_argument("target", nargs="?", help="host, host:port or https://url")
    ap.add_argument("--ports", help="comma separated ports to try")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--servername", help="SNI / Host header override")
    ap.add_argument("--full", action="store_true", help="also probe alt TLS ports")
    ap.add_argument("--file", help="read one target per line")
    ap.add_argument("--json", help="write results to a JSON file")
    ap.add_argument("--quiet", action="store_true", help="only print findings")
    a = ap.parse_args()

    targets = []
    if a.file:
        with open(a.file) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(line)
    if a.target:
        targets.append(a.target)
    if not targets:
        ap.print_help()
        return 1

    ports = [int(p) for p in a.ports.split(",")] if a.ports else [443]
    results = []
    for t in targets:
        host, base = parse_host_port(t)
        for p in ports:
            r = run_checks(host, p, a.timeout, a.servername or host, a.full)
            results.append(r)
            if not a.quiet:
                report(r)
            else:
                for sev, msg in r["findings"]:
                    if sev != "INFO":
                        print(f"{host}:{p} {sev} {msg}")

    if len(results) > 1:
        print()
        print(colour("=== summary ===", "B"))
        for r in results:
            c = {}
            for sev, _ in r["findings"]:
                c[sev] = c.get(sev, 0) + 1
            print(f"  {r['host']}:{r['port']:<6} "
                  f"{c.get('CRIT', 0)} crit  {c.get('WARN', 0)} warn  "
                  f"{c.get('INFO', 0)} info  {len(r['ok'])} pass")

    if a.json:
        with open(a.json, "w") as f:
            json.dump(results, f, indent=2, default=str)
        print(colour(f"\nwrote {a.json}", "OK"))
    return 0


if __name__ == "__main__":
    sys.exit(main())