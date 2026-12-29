# tlsprobe

TLS certificate, cipher and security header scanner. Zero dependencies, Python 3.8+.

## what it checks
- full peer certificate: subject, issuer, serial, SANs, OCSP, expiry countdown
- protocol support probed per version (TLSv1, 1.1, 1.2, 1.3) - flags legacy
- cipher grading: bit strength, forward secrecy, RC4 / 3DES / export-grade
- HTTP security headers: HSTS, CSP, nosniff, X-Frame-Options, referrer-policy,
  permissions-policy, COOP, CORP
- HSTS max-age and includeSubDomains, CSP default-src and unsafe-inline
- exposed server and x-powered-by banners
- --full probes 80, 8443, 2053, 2083, 2087, 2096 for other TLS listeners

## usage
    python tlsprobe.py target.com
    python tlsprobe.py target.com --full
    python tlsprobe.py target.com --ports 443,8443,2053
    python tlsprobe.py target.com --servername other.com
    python tlsprobe.py --file hosts.txt
    python tlsprobe.py target.com --json out.json
    python tlsprobe.py target.com --quiet

Exit code 0 always; read the JSON for automation.
