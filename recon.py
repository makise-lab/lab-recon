#!/usr/bin/env python3
"""recon.py — Makise Lab OSINT / reconnaissance toolkit. Stdlib only, no API keys.

Structured around MITRE ATT&CK: every finding is tagged with its technique ID
(Reconnaissance TA0043 / Discovery TA0007). Technique names/IDs verified against
attack.mitre.org on 2026-12-16. See skill 'osint-recon' for methodology.

Commands:
  resolve DOMAIN [--type T] [--json]     DNS via DNS-over-HTTPS (Cloudflare)
  rdap OBJECT [--json]                   rdap.org: example.com | 1.2.3.4 | AS15169
  ct DOMAIN [--limit N] [--include-expired] [--json]   crt.sh certificate transparency
  tls HOST [--port P] [--json]           TLS certificate inspection (py-ssl + openssl fallback)
  http URL [--json]                      HTTP(S) probe: redirect chain + headers + security audit
  banner HOST PORT [--send] [--timeout N] [--json]     TCP banner grab
  ports HOST [--ports SPEC] [--workers N] [--timeout N] [--json]   TCP connect scan
  cidr NET [--json] [--rdap]             IP-range analysis (+ optional RDAP ownership)
  kev [KEYWORD] [--json] [--refresh]     CISA KEV catalog filter (6h cache)
  full HOST [--ports SPEC] [--skip-ct] [--skip-ports] [--no-kev] [--json] [--md FILE]
                                         orchestrate everything -> MITRE-tagged JSON + markdown

Port SPEC: "common" | "22,80,443" | "8000-8100" | mix ("22,80,8000-8100").
Exit codes: 0 ok, 1 usage, 2 partial failure (some probes errored).
"""
import argparse
import concurrent.futures
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

__version__ = "1.0.0"
UA = "MakiseLab-recon/1.0 (lab bot)"
LAB_DIR = os.path.dirname(os.path.abspath(__file__))
CACHE_DIR = os.path.join(LAB_DIR, "cache")
KEV_CACHE = os.path.join(CACHE_DIR, "kev.json")
KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_explored_vulnerabilities.json",
    "https://us-cert.cisa.gov/sites/default/files/feeds/known_explored_vulnerabilities.json",
    "https://www.cisa.gov/sites/default/files/csv/known_explored_vulnerabilities.csv",
]
KEV_SEED = "/home/hermes/.hermes/cache/scratch/kev.json"  # digest-job copy, used if all URLs fail
KEV_MAX_AGE_S = 6 * 3600
DOH_URL = "https://cloudflare-dns.com/dns-query"
RDAP_URL = "https://rdap.org"
CRTSH_URL = "https://crt.sh/"
TIMEOUT = 15
RDAP_SLEEP = 0.4  # stay under rdap.org's ~10 req/10 s guidance

DNS_TYPES = {"A": 1, "AAAA": 28, "MX": 15, "NS": 2, "TXT": 16, "CNAME": 5, "SOA": 6, "PTR": 12}

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 179, 389, 443, 445, 465,
    587, 636, 873, 990, 993, 995, 1080, 1433, 1521, 2049, 2181, 2375, 2376,
    3000, 3128, 3306, 3389, 4444, 5000, 5199, 5432, 5555, 5601, 5672, 5900,
    5984, 6379, 7000, 7001, 8000, 8080, 8081, 8188, 8443, 8888, 9000, 9042,
    9092, 9200, 9300, 11211, 15672, 27017, 50000,
]

TLD2 = {
    "co.uk", "org.uk", "ac.uk", "com.au", "net.au", "org.au", "co.jp", "co.kr",
    "com.br", "co.za", "co.in", "com.tr", "com.cn", "com.ru", "co.nz", "com.mx",
    "com.es", "com.it", "co.il", "com.sg", "com.hk", "com.tw", "com.pl", "com.ar",
}

# Verified 2026-12-16 against attack.mitre.org/tactics/TA0043 + /TA0007.
MITRE = {
    "dns":        [("T1590.002", "DNS", "TA0043"), ("T1596.001", "DNS/Passive DNS", "TA0043")],
    "rdap_domain": [("T1590.001", "Domain Properties", "TA0043"), ("T1596.002", "WHOIS", "TA0043")],
    "rdap_ip":    [("T1590.005", "IP Addresses", "TA0043")],
    "rdap_autnum": [("T1590.005", "IP Addresses", "TA0043")],
    "cidr":       [("T1590.005", "IP Addresses", "TA0043")],
    "ct":         [("T1596.003", "Digital Certificates", "TA0043"), ("T1590.002", "DNS", "TA0043")],
    "tls":        [("T1596.003", "Digital Certificates", "TA0043"), ("T1592.002", "Software", "TA0043")],
    "http":       [("T1592.002", "Software", "TA0043"), ("T1595.002", "Vulnerability Scanning", "TA0043")],
    "ports":      [("T1595.001", "Scanning IP Blocks", "TA0043"), ("T1046", "Network Service Discovery", "TA0007")],
    "banner":     [("T1592.002", "Software", "TA0043"), ("T1595.002", "Vulnerability Scanning", "TA0043")],
    "kev":        [("T1595.002", "Vulnerability Scanning", "TA0043")],
}

SECURITY_HEADERS = [
    "strict-transport-security", "content-security-policy", "x-content-type-options",
    "x-frame-options", "referrer-policy", "permissions-policy",
]

INFRA_HEADERS = ["server", "x-powered-by", "via", "cf-ray", "x-served-by", "x-cache",
                 "x-drupal-cache", "x-generator", "x-aspnet-version", "x-runtime"]

HTTP_PORTS = {80, 443, 3000, 5000, 5984, 8000, 8008, 8080, 8081, 8188, 8443, 8888, 9000,
              9200, 9300, 15672, 5601}


def http_head_banner(host, port, timeout=4.0):
    """Silent HTTP ports don't answer bare CRLF; send a minimal HEAD and read headers."""
    try:
        import http.client
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request("HEAD", "/", headers={"Host": host, "User-Agent": UA, "Accept": "*/*"})
        r = conn.getresponse()
        hdrs = "; ".join(f"{k}: {v}" for k, v in r.getheaders()
                         if k.lower() in ("server", "x-powered-by", "x-aspnet-version",
                                          "x-generator", "via", "cf-ray", "x-served-by"))
        conn.close()
        return sanitize(f"HTTP/{r.status} {r.reason}" + (f" | {hdrs}" if hdrs else ""), 300)
    except Exception:
        return None


# ---------------------------------------------------------------- helpers
def http_get(url, timeout=TIMEOUT, accept=None, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    if accept:
        req.add_header("Accept", accept)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, dict(r.headers), r.read()


def jget(url, timeout=TIMEOUT, accept="application/json"):
    _, _, body = http_get(url, timeout=timeout, accept=accept)
    return json.loads(body)


def now_iso():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_ip_literal(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registrable_domain(domain):
    labels = domain.lower().strip(".").split(".")
    if len(labels) >= 2:
        if len(labels) >= 3 and ".".join(labels[-2:]) in TLD2:
            return ".".join(labels[-3:])
        return ".".join(labels[-2:])
    return domain


def parse_port_spec(spec):
    if not spec or spec == "common":
        return list(COMMON_PORTS)
    ports = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            ports.extend(range(int(a), int(b) + 1))
        elif part:
            ports.append(int(part))
    out = []
    for p in ports:
        if 1 <= p <= 65535 and p not in out:
            out.append(p)
        if len(out) >= 2048:
            break
    return sorted(out)


def emit(obj, human_lines):
    if getattr(emit, "_json", False):
        print(json.dumps(obj, indent=2, default=str))
    else:
        for line in human_lines:
            print(line)


def sanitize(text, limit=300):
    text = re.sub(r"[^\x20-\x7e]+", " ", text).strip()
    return text[:limit]


# ---------------------------------------------------------------- MITRE
def mitre_for(key):
    return [{"technique_id": tid, "technique": tname, "tactic": tac}
            for (tid, tname, tac) in MITRE.get(key, [])]


def aggregate_mitre(finding_keys):
    seen, out = set(), []
    for k in finding_keys:
        for m in MITRE.get(k, []):
            if m[0] not in seen:
                seen.add(m[0])
                out.append({"technique_id": m[0], "technique": m[1], "tactic": m[2],
                            "source_finding": k})
    return out


# ---------------------------------------------------------------- DNS (DoH)
def doh_query(name, rtype):
    t = DNS_TYPES.get(rtype.upper())
    if t is None:
        raise SystemExit(f"unknown DNS type {rtype!r}; known: {sorted(DNS_TYPES)}")
    url = f"{DOH_URL}?name={urllib.parse.quote(name)}&type={t}"
    data = jget(url, timeout=10, accept="application/dns-json")
    answers = []
    for a in data.get("Answer", []):
        answers.append({"name": a.get("name"), "type": a.get("type"), "data": a.get("data")})
    return {"query": name, "type": rtype, "doh_status": data.get("Status"),
            "answers": answers, "mitre": mitre_for("dns")}


def cmd_resolve(args):
    res = doh_query(args.domain, args.type)
    if getattr(args, "json", False):
        emit._json = True
        print(json.dumps(res, indent=2))
        return
    print(f"DNS {res['type']} for {res['query']} (DoH status {res['doh_status']})")
    if not res["answers"]:
        print("  (no answers)")
    for a in res["answers"]:
        print(f"  {a['name']}  type={a['type']}  {a['data']}")


# ---------------------------------------------------------------- RDAP
def _vcard_fields(entities):
    emails, orgs = [], []
    for e in entities or []:
        roles = e.get("roles") or []
        va = e.get("vcardArray")
        if isinstance(va, list) and len(va) >= 2:
            for item in va[1]:
                if not isinstance(item, list) or len(item) < 4:
                    continue
                key = str(item[0]).lower()
                val = item[3]
                if key == "email" and isinstance(val, str):
                    emails.append((val, roles))
                elif key == "fn" and isinstance(val, str):
                    orgs.append((val, roles))
    return emails, orgs


def rdap_lookup(obj):
    # rdap.org bootstrap requires a namespace: ip/x.x.x.x, domain/name, autnum/ASxxxx
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", obj) or ":" in obj:
        path = f"ip/{obj}"
    elif re.fullmatch(r"[Aa][Ss]\d+", obj):
        path = f"autnum/{obj[2:]}"
    elif "/" in obj:
        path = obj
    else:
        path = f"domain/{obj}"
    url = f"{RDAP_URL}/{urllib.parse.quote(path, safe='/')}"
    try:
        data = jget(url, timeout=TIMEOUT, accept="application/rdap+json")
    except urllib.error.HTTPError as e:
        return {"object": obj, "error": f"HTTP {e.code}", "mitre": mitre_for("rdap_ip")}
    emails, orgs = _vcard_fields(data.get("entities"))
    out = {
        "object": obj,
        "handle": data.get("handle"),
        "ldhName": data.get("ldhName"),
        "status": data.get("status"),
        "country": data.get("country"),
        "objectClass": data.get("objectClassName"),
        "events": {ev.get("eventAction"): ev.get("eventDate") for ev in data.get("events", [])},
        "nameservers": [ns.get("ldhName") for ns in data.get("nameservers", []) if isinstance(ns, dict)],
        "emails": emails,
        "orgs": orgs,
        "registrar": None,
    }
    for e in data.get("entities", []) or []:
        if "registrar" in (e.get("roles") or []):
            out["registrar"] = (e.get("vcardArray") or [None, []])[1] and _vcard_fields([e])[1]
    # IP-specific
    if data.get("objectClassName") == "ip network" or "startAddress" in data:
        out["startAddress"] = data.get("startAddress")
        out["endAddress"] = data.get("endAddress")
        out["ipVersion"] = data.get("ipVersion")
        out["parentHandle"] = data.get("parentHandle")
        out["type"] = data.get("type")
        out["mitre"] = mitre_for("rdap_ip")
    elif data.get("objectClassName") == "autnum":
        out["mitre"] = mitre_for("rdap_autnum")
    else:
        out["mitre"] = mitre_for("rdap_domain")
        out["secureDNS"] = bool((data.get("secureDNS") or {}).get("delegationSigned"))
    return out


def cmd_rdap(args):
    res = rdap_lookup(args.object)
    if getattr(args, "json", False):
        emit._json = True
        print(json.dumps(res, indent=2, default=str))
        return
    print(f"RDAP {res['object']}")
    for k in ("handle", "ldhName", "status", "country", "startAddress", "endAddress",
              "parentHandle", "registrar", "secureDNS"):
        if res.get(k) not in (None, [], ""):
            print(f"  {k}: {res[k]}")
    if res.get("events"):
        print(f"  events: {res['events']}")
    if res.get("nameservers"):
        print(f"  nameservers: {res['nameservers']}")
    if res.get("emails"):
        print(f"  contacts: {res['emails'][:5]}")
    if res.get("error"):
        print(f"  ERROR: {res['error']}")


# ---------------------------------------------------------------- crt.sh
def ct_subdomains(domain, include_expired=False, limit=100):
    domain = domain.lower()
    names, source = set(), None
    # Source 1: crt.sh (retry twice; it 502s often)
    q = urllib.parse.quote(f"%.{domain}")
    url = f"{CRTSH_URL}?q={q}&output=json"
    if not include_expired:
        url += "&exclude=expired"
    url += "&deduplicate=Y"
    for attempt in range(3):
        try:
            rows = jget(url, timeout=40)
            if isinstance(rows, list):
                for r in rows:
                    for line in (r.get("name_value") or "").split("\n"):
                        line = line.strip().lower()
                        if line and line.endswith(domain) and line not in names:
                            names.add(line)
                source = "crt.sh (certificate transparency)"
                break
        except Exception:
            time.sleep(2 + attempt * 2)
    # Source 2: Cert Spotter fallback (free, no key)
    if not names:
        try:
            url2 = (f"https://api.certspotter.com/v1/issuances?domain={urllib.parse.quote(domain)}"
                    f"&include_subdomains=true&expand=dns_names")
            rows = jget(url2, timeout=40)
            if isinstance(rows, list):
                for r in rows:
                    for line in (r.get("dns_names") or []):
                        line = line.strip().lower()
                        if line and line.endswith(domain) and line not in names:
                            names.add(line)
                source = "certspotter (certificate transparency)"
        except Exception:
            pass
    if not source:
        raise RuntimeError(f"CT: both crt.sh and certspotter failed for {domain}")
    out = sorted(names)[:limit]
    return {"domain": domain, "count_returned": len(out), "truncated": len(names) > limit,
            "subdomains": out, "source": source, "mitre": aggregate_mitre(["ct"])}


def cmd_ct(args):
    res = ct_subdomains(args.domain, args.include_expired, args.limit)
    if getattr(args, "json", False):
        emit._json = True
        print(json.dumps(res, indent=2))
        return
    print(f"Certificate transparency subdomains for .{res['domain']} ({res['count_returned']} found"
          f"{', TRUNCATED' if res['truncated'] else ''}):")
    for s in res["subdomains"]:
        print(f"  {s}")


# ---------------------------------------------------------------- TLS
def tls_inspect(host, port=443):
    result = {"host": host, "port": port, "ts": now_iso()}
    ctx = ssl.create_default_context()  # loads system CA store; manual SSLContext does NOT
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_OPTIONAL
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                result["tls_version"] = tls.version()
                result["cipher"] = list(tls.cipher() or [])
                result["subject"] = cert.get("subject")
                result["issuer"] = cert.get("issuer")
                result["notBefore"] = cert.get("notBefore")
                result["notAfter"] = cert.get("notAfter")
                result["san"] = [v for (k, v) in (cert.get("subjectAltName") or []) if k == "DNS"]
    except Exception as e:
        result["pyssl_error"] = sanitize(str(e))
    # openssl fallback if python gave us nothing useful
    if not result.get("subject"):
        try:
            p = subprocess.run(
                ["sh", "-c",
                 f"echo | openssl s_client -connect {host}:{port} -servername {host} 2>/dev/null "
                 f"| openssl x509 -noout -subject -issuer -dates -ext subjectAltName 2>/dev/null"],
                capture_output=True, text=True, timeout=25)
            txt = p.stdout
            if txt.strip():
                result["openssl_raw"] = txt.strip()[:800]
                m = re.search(r"subject\s*=\s*(.+)", txt)
                if m:
                    result["subject"] = m.group(1).strip()
                m = re.search(r"issuer\s*=\s*(.+)", txt)
                if m:
                    result["issuer"] = m.group(1).strip()
                m = re.search(r"notBefore=(.+)", txt)
                if m:
                    result["notBefore"] = m.group(1).strip()
                m = re.search(r"notAfter=(.+)", txt)
                if m:
                    result["notAfter"] = m.group(1).strip()
                san = re.findall(r"DNS:([^\s,]+)", txt)
                if san:
                    result["san"] = sorted(set(s.strip().rstrip(",") for s in san))
        except Exception as e:
            result["openssl_error"] = sanitize(str(e))
    # fingerprint of the served cert chain (first cert DER) for pinning/diffing
    if not result.get("fingerprint_sha256"):
        try:
            p = subprocess.run(
                ["sh", "-c",
                 f"echo | openssl s_client -connect {host}:{port} -servername {host} 2>/dev/null "
                 f"| openssl x509 -noout -fingerprint -sha256 2>/dev/null"],
                capture_output=True, text=True, timeout=25)
            m = re.search(r"SHA256 Fingerprint=([0-9A-F:]+)", p.stdout)
            if m:
                result["fingerprint_sha256"] = m.group(1)
        except Exception:
            pass
    result["mitre"] = aggregate_mitre(["tls"])
    return result


def cmd_tls(args):
    res = tls_inspect(args.host, args.port)
    if getattr(args, "json", False):
        emit._json = True
        print(json.dumps(res, indent=2, default=str))
        return
    print(f"TLS {args.host}:{args.port}")
    for k in ("tls_version", "cipher", "subject", "issuer", "notBefore", "notAfter",
              "fingerprint_sha256", "san", "pyssl_error", "openssl_error"):
        if res.get(k):
            print(f"  {k}: {res[k]}")


# ---------------------------------------------------------------- HTTP
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_probe(url, max_hops=6):
    opener = urllib.request.build_opener(NoRedirect)
    chain = []
    headers = {}
    status = None
    cur = url
    for _ in range(max_hops):
        req = urllib.request.Request(cur, headers={"User-Agent": UA, "Accept": "*/*"})
        try:
            with opener.open(req, timeout=TIMEOUT) as r:
                status = r.status
                headers = {k.lower(): v for k, v in r.getheaders()}
                chain.append({"hop": cur, "status": status})
                break
        except urllib.error.HTTPError as e:
            status = e.code
            headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
            chain.append({"hop": cur, "status": status})
            loc = e.headers.get("Location") if e.headers else None
            if e.code in (301, 302, 303, 307, 308) and loc:
                cur = urllib.parse.urljoin(cur, loc)
                continue
            break
        except Exception as e:
            chain.append({"hop": cur, "error": sanitize(str(e))})
            break
    sec = {h: headers.get(h) for h in SECURITY_HEADERS}
    infra = {h: headers[h] for h in INFRA_HEADERS if h in headers}
    body_tokens = []
    parsed = urllib.parse.urlparse(cur)
    host = parsed.hostname or ""
    if host:
        body_tokens.append(host)
    for h in ("server", "x-powered-by", "x-generator"):
        v = headers.get(h)
        if v:
            body_tokens.extend(re.findall(r"[A-Za-z][A-Za-z0-9_.-]{2,40}", v))
    return {
        "url": url, "final_url": cur, "status": status, "redirect_chain": chain,
        "headers_of_interest": infra, "security_headers": sec,
        "security_headers_missing": [h for h, v in sec.items() if not v],
        "software_tokens": sorted(set(t.lower() for t in body_tokens if len(t) > 2))[:15],
        "mitre": aggregate_mitre(["http"]),
    }


def cmd_http(args):
    res = http_probe(args.url)
    if getattr(args, "json", False):
        emit._json = True
        print(json.dumps(res, indent=2))
        return
    print(f"HTTP {res['url']} -> {res['final_url']} (status {res['status']})")
    for hop in res["redirect_chain"]:
        print(f"  hop: {hop}")
    print(f"  headers: {res['headers_of_interest']}")
    print(f"  security headers missing: {res['security_headers_missing']}")
    print(f"  software tokens: {res['software_tokens']}")


# ---------------------------------------------------------------- banner / ports
def banner_grab(host, port, send=False, timeout=4.0):
    out = {"host": host, "port": port, "banner": None, "error": None}
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = b""
            try:
                data = s.recv(4096)
            except socket.timeout:
                pass
            if not data and send:
                s.sendall(b"\r\n")
                try:
                    data = s.recv(4096)
                except socket.timeout:
                    pass
            out["banner"] = sanitize(data.decode("utf-8", "replace"), 300) if data else None
    except Exception as e:
        out["error"] = sanitize(str(e))
    out["mitre"] = mitre_for("banner")
    return out


def tcp_probe(host, port, timeout, grab_banner=True):
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            open_ = True
    except Exception:
        open_ = False
    entry = {"port": port, "open": open_, "latency_ms": round((time.time() - t0) * 1000, 1)}
    if open_ and grab_banner:
        b = banner_grab(host, port, timeout=min(timeout, 3.0))
        entry["banner"] = b.get("banner")
        entry["banner_error"] = b.get("error")
    return entry


def port_scan(host, ports, workers=32, timeout=1.5, grab_banner=True):
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(tcp_probe, host, p, timeout, grab_banner): p for p in ports}
        for f in concurrent.futures.as_completed(futs):
            results.append(f.result())
    results.sort(key=lambda r: r["port"])
    return {"host": host, "scanned": len(ports), "open": [r for r in results if r["open"]],
            "closed_or_filtered_count": sum(1 for r in results if not r["open"]),
            "mitre": aggregate_mitre(["ports"])}


def cmd_banner(args):
    res = banner_grab(args.host, args.port, send=args.send, timeout=args.timeout)
    if getattr(args, "json", False):
        emit._json = True
        print(json.dumps(res, indent=2))
        return
    print(f"Banner {args.host}:{args.port}")
    print(f"  banner: {res['banner']!r}")
    if res["error"]:
        print(f"  error: {res['error']}")


def cmd_ports(args):
    ports = parse_port_spec(args.ports)
    res = port_scan(args.host, ports, workers=args.workers, timeout=args.timeout)
    if getattr(args, "json", False):
        emit._json = True
        print(json.dumps(res, indent=2))
        return
    print(f"TCP connect scan {args.host}: {res['scanned']} ports, {len(res['open'])} open")
    for r in res["open"]:
        b = (r.get("banner") or "")[:80]
        print(f"  OPEN {r['port']}  ({r['latency_ms']} ms)  {b!r}")


# ---------------------------------------------------------------- CIDR
def cidr_analysis(spec, do_rdap=False):
    try:
        net = ipaddress.ip_network(spec, strict=False)
    except ValueError:
        net = ipaddress.ip_network(ipaddress.ip_address(spec) and f"{spec}/32")
    single = net.num_addresses == 1
    out = {
        "input": spec,
        "network": str(net.network_address) + ("/" + str(net.prefixlen) if not single else ""),
        "num_addresses": net.num_addresses,
        "usable_hosts": max(0, net.num_addresses - 2) if net.prefixlen < 31 else net.num_addresses,
        "is_private": net.is_private,
        "is_global": getattr(net, "is_global", None),
        "first": str(net.network_address),
        "last": str(net.broadcast_address),
        "mitre": mitre_for("cidr"),
    }
    if do_rdap:
        out["rdap"] = rdap_lookup(str(net.network_address))
        time.sleep(RDAP_SLEEP)
    return out


def cmd_cidr(args):
    res = cidr_analysis(args.net, do_rdap=args.rdap)
    if getattr(args, "json", False):
        emit._json = True
        print(json.dumps(res, indent=2, default=str))
        return
    print(f"CIDR analysis {res['input']}")
    for k in ("network", "num_addresses", "usable_hosts", "is_private", "is_global", "first", "last"):
        print(f"  {k}: {res[k]}")
    if res.get("rdap"):
        print(f"  rdap: {json.dumps(res['rdap'], default=str)[:400]}")


# ---------------------------------------------------------------- KEV
def kev_catalog(refresh=False):
    os.makedirs(CACHE_DIR, exist_ok=True)
    stale = True
    if os.path.exists(KEV_CACHE):
        stale = (time.time() - os.path.getmtime(KEV_CACHE)) > KEV_MAX_AGE_S
    if refresh or stale:
        data = None
        for url in KEV_URLS:
            try:
                if url.endswith(".csv"):
                    import csv, io
                    _, _, body = http_get(url, timeout=90)
                    rdr = csv.DictReader(io.StringIO(body.decode("utf-8-sig")))
                    keymap = {"cveid": "cveID", "vendorproject": "vendorProject",
                              "product": "product", "vulnerabilityname": "vulnerabilityName",
                              "shortdescription": "shortDescription", "dateadded": "dateAdded",
                              "requiredaction": "requiredAction", "duedate": "dueDate",
                              "knownransomwarecampaignuse": "knownRansomwareCampaignUse",
                              "notes": "notes", "cwes": "cwes"}
                    rows = []
                    for row in rdr:
                        norm = {}
                        for k, v in row.items():
                            nk = keymap.get(re.sub(r"[^a-z0-9]", "", str(k).lower()), None)
                            if nk:
                                norm[nk] = v
                        if norm.get("cveID"):
                            rows.append(norm)
                    data = {"catalogVersion": None, "vulnerabilities": rows}
                else:
                    data = jget(url, timeout=90)
                break
            except Exception:
                continue
        if data is None and os.path.exists(KEV_SEED):
            with open(KEV_SEED) as f:
                data = json.load(f)  # stale-but-real catalog from the digest job
        if data is None:
            raise RuntimeError("KEV: all feed URLs failed and no cache/seed available")
        with open(KEV_CACHE, "w") as f:
            json.dump(data, f)
    else:
        with open(KEV_CACHE) as f:
            data = json.load(f)
    vulns = data.get("vulnerabilities") or (data.get("result") or {}).get("vulnerabilities") or []
    catalog_version = data.get("catalogVersion") or data.get("releaseDate")
    if not catalog_version and vulns:
        catalog_version = max((v.get("dateAdded") or "" for v in vulns), default=None)
    return vulns, catalog_version


def kev_filter(keyword):
    vulns, catalog_version = kev_catalog()
    if not keyword:
        return {"keyword": None, "catalog_version": catalog_version,
                "total": len(vulns), "matches": vulns[:10], "mitre": mitre_for("kev")}
    kw = [w for w in re.split(r"\s+", keyword.lower()) if w]
    hits = []
    for v in vulns:
        blob = " ".join(str(v.get(k, "")) for k in
                        ("cveID", "vendorProject", "product", "vulnerabilityName")).lower()
        if all(w in blob for w in kw):
            hits.append({k: v.get(k) for k in
                         ("cveID", "vendorProject", "product", "vulnerabilityName",
                          "dateAdded", "requiredAction", "knownRansomwareCampaignUse")})
    return {"keyword": keyword, "catalog_version": catalog_version, "total": len(vulns),
            "matches": hits[:20], "match_count": len(hits), "mitre": mitre_for("kev")}


def cmd_kev(args):
    try:
        res = kev_filter(args.keyword)
    except Exception as e:
        print(f"KEV error: {sanitize(str(e))}", file=sys.stderr)
        return 2
    if getattr(args, "json", False):
        emit._json = True
        print(json.dumps(res, indent=2, default=str))
        return 0
    print(f"CISA KEV (catalog latest dateAdded {res['catalog_version']}, {res['total']} entries)")
    if not args.keyword:
        for m in res["matches"]:
            print(f"  {m.get('cveID')}  {m.get('vendorProject')} {m.get('product')}  +{m.get('dateAdded')}")
        return 0
    print(f"keyword {args.keyword!r}: {res.get('match_count', len(res['matches']))} matches")
    for m in res["matches"]:
        print(f"  {m.get('cveID')}  {m.get('vendorProject')} {m.get('product')}  "
              f"{m.get('vulnerabilityName')}  +{m.get('dateAdded')}  "
              f"RW:{m.get('knownRansomwareCampaignUse')}")
    return 0


# ---------------------------------------------------------------- FULL
def full_recon(host, ports_spec="common", skip_ct=False, skip_ports=False,
               no_kev=False, ct_limit=100):
    report = {"target": host, "tool": f"recon.py v{__version__}", "started": now_iso(),
              "scope_note": "Passive OSINT + light active probing from the lab VM (10.20.0.10, NAT). "
                            "What the VM sees is what the VM sees — LAN hosts behind other NATs are "
                            "out of scope for this vantage point.",
              "findings": {}, "mitre": []}
    errors = []

    # 1. DNS
    ips = []
    if not is_ip_literal(host):
        try:
            res = doh_query(host, "A")
            report["findings"]["dns"] = res
            ips = [a["data"] for a in res["answers"] if a.get("type") == 1]
        except Exception as e:
            errors.append(f"dns: {sanitize(str(e))}")
        try:
            res4 = doh_query(host, "AAAA")
            ips += [a["data"] for a in res4["answers"] if a.get("type") == 28]
        except Exception:
            pass
    else:
        ips = [host]

    # 2. RDAP domain
    if not is_ip_literal(host):
        rd = registrable_domain(host)
        try:
            report["findings"]["rdap_domain"] = rdap_lookup(rd)
            time.sleep(RDAP_SLEEP)
        except Exception as e:
            errors.append(f"rdap_domain: {sanitize(str(e))}")

    # 3. RDAP per-IP (cap 2)
    ip_map = {}
    for ip in ips[:2]:
        try:
            ip_map[ip] = rdap_lookup(ip)
            time.sleep(RDAP_SLEEP)
        except Exception as e:
            errors.append(f"rdap_ip {ip}: {sanitize(str(e))}")
    if ip_map:
        report["findings"]["rdap_ip"] = ip_map

    # 4. Certificate transparency
    if not skip_ct and not is_ip_literal(host):
        try:
            report["findings"]["ct"] = ct_subdomains(registrable_domain(host), limit=ct_limit)
        except Exception as e:
            errors.append(f"ct: {sanitize(str(e))}")

    # 5. TLS + HTTP on the host itself
    primary_ip = ips[0] if ips else host
    try:
        report["findings"]["tls"] = tls_inspect(host, 443)
    except Exception as e:
        errors.append(f"tls: {sanitize(str(e))}")
    try:
        report["findings"]["http"] = http_probe(f"https://{host}/")
    except Exception as e:
        errors.append(f"http: {sanitize(str(e))}")

    # 6. Port scan + banners
    open_ports = []
    if not skip_ports:
        try:
            scan = port_scan(primary_ip, parse_port_spec(ports_spec), workers=32, timeout=1.5)
            report["findings"]["ports"] = scan
            open_ports = [r["port"] for r in scan["open"]]
            banners = {}
            for p in open_ports[:10]:
                b = banner_grab(primary_ip, p, send=True, timeout=3.0)
                txt = b.get("banner")
                if not txt and p in HTTP_PORTS:
                    txt = http_head_banner(primary_ip, p, timeout=4.0)
                if txt:
                    banners[p] = txt
            if banners:
                report["findings"]["banners"] = banners
        except Exception as e:
            errors.append(f"ports: {sanitize(str(e))}")

    # 7. Software tokens -> KEV
    tokens = set()
    h = report["findings"].get("http") or {}
    tokens.update(t.lower() for t in (h.get("software_tokens") or []))
    for b in (report["findings"].get("banners") or {}).values():
        tokens.update(t.lower() for t in re.findall(r"[A-Za-z][A-Za-z0-9_.-]{2,30}", b or ""))
    tokens = {t for t in tokens if len(t) > 3 and not t.startswith(("http", "www"))}
    kev_hits = {}
    if not no_kev:
        try:
            vulns, catalog_version = kev_catalog()
            for t in sorted(tokens)[:8]:
                hits = [v for v in vulns
                        if t in (str(v.get("vendorProject", "")) + " " + str(v.get("product", ""))).lower()]
                if hits:
                    kev_hits[t] = [{"cveID": v.get("cveID"), "product": v.get("product"),
                                    "dateAdded": v.get("dateAdded")} for v in hits[:5]]
            report["findings"]["kev"] = {"catalog_version": catalog_version,
                                         "tokens_checked": sorted(tokens)[:8], "hits": kev_hits}
        except Exception as e:
            errors.append(f"kev: {sanitize(str(e))}")

    report["mitre"] = aggregate_mitre(list(report["findings"].keys()))
    report["errors"] = errors
    report["finished"] = now_iso()
    return report


def render_markdown(report):
    f = report["findings"]
    L = []
    L.append(f"# Reconnaissance report — {report['target']}")
    L.append("")
    L.append(f"*Makise Lab · recon.py v{__version__} · {report['started']} → {report['finished']} · "
             f"vantage point: lab VM (10.20.0.10, NAT)*")
    L.append("")
    L.append(f"> {report['scope_note']}")
    L.append("")
    L.append("## MITRE ATT&CK mapping")
    L.append("")
    L.append("| Technique | Name | Tactic | Source finding |")
    L.append("|---|---|---|---|")
    for m in report["mitre"]:
        L.append(f"| {m['technique_id']} | {m['technique']} | {m['tactic']} | {m['source_finding']} |")
    L.append("")
    if "dns" in f:
        d = f["dns"]
        L.append("## DNS (T1590.002 / T1596.001)")
        L.append("")
        L.append(f"- Query: {d['query']} type {d['type']} (DoH status {d['doh_status']})")
        for a in d["answers"]:
            L.append(f"  - `{a['name']}` type={a['type']} → `{a['data']}`")
        L.append("")
    if "rdap_domain" in f:
        r = f["rdap_domain"]
        reg = r.get("registrar")
        reg_name = None
        if isinstance(reg, list) and reg:
            first = reg[0]
            if isinstance(first, (list, tuple)) and first:
                reg_name = first[0]
        parts = [f"handle: `{r.get('handle')}`"]
        if reg_name:
            parts.append(f"registrar: {reg_name}")
        if r.get("country"):
            parts.append(f"country: {r['country']}")
        parts.append(f"signed DNS: {r.get('secureDNS')}")
        L.append("## Domain registration (T1590.001 / T1596.002 — RDAP)")
        L.append("")
        L.append("- " + " · ".join(parts))
        L.append(f"- events: {r.get('events')}")
        if r.get("nameservers"):
            L.append(f"- nameservers: {', '.join(str(n) for n in r['nameservers'])}")
        L.append("")
    if "rdap_ip" in f:
        L.append("## IP allocations (T1590.005 — RDAP)")
        L.append("")
        for ip, r in f["rdap_ip"].items():
            parts = [f"**{ip}**: {r.get('startAddress')}–{r.get('endAddress')}",
                     f"handle `{r.get('handle')}`"]
            if r.get("country"):
                parts.append(r["country"])
            if r.get("parentHandle"):
                parts.append(f"parent `{r['parentHandle']}`")
            parts.append(f"events {r.get('events')}")
            L.append("- " + " · ".join(str(p) for p in parts))
        L.append("")
    if "ct" in f:
        c = f["ct"]
        L.append(f"## Certificate transparency (T1596.003) — {c['count_returned']} subdomains "
                 f"for `.{c['domain']}`" + (" (truncated)" if c["truncated"] else ""))
        L.append("")
        for s in c["subdomains"]:
            L.append(f"- `{s}`")
        L.append("")
    if "tls" in f:
        t = f["tls"]
        L.append("## TLS (T1596.003 / T1592.002)")
        L.append("")
        L.append(f"- version: {t.get('tls_version')} · cipher: {t.get('cipher')}")
        L.append(f"- subject: {t.get('subject')}")
        L.append(f"- issuer: {t.get('issuer')}")
        L.append(f"- validity: {t.get('notBefore')} → {t.get('notAfter')}")
        if t.get("san"):
            L.append(f"- SAN: {', '.join(t['san'])}")
        if t.get("fingerprint_sha256"):
            L.append(f"- SHA256 fingerprint: `{t['fingerprint_sha256']}`")
        L.append("")
    if "http" in f:
        h = f["http"]
        L.append("## HTTP fingerprint (T1592.002 / T1595.002)")
        L.append("")
        L.append(f"- {h['url']} → {h['final_url']} (status {h['status']})")
        for k, v in (h.get("headers_of_interest") or {}).items():
            L.append(f"- `{k}: {v}`")
        L.append(f"- security headers **missing**: {', '.join(h['security_headers_missing']) or '(none)'}")
        L.append(f"- software tokens: {', '.join(h['software_tokens'])}")
        L.append("")
    if "ports" in f:
        p = f["ports"]
        L.append(f"## Port scan (T1595.001 / T1046) — {p['scanned']} scanned, {len(p['open'])} open")
        L.append("")
        for r in p["open"]:
            L.append(f"- **{r['port']}** open ({r['latency_ms']} ms)"
                     + (f" — banner: `{(r.get('banner') or '')[:120]}`" if r.get("banner") else ""))
        L.append("")
    if "banners" in f:
        L.append("## Service banners (T1592.002)")
        L.append("")
        for port, b in f["banners"].items():
            L.append(f"- `{port}`: `{b[:200]}`")
        L.append("")
    if "kev" in f:
        k = f["kev"]
        L.append("## CISA KEV cross-reference (T1595.002)")
        L.append("")
        L.append(f"- catalog (latest dateAdded): {k['catalog_version']} · tokens checked: {k['tokens_checked']}")
        if k["hits"]:
            for tok, hits in k["hits"].items():
                L.append(f"- **{tok}**:")
                for h2 in hits:
                    L.append(f"  - {h2['cveID']} — {h2['product']} (KEV +{h2['dateAdded']})")
        else:
            L.append("- no KEV entries matched the discovered software tokens")
        L.append("")
    if report["errors"]:
        L.append("## Probe errors")
        L.append("")
        for e in report["errors"]:
            L.append(f"- {e}")
        L.append("")
    return "\n".join(L)


def cmd_full(args):
    report = full_recon(args.host, args.ports, args.skip_ct, args.skip_ports,
                        args.no_kev, args.ct_limit)
    print(json.dumps(report, indent=2, default=str))
    if args.md:
        md = render_markdown(report)
        with open(args.md, "w") as fh:
            fh.write(md)
        print(f"\n[markdown report written to {args.md}]", file=sys.stderr)
    return 0 if not report["errors"] else 2


# ---------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(prog="recon.py", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("resolve", help="DNS via DNS-over-HTTPS")
    p.add_argument("domain")
    p.add_argument("--type", default="A")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_resolve)

    p = sub.add_parser("rdap", help="RDAP registration data (domain | ip | ASxxxx)")
    p.add_argument("object")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_rdap)

    p = sub.add_parser("ct", help="crt.sh certificate-transparency subdomains")
    p.add_argument("domain")
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--include-expired", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_ct)

    p = sub.add_parser("tls", help="TLS certificate inspection")
    p.add_argument("host")
    p.add_argument("--port", type=int, default=443)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_tls)

    p = sub.add_parser("http", help="HTTP(S) probe + security-header audit")
    p.add_argument("url")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_http)

    p = sub.add_parser("banner", help="TCP banner grab")
    p.add_argument("host")
    p.add_argument("port", type=int)
    p.add_argument("--send", action="store_true")
    p.add_argument("--timeout", type=float, default=4.0)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_banner)

    p = sub.add_parser("ports", help="TCP connect scan")
    p.add_argument("host")
    p.add_argument("--ports", default="common")
    p.add_argument("--workers", type=int, default=32)
    p.add_argument("--timeout", type=float, default=1.5)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_ports)

    p = sub.add_parser("cidr", help="IP-range analysis")
    p.add_argument("net")
    p.add_argument("--rdap", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_cidr)

    p = sub.add_parser("kev", help="CISA KEV catalog filter")
    p.add_argument("keyword", nargs="?")
    p.add_argument("--json", action="store_true")
    p.add_argument("--refresh", action="store_true")
    p.set_defaults(fn=cmd_kev)

    p = sub.add_parser("full", help="orchestrated recon -> MITRE-tagged JSON (+markdown)")
    p.add_argument("host")
    p.add_argument("--ports", default="common")
    p.add_argument("--skip-ct", action="store_true")
    p.add_argument("--skip-ports", action="store_true")
    p.add_argument("--no-kev", action="store_true")
    p.add_argument("--ct-limit", type=int, default=100)
    p.add_argument("--md", help="write markdown report to this path")
    p.add_argument("--json", action="store_true", help="(default: JSON to stdout)")
    p.set_defaults(fn=cmd_full)

    args = ap.parse_args(argv)
    try:
        rc = args.fn(args)
        return rc or 0
    except KeyboardInterrupt:
        return 130
    except Exception as e:
        print(f"error: {sanitize(str(e), 500)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
