from datetime import datetime, timezone
import ipaddress
import socket
import ssl
from urllib.parse import urlparse
import urllib.request
import urllib.error


def _is_private_or_reserved_ip(ip_str):
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_reserved
            or ip_obj.is_link_local
            or ip_obj.is_multicast
        )
    except ValueError:
        return True


def check_live_website(raw_url, timeout=4.0):
    """
    Safely verifies whether a domain exists on the public internet via DNS,
    SSL/TLS certificate handshake, and a lightweight HTTP HEAD probe.
    Never downloads or executes page scripts.
    """
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    host = parsed.netloc.lower().split(":")[0]

    report = {
        "is_online": False,
        "dns_resolved": False,
        "ip_addresses": [],
        "ssl_valid": None,
        "ssl_issuer": None,
        "ssl_days_left": None,
        "ssl_error": None,
        "http_status": None,
        "final_url": url,
        "redirected_cross_domain": False,
        "status_summary": "Domain Not Found on Internet (DNS Unresolved)",
    }

    if not host:
        report["status_summary"] = "Invalid Hostname"
        return report

    # 1. DNS Resolution Check
    try:
        addr_info = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        ips = sorted({item[4][0] for item in addr_info})
        public_ips = [ip for ip in ips if not _is_private_or_reserved_ip(ip)]

        if not public_ips:
            report["status_summary"] = "Blocked: Resolves to Private or Reserved IP"
            return report

        report["dns_resolved"] = True
        report["ip_addresses"] = public_ips
    except socket.gaierror:
        report["status_summary"] = "Offline / Does Not Exist on Internet (DNS Failed)"
        return report
    except Exception as exc:
        report["status_summary"] = f"DNS Lookup Error ({type(exc).__name__})"
        return report

    # 2. SSL/TLS Certificate Inspection (Port 443)
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                report["ssl_valid"] = True
                issuer_tuples = cert.get("issuer", ())
                issuer_dict = dict(x[0] for x in issuer_tuples if x)
                report["ssl_issuer"] = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Unknown CA"

                not_after = cert.get("notAfter")
                if not_after:
                    expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (expiry_dt - datetime.now(timezone.utc)).days
                    report["ssl_days_left"] = days_left
    except ssl.SSLCertVerificationError as ssl_err:
        report["ssl_valid"] = False
        report["ssl_error"] = str(ssl_err.verify_message or "Certificate verification failed")
    except (socket.timeout, ConnectionRefusedError, OSError):
        # Port 443 closed or unreachable; site may still respond on HTTP port 80
        report["ssl_valid"] = False
        report["ssl_error"] = "HTTPS (Port 443) unreachable or unsupported"

    # 3. Safe HTTP HEAD Request (Check live reachability & cross-domain redirects)
    probe_url = f"https://{host}{parsed.path or '/'}" if report["ssl_valid"] else url
    req = urllib.request.Request(
        probe_url,
        method="HEAD",
        headers={"User-Agent": "TrustTrace-SecurityScanner/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            report["is_online"] = True
            report["http_status"] = resp.getcode()
            final_url = resp.geturl()
            report["final_url"] = final_url
            final_host = urlparse(final_url).netloc.lower().split(":")[0].removeprefix("www.")
            orig_host = host.removeprefix("www.")
            if final_host and final_host != orig_host:
                report["redirected_cross_domain"] = True
            report["status_summary"] = f"Live on Internet (HTTP {report['http_status']})"
    except urllib.error.HTTPError as http_err:
        # Servers returning 403/405/401 on HEAD are still live on the internet
        report["is_online"] = True
        report["http_status"] = http_err.code
        report["status_summary"] = f"Live on Internet (HTTP {http_err.code})"
    except Exception:
        # DNS resolved, so domain is registered/pointed, even if web server didn't answer HEAD
        report["is_online"] = False
        report["status_summary"] = "DNS Active, Web Server Unreachable / Timed Out"

    return report