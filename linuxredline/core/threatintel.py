"""Optional threat-intelligence lookups for IP addresses only.

Both services are called only after explicit user authorization.  The client
transmits no hostname, process, file or evidence data -- just the IP selected
by the analyst.  API keys come from the local configuration.
"""

from __future__ import annotations

from .i18n import t

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .. import __version__
from .security import SecurityError, redact_secret, validate_ip


class IntelError(Exception):
    pass


def _get(
    url: str,
    headers: dict[str, str],
    timeout: float = 10.0,
    secret: str | None = None,
) -> dict[str, Any]:
    request = urllib.request.Request(
        url, headers={"Accept": "application/json", "User-Agent": f"LinuxRedline/{__version__}", **headers}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise IntelError(f"HTTP {exc.code}: {redact_secret(detail, secret)}") from exc
    except urllib.error.URLError as exc:
        raise IntelError(t("Network failure: {error}", error=redact_secret(str(exc.reason), secret))) from exc
    except (json.JSONDecodeError, TimeoutError) as exc:
        raise IntelError(t("Invalid response: {error}", error=exc)) from exc


def virustotal_ip(ip: str, api_key: str, timeout: float = 10.0) -> dict[str, Any]:
    if not api_key:
        raise IntelError(t("Set the VirusTotal key in Settings."))
    try:
        ip = validate_ip(ip)
    except SecurityError as exc:
        raise IntelError(str(exc)) from exc
    endpoint = urllib.parse.quote(ip, safe="")
    payload = _get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{endpoint}",
        {"x-apikey": api_key},
        timeout,
        secret=api_key,
    )
    attributes = payload.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats", {})
    return {
        "source": "VirusTotal",
        "ip": ip,
        "country": attributes.get("country", ""),
        "asn": attributes.get("asn", ""),
        "owner": attributes.get("as_owner", ""),
        "tags": attributes.get("tags", []),
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "clean": int(stats.get("harmless", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "detail": t("VirusTotal analysis result for the IP."),
    }


def abuseipdb_ip(ip: str, api_key: str, timeout: float = 10.0) -> dict[str, Any]:
    if not api_key:
        raise IntelError(t("Set the AbuseIPDB key in Settings."))
    try:
        ip = validate_ip(ip)
    except SecurityError as exc:
        raise IntelError(str(exc)) from exc
    query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    payload = _get(
        f"https://api.abuseipdb.com/api/v2/check?{query}",
        {"Key": api_key},
        timeout,
        secret=api_key,
    )
    data = payload.get("data", {})
    return {
        "source": "AbuseIPDB",
        "ip": ip,
        "score": int(data.get("abuseConfidenceScore", 0)),
        "country": data.get("countryCode", ""),
        "isp": data.get("isp", ""),
        "domain": data.get("domain", ""),
        "reports": int(data.get("totalReports", 0)),
        "whitelisted": bool(data.get("isWhitelisted", False)),
        "detail": t("AbuseIPDB abuse score for the IP."),
    }


def lookup_ip(
    ip: str,
    service: str,
    virustotal_key: str,
    abuseipdb_key: str,
) -> dict[str, Any]:
    if service == "virustotal":
        return virustotal_ip(ip, virustotal_key)
    if service == "abuseipdb":
        return abuseipdb_ip(ip, abuseipdb_key)
    raise IntelError(t("Unknown intelligence service."))