"""SSRF protection and URL validation utilities for ValhallaBot."""
from __future__ import annotations

import ipaddress
import os
import socket
import urllib.parse
from typing import Optional, Set, List
import requests


class SSRFError(ValueError):
    """Raised when a URL violates SSRF safety rules."""


METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.169.253"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}

BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
}


def is_private_allowed(explicit_allow: Optional[bool] = None) -> bool:
    if explicit_allow is not None:
        return explicit_allow
    return (os.getenv("ALLOW_PRIVATE_PANELS") or "").strip().lower() in ("1", "true", "yes")


def get_trusted_hosts(explicit_trusted: Optional[List[str] | Set[str]] = None) -> Set[str]:
    trusted = set()
    if explicit_trusted:
        trusted.update(h.strip().lower() for h in explicit_trusted if h and h.strip())
    env_val = (os.getenv("TRUSTED_PANEL_HOSTS") or os.getenv("ALLOW_PRIVATE_PANEL_HOSTS") or "").strip()
    if env_val:
        for part in env_val.split(","):
            part = part.strip().lower()
            if part:
                trusted.add(part)
    return trusted


def _try_parse_ip(host: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    if host.isdigit():
        try:
            val = int(host)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            pass
    if host.lower().startswith("0x"):
        try:
            val = int(host, 16)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            pass
    return None


def validate_panel_url(
    url: str,
    allow_private: Optional[bool] = None,
    trusted_hosts: Optional[List[str] | Set[str]] = None,
) -> str:
    if not url or not isinstance(url, str):
        raise SSRFError("URL must be a non-empty string.")

    cleaned_url = url.strip()
    parsed = urllib.parse.urlsplit(cleaned_url)

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise SSRFError(f"Disallowed scheme '{scheme}'. Only HTTP and HTTPS are permitted.")

    hostname = parsed.hostname
    if not hostname:
        raise SSRFError("URL must include a valid host.")

    hostname_clean = hostname.lower().strip()

    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFError(f"Invalid port in URL: {exc}") from exc

    if port is not None and not (1 <= port <= 65535):
        raise SSRFError(f"Port {port} is out of the valid range (1-65535).")

    trusted = get_trusted_hosts(trusted_hosts)
    trusted_networks = []
    trusted_names = set()
    for item in trusted:
        if "/" in item:
            try:
                trusted_networks.append(ipaddress.ip_network(item, strict=False))
                continue
            except ValueError:
                pass
        try:
            ip = ipaddress.ip_address(item)
            trusted_networks.append(ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}"))
            continue
        except ValueError:
            pass
        trusted_names.add(item)

    if hostname_clean in trusted_names:
        return cleaned_url

    if hostname_clean in BLOCKED_HOSTNAMES:
        raise SSRFError(f"Access to blocked internal host '{hostname_clean}' is prohibited.")

    parsed_ip = _try_parse_ip(hostname_clean)
    resolved_ips: List[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    if parsed_ip:
        resolved_ips.append(parsed_ip)
    else:
        target_port = port or (443 if scheme == "https" else 80)
        try:
            addr_info = socket.getaddrinfo(hostname_clean, target_port, socket.AF_UNSPEC, socket.SOCK_STREAM)
            for entry in addr_info:
                ip_str = entry[4][0]
                resolved_ips.append(ipaddress.ip_address(ip_str))
        except socket.gaierror as exc:
            raise SSRFError(f"Failed to resolve host '{hostname_clean}': {exc}") from exc

    if not resolved_ips:
        raise SSRFError(f"No IP addresses could be resolved for host '{hostname_clean}'.")

    allow_priv = is_private_allowed(allow_private)

    for ip in resolved_ips:
        check_ip = ip.ipv4_mapped if (isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped) else ip

        if any(check_ip in net for net in trusted_networks):
            continue

        if check_ip.is_loopback:
            raise SSRFError(f"Access to loopback address '{check_ip}' is prohibited.")

        if check_ip.is_link_local:
            raise SSRFError(f"Access to link-local/cloud metadata address '{check_ip}' is prohibited.")

        if check_ip in METADATA_IPS:
            raise SSRFError(f"Access to cloud metadata address '{check_ip}' is prohibited.")

        if check_ip.is_unspecified:
            raise SSRFError(f"Access to unspecified address '{check_ip}' is prohibited.")

        if check_ip.is_multicast:
            raise SSRFError(f"Access to multicast address '{check_ip}' is prohibited.")

        if check_ip.is_reserved:
            raise SSRFError(f"Access to reserved address '{check_ip}' is prohibited.")

        if check_ip.is_private or not check_ip.is_global:
            if not allow_priv:
                raise SSRFError(f"Access to private network address '{check_ip}' is prohibited.")

    return cleaned_url


class SafeSession(requests.Session):
    def __init__(
        self,
        allow_private: Optional[bool] = None,
        trusted_hosts: Optional[List[str] | Set[str]] = None,
    ):
        super().__init__()
        self.allow_private = allow_private
        self.trusted_hosts = trusted_hosts

    def get_redirect_target(self, resp: requests.Response) -> Optional[str]:
        target = super().get_redirect_target(resp)
        if target:
            redirect_url = urllib.parse.urljoin(resp.url, target)
            validate_panel_url(redirect_url, allow_private=self.allow_private, trusted_hosts=self.trusted_hosts)
        return target

    def send(self, request: requests.PreparedRequest, **kwargs) -> requests.Response:
        if request.url:
            validate_panel_url(request.url, allow_private=self.allow_private, trusted_hosts=self.trusted_hosts)
        return super().send(request, **kwargs)
