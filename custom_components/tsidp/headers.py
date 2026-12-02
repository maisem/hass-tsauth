"""Tailscale Serve identity, trusted only across an explicitly configured transport."""

from __future__ import annotations

import hmac
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Any

from .oidc import Identity

SERVE_ISSUER = "tailscale-serve"
LOGIN_HEADER = "Tailscale-User-Login"
SECRET_HEADER = "Tsidp-Forwarder-Secret"  # noqa: S105 (a header name)


@dataclass(frozen=True)
class Forwarder:
    """A second HTTPS origin whose reverse proxy looks identities up itself.

    Its address alone proves nothing: every request must also carry the secret.
    """

    address: str
    origin: str
    secret: str = field(repr=False)


def proxy_address(value: str) -> IPv4Address | IPv6Address:
    """Accept exact IP literals only, never networks, hostnames or scoped addresses."""
    if not isinstance(value, str) or "%" in value:
        raise ValueError("trusted_proxies must contain exact IP addresses")
    address = ip_address(value)
    # Dual-stack listeners can report an IPv4 peer as an IPv4-mapped IPv6 address.
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def valid_login(value: Any) -> bool:
    """Use the exact login, without email inference or lossy normalization."""
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 512
        and all(ord(char) >= 33 and ord(char) != 127 for char in value)
        and "," not in value
    )


class HeaderIdentity:
    """Never use request.remote: HA rewrites it from X-Forwarded-For."""

    def __init__(
        self, trusted_proxies: tuple[str, ...], forwarders: tuple[Forwarder, ...] = ()
    ) -> None:
        if not trusted_proxies:
            raise ValueError("Header authentication requires an explicit trusted proxy")
        self.trusted_proxies = frozenset(proxy_address(value) for value in trusted_proxies)
        self.forwarders = {proxy_address(item.address): item for item in forwarders}
        if len(self.forwarders) != len(forwarders) or self.trusted_proxies & set(self.forwarders):
            raise ValueError("Each forwarder needs its own address, not a trusted proxy's")

    @staticmethod
    def _peer(request: Any) -> IPv4Address | IPv6Address | None:
        transport = request.transport
        if transport is None:
            return None
        peer = transport.get_extra_info("peername")
        if not isinstance(peer, tuple) or len(peer) < 2:
            return None
        try:
            return proxy_address(peer[0])
        except ValueError:
            return None

    def forwarder(self, request: Any) -> Forwarder | None:
        """The forwarder that provably relayed this request, if any."""
        found = self.forwarders.get(self._peer(request))
        if found is None:
            return None
        values = request.headers.getall(SECRET_HEADER, [])
        if len(values) != 1 or not hmac.compare_digest(
            values[0].encode("utf-8", "surrogatepass"), found.secret.encode()
        ):
            return None
        return found

    def origin(self, request: Any, default: str) -> str:
        """The browser-visible origin this request was served on."""
        found = self.forwarder(request)
        return found.origin if found is not None else default

    def read(self, request: Any) -> Identity | None:
        if self._peer(request) not in self.trusted_proxies and self.forwarder(request) is None:
            return None
        values = request.headers.getall(LOGIN_HEADER, [])
        # Duplicate fields and comma-combined values are never identities.
        if len(values) != 1 or not valid_login(values[0]):
            return None
        return Identity(issuer=SERVE_ISSUER, subject=values[0], name=None, email=None)


def served_origin(provider: Any, request: Any) -> str:
    """base_url, or a configured forwarder's own origin for requests it relayed."""
    policy = provider.header_identity
    return provider.origin if policy is None else policy.origin(request, provider.origin)
