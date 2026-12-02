"""Native HA login provider; identity proof arrives in a one-use browser cookie."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qs, urlsplit

from homeassistant.auth import InvalidAuthError
from homeassistant.auth import providers as native_providers
from homeassistant.auth.providers import AuthProvider, LoginFlow
from homeassistant.helpers.http import current_request

from .clients import is_trusted_client
from .ha_adapter import BROWSER_COOKIE, PROVIDER_TYPE, TICKET_COOKIE
from .headers import served_origin
from .session import SessionError, validate_authorize_path

# Core 2026.11 moved the MFA challenge out of finish-flow into MfaLoginFlow,
# the base of the native password flow. A plain LoginFlow would skip MFA there.
MFA_FLOW = getattr(native_providers, "MfaLoginFlow", None)


class TsidpAuthProvider(AuthProvider):
    """Bind only explicit (issuer, sub) pairs to existing HA account UUIDs."""

    DEFAULT_TITLE = "Tailscale"

    def __init__(
        self,
        hass: Any,
        store: Any,
        sessions: Any,
        bindings: Mapping[tuple[str, str], str],
        origin: str,
        *,
        header_identity: Any = None,
    ) -> None:
        super().__init__(hass, store, {"type": PROVIDER_TYPE, "name": self.DEFAULT_TITLE})
        self.sessions = sessions
        self.bindings = dict(bindings)
        self.origin = origin
        self.header_identity = header_identity
        self._credential_lock = asyncio.Lock()

    async def async_login_flow(self, context=None):
        return TsidpLoginFlow(self)

    async def async_get_or_create_credentials(self, flow_result: Mapping[str, str]):
        issuer, subject = flow_result["issuer"], flow_result["subject"]
        user_id = self.bindings.get((issuer, subject))
        if not user_id or user_id != flow_result.get("ha_user_id"):
            raise InvalidAuthError("Identity is not explicitly bound")
        user = await self.hass.auth.async_get_user(user_id)
        if user is None or not user.is_active or user.system_generated:
            raise InvalidAuthError("Bound account is unavailable")
        async with self._credential_lock:
            for credential in await self.async_credentials():
                if credential.data == {"issuer": issuer, "subject": subject}:
                    break
            else:
                credential = self.async_create_credentials({"issuer": issuer, "subject": subject})
                await self.hass.auth.async_link_user(user, credential)
            # Native MFA only runs for a non-new, already linked credential.
            # Assert that contract on both reused and new paths.
            linked = await self.hass.auth.async_get_user_by_credentials(credential)
            if (
                credential.is_new is not False
                or linked is None
                or linked.id != user_id
                or not linked.is_active
                or linked.system_generated
            ):
                raise InvalidAuthError(
                    "Credential has a different binding or is not linked "
                    "to the active bound account"
                )
            return credential

    async def async_user_meta_for_credentials(self, credentials):
        # Every credential must already be linked. Never provision a user or
        # infer a username from email/name claims if the configured user vanishes.
        raise InvalidAuthError("Automatic account provisioning is disabled")


class TsidpLoginFlow(MFA_FLOW or LoginFlow):
    """Finish through HA's ordinary credential and MFA processing, not token minting."""

    async def async_step_init(self, user_input=None):
        request = current_request.get()
        if (
            request is None
            or request.method != "POST"
            or request.path != "/auth/login_flow"
            or request.headers.get("Origin") != served_origin(self._auth_provider, request)
        ):
            return self.async_abort(reason="invalid_auth")
        try:
            ticket = self._auth_provider.sessions.consume_ticket(
                request.cookies.get(TICKET_COOKIE, ""),
                request.cookies.get(BROWSER_COOKIE, ""),
            )
        except SessionError:
            # Native provider selection/start-over can arrive without a fresh
            # one-use handoff. Only the authorize-page bridge restarts SSO;
            # malformed origin/path/client checks still fail closed below.
            return self.async_abort(reason="restart_sso")
        try:
            path = validate_authorize_path(ticket.return_path)
            expected = parse_qs(urlsplit(path).query, keep_blank_values=True)
            submitted = await request.json()
            if (
                not isinstance(submitted, dict)
                or submitted.get("client_id") != expected["client_id"][0]
                or submitted.get("redirect_uri") != expected["redirect_uri"][0]
                or self.context.get("redirect_uri") != expected["redirect_uri"][0]
                or not is_trusted_client(
                    served_origin(self._auth_provider, request),
                    submitted.get("client_id"),
                    submitted.get("redirect_uri"),
                )
            ):
                return self.async_abort(reason="invalid_auth")
        except (ValueError, SessionError):
            return self.async_abort(reason="invalid_auth")
        identity = ticket.identity
        if self._auth_provider.header_identity is not None:
            current_identity = self._auth_provider.header_identity.read(request)
            if current_identity != identity:
                return self.async_abort(reason="invalid_auth")
        if (
            self._auth_provider.bindings.get((identity.issuer, identity.subject))
            != ticket.ha_user_id
        ):
            return self.async_abort(reason="invalid_auth")
        user = await self._auth_manager.async_get_user(ticket.ha_user_id)
        if user is None or not user.is_active or user.system_generated:
            return self.async_abort(reason="invalid_auth")
        # Returning a mapping rather than a Credentials object is important:
        # native async_finish (2026.11) or finish-flow (older) then runs HA's MFA.
        # async_finish must stay inherited; the adapter refuses an override.
        return await self.async_finish(
            {
                "issuer": identity.issuer,
                "subject": identity.subject,
                "ha_user_id": ticket.ha_user_id,
            }
        )
