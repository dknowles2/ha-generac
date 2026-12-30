"""Generac MobileLink API client.

The API itself is plain HTTPS + Bearer auth — no DPoP at this layer.
The Bearer token comes from `GeneracAuth`, which mints fresh access
tokens by exercising a DPoP-bound refresh_token against Auth0.

API versioning: `/api/v1`, `/api/v2`, `/api/v5`, and `/api/v6` return
identical payloads for `/Apparatus/list` and `/Apparatus/details`. The
Mobile Link Android 3.19.0 app uses `/api/v6` (including push notification
registration); we follow suit.
"""
import asyncio
import json
import logging

import aiohttp
from dacite import from_dict

from .auth import GeneracAuth
from .auth import InvalidGrantError
from .auth import REQUEST_TIMEOUT
from .auth import USER_AGENT_API
from .const import ALLOWED_DEVICES
from .const import API_BASE
from .const import API_BASE_V6
from .const import PUSH_APPLICATION_NAME
from .const import PUSH_PLATFORM_FCM
from .models import Apparatus
from .models import ApparatusDetail
from .models import Item

REQUEST_RETRY_DELAY = 1

_LOGGER: logging.Logger = logging.getLogger(__package__)


class InvalidCredentialsException(Exception):
    """Credentials supplied by the user were rejected."""


class SessionExpiredException(Exception):
    """The current access token / refresh token is no longer valid."""


class GeneracApiClient:
    """HTTP client for the MobileLink API.

    The client owns the lifetime of the underlying auth handle's access
    token but does NOT persist anything; persistence happens at the
    ConfigEntry layer in `__init__.py`.
    """

    def __init__(
        self,
        session: aiohttp.ClientSession,
        auth: GeneracAuth,
    ) -> None:
        self._session = session
        self._auth = auth

    async def async_get_data(self) -> dict[str, Item] | None:
        """Top-level entry point used by the coordinator."""
        return await self.get_device_data()

    async def get_device_data(self) -> dict[str, Item] | None:
        apparatuses = await self.get_endpoint("/Apparatus/list")
        if apparatuses is None:
            # Decode failure on /Apparatus/list — surface as a poll
            # failure rather than treating it as "fleet has zero devices".
            raise IOError("Failed to decode /Apparatus/list response")
        if not isinstance(apparatuses, list):
            raise IOError(
                f"Expected list from /Apparatus/list, got {type(apparatuses).__name__}: "
                f"{str(apparatuses)[:200]}"
            )

        data: dict[str, Item] = {}
        for raw in apparatuses:
            try:
                apparatus = from_dict(Apparatus, raw)
            except Exception as ex:
                _LOGGER.warning(
                    "Skipping malformed apparatus entry: %s (raw=%s)",
                    ex,
                    str(raw)[:200],
                )
                continue
            if apparatus.type not in ALLOWED_DEVICES:
                _LOGGER.debug(
                    "Unknown apparatus type %s %s", apparatus.type, apparatus.name
                )
                continue

            detail_json = await self.get_endpoint(
                f"/Apparatus/details/{apparatus.apparatusId}"
            )
            if detail_json is None:
                _LOGGER.debug(
                    "Could not decode response from /Apparatus/details/%s",
                    apparatus.apparatusId,
                )
                continue
            try:
                detail = from_dict(ApparatusDetail, detail_json)
            except Exception as ex:
                _LOGGER.warning(
                    "Skipping apparatus %s due to malformed detail payload: %s",
                    apparatus.apparatusId,
                    ex,
                )
                continue
            data[str(apparatus.apparatusId)] = Item(apparatus, detail)
        return data

    async def get_account_user_id(self) -> str:
        """Fetch the authenticated Mobile Link account's userId UUID."""
        data = await self._request("GET", "/Account", base_url=API_BASE_V6)
        if not isinstance(data, dict):
            raise IOError(f"Expected dict from /Account, got {type(data).__name__}")
        user_id = data.get("userId")
        if not isinstance(user_id, str) or not user_id.strip():
            raise IOError("Missing userId in /Account response")
        return user_id.strip()

    async def register_push_token(
        self,
        user_id: str,
        device_token: str,
        old_device_token: str | None = None,
    ) -> None:
        """Register or rotate an FCM push token with Mobile Link."""
        payload = {
            "applicationName": PUSH_APPLICATION_NAME,
            "devicePlatform": PUSH_PLATFORM_FCM,
            "userId": user_id,
            "deviceToken": device_token,
            "oldDeviceToken": old_device_token,
        }
        await self._request(
            "POST",
            "/Mobile/pushRegistration",
            json_body=payload,
            expect_json=False,
            base_url=API_BASE_V6,
        )

    async def unregister_push_token(self, user_id: str, device_token: str) -> None:
        """Remove an FCM push token registration from Mobile Link."""
        params = {
            "applicationName": PUSH_APPLICATION_NAME,
            "userId": user_id,
            "devicePlatforms": PUSH_PLATFORM_FCM,
            "deviceToken": device_token,
        }
        await self._request(
            "DELETE",
            "/Mobile/pushRegistration",
            params=params,
            expect_json=False,
            allow_not_found=True,
            base_url=API_BASE_V6,
        )

    async def get_endpoint(self, endpoint: str):
        return await self._request("GET", endpoint)

    async def _request(
        self,
        method: str,
        endpoint: str,
        *,
        json_body: dict | None = None,
        params: dict | None = None,
        expect_json: bool = True,
        allow_not_found: bool = False,
        base_url: str = API_BASE,
    ):
        try:
            access_token = await self._auth.ensure_access_token()
        except InvalidGrantError as ex:
            raise InvalidCredentialsException(str(ex)) from ex

        url = base_url + endpoint
        refreshed = False
        retried = False
        while True:
            try:
                if method == "GET" and json_body is None and params is None:
                    status, data = await self._get(url, access_token)
                else:
                    status, data = await self._send(
                        method,
                        url,
                        access_token,
                        json_body=json_body,
                        params=params,
                        expect_json=expect_json,
                    )
            except (asyncio.TimeoutError, aiohttp.ClientConnectionError) as ex:
                # Only retry idempotent GET requests on transient transport errors.
                if method != "GET" or retried:
                    suffix = " after retry" if retried else ""
                    raise IOError(
                        f"{method} {url} failed{suffix}: {type(ex).__name__}: {ex}"
                    ) from ex
                retried = True
                _LOGGER.warning(
                    "Mobile Link request for %s failed (%s); retrying once",
                    endpoint,
                    type(ex).__name__,
                )
                await asyncio.sleep(REQUEST_RETRY_DELAY)
                continue
            except Exception as ex:
                raise IOError(
                    f"{method} {url} failed: {type(ex).__name__}: {ex}"
                ) from ex

            if status == 204 or (allow_not_found and status == 404):
                return None

            if status == 401:
                if refreshed:
                    raise SessionExpiredException(
                        f"API returned 401 for {endpoint} after token refresh"
                    )
                refreshed = True
                _LOGGER.warning(
                    "Mobile Link rejected the access token for %s; "
                    "forcing one token refresh",
                    endpoint,
                )
                # Outside the transport try/except above on purpose: an
                # InvalidGrantError here must reach the coordinator as
                # InvalidCredentialsException (-> reauth), not as IOError.
                try:
                    access_token = await self._auth.force_refresh(access_token)
                except InvalidGrantError as ex:
                    raise InvalidCredentialsException(str(ex)) from ex
                continue

            if status not in (200, 201, 202):
                raise SessionExpiredException(
                    f"API returned status code {status} for {endpoint}: {data}"
                )

            if endpoint.startswith("/Account") or endpoint.startswith(
                "/Mobile/pushRegistration"
            ):
                _LOGGER.debug("%s %s -> %s", method, endpoint, status)
            else:
                _LOGGER.debug("%s %s %s", method, endpoint, json.dumps(data))
            return data

    async def _send(
        self,
        method: str,
        url: str,
        access_token: str,
        *,
        json_body: dict | None = None,
        params: dict | None = None,
        expect_json: bool = True,
    ) -> tuple[int, object]:
        """Execute an authenticated non-GET request against Mobile Link."""
        headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
            "User-Agent": USER_AGENT_API,
        }
        async with self._session.request(
            method,
            url,
            headers=headers,
            json=json_body,
            params=params,
            timeout=REQUEST_TIMEOUT,
        ) as response:
            if response.status in (204, 401, 404):
                return response.status, None
            if response.status in (200, 201, 202):
                if not expect_json:
                    return response.status, None
                text = await response.text()
                if not text.strip():
                    return response.status, None
                return response.status, json.loads(text)
            body = ""
            try:
                body = (await response.text())[:200]
            except Exception:
                pass
            return response.status, body

    async def _get(self, url: str, access_token: str) -> tuple[int, object]:
        """GET `url`; return (status, JSON body for 200, text excerpt otherwise)."""
        # Bearer is intentional here, even though this access token is
        # DPoP-*bound* (authorize sends dpop_jkt, so the token carries a
        # cnf.jkt claim). Probed 2026-06-25 (probe_rs_dpop.py): the MobileLink
        # resource server does NOT implement DPoP — `Authorization: DPoP` + a
        # valid `ath` proof 401s, identically to a wrong-key proof (so it's
        # rejecting the scheme, not validating proofs), while Bearer with the
        # same bound token returns 200. Do NOT "finish" the dormant
        # DPoPKey.sign_proof(access_token=...)/ath path by switching this to the
        # DPoP scheme: it would 401 every poll for every user on the next
        # refresh. Re-probe first; only wire a resource-side proof if the RS has
        # started honoring DPoP (200 on a valid proof, or a use_dpop_nonce
        # challenge).
        headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
            "User-Agent": USER_AGENT_API,
        }
        async with self._session.get(
            url, headers=headers, timeout=REQUEST_TIMEOUT
        ) as response:
            if response.status == 200:
                return response.status, await response.json()
            if response.status in (204, 401):
                return response.status, None
            body = ""
            try:
                body = (await response.text())[:200]
            except Exception:
                pass
            return response.status, body
