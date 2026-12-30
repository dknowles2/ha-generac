"""Firebase Cloud Messaging (FCM) push listener for Generac Mobile Link."""
from __future__ import annotations

import asyncio
import logging
from collections import deque
from collections.abc import Awaitable
from collections.abc import Callable
from datetime import datetime
from datetime import timezone
from typing import Any

from firebase_messaging import FcmPushClient
from firebase_messaging import FcmRegisterConfig
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

from .api import GeneracApiClient
from .const import DOMAIN
from .const import EVENT_PUSH_NOTIFICATION
from .const import FCM_API_KEY
from .const import FCM_APP_ID
from .const import FCM_BUNDLE_ID
from .const import FCM_PROJECT_ID
from .const import FCM_SENDER_ID
from .utils import async_client_session

_LOGGER: logging.Logger = logging.getLogger(__package__)

STORAGE_VERSION = 1
MAX_PERSISTENT_IDS = 100
PUSH_REFRESH_DEBOUNCE_SECONDS = 2.0
STOP_TASKS_TIMEOUT_SECONDS = 2.0


def _normalize_b64url_header(value: str) -> str:
    """Strip trailing header parameters (e.g. '; p256ecdsa=...') and pad base64url."""
    primary = value.split(";", 1)[0].strip()
    if primary.startswith(("dh=", "salt=")):
        primary = primary.split("=", 1)[1].strip()
    rem = len(primary) % 4
    if rem:
        primary += "=" * (4 - rem)
    return primary


class _GeneracFcmPushClient(FcmPushClient):
    """FcmPushClient subclass fixing multi-segment and unpadded Crypto-Key headers."""

    @staticmethod
    def _decrypt_raw_data(
        credentials: dict[str, dict[str, str]],
        crypto_key_str: str,
        salt_str: str,
        raw_data: bytes,
    ) -> bytes:
        return FcmPushClient._decrypt_raw_data(
            credentials,
            _normalize_b64url_header(crypto_key_str),
            _normalize_b64url_header(salt_str),
            raw_data,
        )


def push_store_key(entry_id: str) -> str:
    """Return the Home Assistant storage key for an entry's FCM push state."""
    return f"{DOMAIN}.{entry_id}.push"


def _is_valid_fcm_credentials(creds: Any) -> bool:
    """Return True if stored credentials have the schema expected by firebase-messaging."""
    if not isinstance(creds, dict):
        return False
    gcm = creds.get("gcm")
    fcm = creds.get("fcm")
    keys = creds.get("keys")
    if (
        not isinstance(gcm, dict)
        or not isinstance(fcm, dict)
        or not isinstance(keys, dict)
    ):
        return False
    reg = fcm.get("registration")
    if not isinstance(reg, dict):
        return False
    return (
        bool(gcm.get("android_id"))
        and bool(gcm.get("security_token"))
        and bool(gcm.get("app_id"))
        and bool(keys.get("private"))
        and bool(keys.get("secret"))
        and isinstance(reg.get("token"), str)
        and bool(reg.get("token"))
    )


def _extract_notification_fields(payload: Any) -> dict[str, Any]:
    """Extract sanitized title, body, and data fields from an FCM payload."""
    if not isinstance(payload, dict):
        return {"title": None, "body": None, "data": {}}
    notification = payload.get("notification")
    notif_dict = notification if isinstance(notification, dict) else {}
    data = payload.get("data")
    data_dict = dict(data) if isinstance(data, dict) else {}
    title = notif_dict.get("title") or data_dict.get("title")
    body = notif_dict.get("body") or data_dict.get("body") or data_dict.get("message")
    return {
        "title": title if isinstance(title, str) else None,
        "body": body if isinstance(body, str) else None,
        "data": data_dict,
    }


async def _safe_stop_fcm_client(
    client: FcmPushClient | None,
    *,
    started: bool,
    timeout: float = STOP_TASKS_TIMEOUT_SECONDS,
) -> None:
    """Stop an FcmPushClient safely and await its internal tasks with a timeout.

    In firebase-messaging 0.4.5, ``FcmPushClient.stop()`` enters
    ``async with self.stopping_lock`` where ``stopping_lock`` is ``None``
    until ``client.start()`` has run, ``stop()`` cancels ``client.tasks``
    without awaiting them, and ``_do_writer_close()`` can hang in
    ``writer.wait_closed()`` waiting for TLS ``close_notify``.
    """
    if client is None:
        return
    try:
        if started and getattr(client, "stopping_lock", None) is not None:
            await client.stop()
        tasks = list(getattr(client, "tasks", ()) or ())
        if tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*tasks, return_exceptions=True),
                    timeout=timeout,
                )
            except asyncio.TimeoutError:
                writer = getattr(client, "writer", None)
                transport = getattr(writer, "transport", None)
                if transport is not None:
                    transport.abort()
                _LOGGER.debug(
                    "Timed out waiting for Generac FCM client tasks to close; "
                    "aborted transport"
                )
    except asyncio.CancelledError:
        raise
    except Exception as ex:  # noqa: BLE001
        _LOGGER.debug("Error stopping Generac FCM client: %s", ex)


async def async_remove_push_store(
    hass: HomeAssistant,
    entry: ConfigEntry,
    api: GeneracApiClient | None = None,
) -> None:
    """Unregister any stored FCM token (best-effort) and remove push storage."""
    entry_id = getattr(entry, "entry_id", None)
    if not isinstance(entry_id, str) or hass is None:
        return
    store: Store[dict[str, Any]] = Store(
        hass, STORAGE_VERSION, push_store_key(entry_id)
    )
    try:
        raw = await store.async_load()
    except Exception as ex:  # noqa: BLE001
        _LOGGER.debug("Failed to load Generac push store during cleanup: %s", ex)
        raw = None
    if api is not None and isinstance(raw, dict):
        user_id = raw.get("user_id")
        device_token = raw.get("device_token")
        if (
            isinstance(user_id, str)
            and user_id
            and isinstance(device_token, str)
            and device_token
        ):
            try:
                await api.unregister_push_token(user_id, device_token)
            except asyncio.CancelledError:
                raise
            except Exception as ex:  # noqa: BLE001
                _LOGGER.warning(
                    "Failed to unregister Generac push token for entry %s: %s",
                    entry_id,
                    ex,
                )
    try:
        await store.async_remove()
    except Exception as ex:  # noqa: BLE001
        _LOGGER.debug("Failed to remove Generac push store: %s", ex)


class GeneracPushManager:
    """Manages FCM registration, push reception, and coordinator wakeups."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry: ConfigEntry,
        api: GeneracApiClient,
        on_push_refresh: Callable[[], Awaitable[None]],
        *,
        debounce_seconds: float = PUSH_REFRESH_DEBOUNCE_SECONDS,
    ) -> None:
        """Initialize the push manager without starting network activity."""
        self._hass = hass
        self._entry = entry
        self._api = api
        self._on_push_refresh = on_push_refresh
        self._debounce_seconds = debounce_seconds
        self._store: Store[dict[str, Any]] = Store(
            hass, STORAGE_VERSION, push_store_key(entry.entry_id)
        )
        self._credentials: dict[str, Any] | None = None
        self._device_token: str | None = None
        self._user_id: str | None = None
        self._persistent_ids: deque[str] = deque(maxlen=MAX_PERSISTENT_IDS)
        self._persistent_id_set: set[str] = set()
        self._client: FcmPushClient | None = None
        self._last_push_at: str | None = None
        self._stopped = False
        self._lifecycle_lock = asyncio.Lock()
        self._refresh_task: asyncio.Task[None] | None = None
        self._background_tasks: set[asyncio.Task[Any]] = set()
        self._save_lock = asyncio.Lock()

    @property
    def is_running(self) -> bool:
        """Return True when the FCM listener client is active."""
        if self._client is None or self._stopped:
            return False
        is_started = getattr(self._client, "is_started", None)
        if callable(is_started):
            return bool(is_started())
        return True

    def diagnostics_info(self) -> dict[str, Any]:
        """Return non-sensitive push listener status for diagnostics."""
        return {
            "enabled": not self._stopped,
            "running": self.is_running,
            "last_push_at": self._last_push_at,
        }

    async def _async_load(self) -> None:
        """Load persisted FCM credentials, token, user ID, and seen message IDs."""
        raw = await self._store.async_load()
        if not isinstance(raw, dict):
            return
        creds = raw.get("credentials")
        if _is_valid_fcm_credentials(creds):
            self._credentials = creds
        elif creds is not None:
            _LOGGER.warning(
                "Ignoring invalid cached Generac FCM credentials for entry %s; "
                "will re-register",
                self._entry.entry_id,
            )
            self._credentials = None
        token = raw.get("device_token")
        if isinstance(token, str) and token:
            self._device_token = token
        user_id = raw.get("user_id")
        if isinstance(user_id, str) and user_id:
            self._user_id = user_id
        seen = raw.get("persistent_ids")
        if isinstance(seen, list):
            for pid in seen[-MAX_PERSISTENT_IDS:]:
                if isinstance(pid, str) and pid and pid not in self._persistent_id_set:
                    self._persistent_ids.append(pid)
                    self._persistent_id_set.add(pid)

    async def _async_save(self) -> None:
        """Persist current FCM push state to Home Assistant storage."""
        async with self._save_lock:
            if self._stopped:
                return
            await self._store.async_save(
                {
                    "credentials": self._credentials,
                    "device_token": self._device_token,
                    "user_id": self._user_id,
                    "persistent_ids": list(self._persistent_ids),
                }
            )

    async def _async_safe_save(self) -> None:
        """Save push state from a background task without raising unhandled errors."""
        try:
            await self._async_save()
        except asyncio.CancelledError:
            raise
        except Exception as ex:  # noqa: BLE001
            _LOGGER.debug(
                "Failed to persist Generac FCM push state for entry %s: %s",
                self._entry.entry_id,
                ex,
            )

    def _track_task(
        self, coro: Awaitable[Any], *, background: bool = False
    ) -> asyncio.Task[Any]:
        """Schedule a task on the HA event loop and track its lifetime."""
        if background and hasattr(self._hass, "async_create_background_task"):
            task = self._hass.async_create_background_task(
                coro, f"{DOMAIN}_push_{self._entry.entry_id}"
            )
        else:
            task = self._hass.async_create_task(coro)
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)
        return task

    async def _cancel_background_tasks(self) -> None:
        """Cancel and await all tracked background tasks."""
        tasks = list(self._background_tasks)
        self._refresh_task = None
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._background_tasks.clear()

    def _on_credentials_updated(self, credentials: dict[str, Any]) -> None:
        """Persist refreshed FCM credentials emitted by FcmPushClient."""
        if self._stopped or not isinstance(credentials, dict):
            return
        self._credentials = credentials
        self._track_task(self._async_safe_save())

    def _record_persistent_id(self, persistent_id: str) -> bool:
        """Record a persistent ID; return False if already seen."""
        if persistent_id in self._persistent_id_set:
            return False
        if len(self._persistent_ids) == MAX_PERSISTENT_IDS:
            evicted = self._persistent_ids.popleft()
            self._persistent_id_set.discard(evicted)
        self._persistent_ids.append(persistent_id)
        self._persistent_id_set.add(persistent_id)
        return True

    def _handle_notification(
        self, payload: dict[str, Any], persistent_id: str, _context: Any = None
    ) -> None:
        """Handle an incoming FCM push notification on the event loop."""
        if self._stopped:
            return
        if persistent_id and not self._record_persistent_id(persistent_id):
            _LOGGER.debug(
                "Ignoring duplicate Generac push notification %s", persistent_id
            )
            return
        if persistent_id:
            self._track_task(self._async_safe_save())

        self._last_push_at = datetime.now(timezone.utc).isoformat()
        fields = _extract_notification_fields(payload)
        self._hass.bus.async_fire(
            EVENT_PUSH_NOTIFICATION,
            {
                "entry_id": self._entry.entry_id,
                "persistent_id": persistent_id,
                "title": fields["title"],
                "body": fields["body"],
                "data": fields["data"],
            },
        )
        self._schedule_refresh()

    def _schedule_refresh(self) -> None:
        """Coalesce bursts of push notifications into a single coordinator refresh."""
        if self._stopped:
            return
        if self._refresh_task is not None and not self._refresh_task.done():
            return
        self._refresh_task = self._track_task(
            self._async_debounced_refresh(), background=True
        )

    async def _async_debounced_refresh(self) -> None:
        """Wait briefly for burst notifications, then trigger a coordinator refresh."""
        try:
            if self._debounce_seconds > 0:
                await asyncio.sleep(self._debounce_seconds)
            if not self._stopped:
                await self._on_push_refresh()
        except asyncio.CancelledError:
            raise
        except Exception as ex:  # noqa: BLE001
            _LOGGER.warning(
                "Failed to refresh Generac coordinator after push notification: %s",
                ex,
            )

    def _build_fcm_client(
        self, session: Any, credentials: dict[str, Any] | None
    ) -> FcmPushClient:
        """Construct an FcmPushClient configured for Mobile Link."""
        fcm_config = FcmRegisterConfig(
            project_id=FCM_PROJECT_ID,
            app_id=FCM_APP_ID,
            api_key=FCM_API_KEY,
            messaging_sender_id=FCM_SENDER_ID,
            bundle_id=FCM_BUNDLE_ID,
        )
        return _GeneracFcmPushClient(
            callback=self._handle_notification,
            fcm_config=fcm_config,
            credentials=credentials,
            credentials_updated_callback=self._on_credentials_updated,
            received_persistent_ids=list(self._persistent_ids),
            http_client_session=session,
        )

    async def async_start(self) -> bool:
        """Register with FCM and Generac Mobile Link, then start listening.

        Returns True if the push listener started, or False on failure
        (polling continues as fallback).
        """
        async with self._lifecycle_lock:
            if self._stopped or self._client is not None:
                return self.is_running
            client: FcmPushClient | None = None
            client_started = False
            try:
                await self._async_load()
                if self._stopped:
                    return False
                user_id = await self._api.get_account_user_id()
                if self._stopped:
                    return False
                # If the config entry was reconfigured to a different Generac
                # account, drop cached FCM credentials and persistent IDs so
                # the previous account's alerts cannot leak into this entry.
                account_switched = (
                    self._user_id is not None and self._user_id != user_id
                )
                if account_switched:
                    _LOGGER.info(
                        "Generac account changed for entry %s; rotating FCM registration",
                        self._entry.entry_id,
                    )
                    self._credentials = None
                    self._device_token = None
                    self._persistent_ids.clear()
                    self._persistent_id_set.clear()

                session = await async_client_session(self._hass)
                if self._stopped:
                    return False
                client = self._build_fcm_client(session, self._credentials)
                fcm_token = await client.checkin_or_register()
                if self._stopped:
                    await self._cancel_background_tasks()
                    return False
                old_token = (
                    self._device_token
                    if not account_switched
                    and self._device_token
                    and self._device_token != fcm_token
                    else None
                )
                await self._api.register_push_token(
                    user_id, fcm_token, old_device_token=old_token
                )
                if self._stopped:
                    await self._cancel_background_tasks()
                    return False
                self._user_id = user_id
                self._device_token = fcm_token
                await self._async_save()
                if self._stopped:
                    await self._cancel_background_tasks()
                    return False
                await client.start()
                client_started = True
                self._client = client
                _LOGGER.info(
                    "Started Generac Mobile Link FCM push listener for entry %s",
                    self._entry.entry_id,
                )
                return True
            except asyncio.CancelledError:
                await _safe_stop_fcm_client(client, started=client_started)
                await self._cancel_background_tasks()
                raise
            except Exception as ex:  # noqa: BLE001
                await _safe_stop_fcm_client(client, started=client_started)
                await self._cancel_background_tasks()
                _LOGGER.warning(
                    "Could not start Generac FCM push listener "
                    "(falling back to polling): %s",
                    ex,
                )
                return False

    async def async_ensure_running(self) -> bool:
        """Restart the FCM listener if it terminated unexpectedly."""
        async with self._lifecycle_lock:
            if self._stopped or self.is_running:
                return self.is_running
            dead_client = self._client
            self._client = None
            await _safe_stop_fcm_client(dead_client, started=True)
        _LOGGER.warning(
            "Generac FCM push listener stopped unexpectedly for entry %s; restarting",
            self._entry.entry_id,
        )
        return await self.async_start()

    async def async_stop(self) -> None:
        """Stop the FCM listener and cancel pending background tasks."""
        self._stopped = True
        async with self._lifecycle_lock:
            client = self._client
            self._client = None
            await _safe_stop_fcm_client(client, started=True)
            await self._cancel_background_tasks()
