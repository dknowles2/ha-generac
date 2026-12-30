"""Tests for Generac Mobile Link FCM push notifications."""
from __future__ import annotations

import asyncio
import logging
from unittest.mock import AsyncMock
from unittest.mock import MagicMock
from unittest.mock import patch

import aiohttp
import pytest
from custom_components.generac import async_remove_entry
from custom_components.generac.api import GeneracApiClient
from custom_components.generac.api import SessionExpiredException
from custom_components.generac.auth import DPoPKey
from custom_components.generac.const import API_BASE_V6
from custom_components.generac.const import CONF_DPOP_PEM
from custom_components.generac.const import CONF_PUSH_NOTIFICATIONS
from custom_components.generac.const import CONF_REFRESH_TOKEN
from custom_components.generac.const import CONF_USERNAME
from custom_components.generac.const import DOMAIN
from custom_components.generac.const import EVENT_PUSH_NOTIFICATION
from custom_components.generac.const import PUSH_APPLICATION_NAME
from custom_components.generac.const import PUSH_PLATFORM_FCM
from custom_components.generac.push import _extract_notification_fields
from custom_components.generac.push import _GeneracFcmPushClient
from custom_components.generac.push import _is_valid_fcm_credentials
from custom_components.generac.push import _normalize_b64url_header
from custom_components.generac.push import _safe_stop_fcm_client
from custom_components.generac.push import async_remove_push_store
from custom_components.generac.push import GeneracPushManager
from custom_components.generac.push import MAX_PERSISTENT_IDS
from custom_components.generac.push import push_store_key
from custom_components.generac.push import STORAGE_VERSION
from homeassistant.helpers.storage import Store
from pytest_homeassistant_custom_component.common import MockConfigEntry


@pytest.fixture(autouse=True)
def bypass_fcm_push():
    """Allow real GeneracPushManager.async_start execution in push unit tests."""
    yield


def _valid_fcm_creds(token: str = "old_fcm_tok") -> dict:
    return {
        "gcm": {
            "android_id": 123456,
            "security_token": 789012,
            "app_id": "1:673992186950:android:8b99d73a1b0be12b",
        },
        "fcm": {"registration": {"token": token}},
        "keys": {"private": "priv", "public": "pub", "secret": "sec"},
    }


def _make_entry(
    entry_id: str = "push_entry_1",
    *,
    options: dict | None = None,
    data: dict | None = None,
) -> MockConfigEntry:
    return MockConfigEntry(
        domain=DOMAIN,
        entry_id=entry_id,
        data=data
        if data is not None
        else {
            CONF_USERNAME: "user@example.com",
            CONF_REFRESH_TOKEN: "rt_123",
            CONF_DPOP_PEM: DPoPKey.generate().to_pem_str(),
        },
        options=options or {},
    )


class _RealisticFakeFcmClient:
    """Models firebase-messaging 0.4.5's real stopping_lock and tasks lifecycle."""

    def __init__(
        self,
        callback,
        fcm_config,
        credentials=None,
        credentials_updated_callback=None,
        *,
        token: str = "new_fcm_tok",
        **kwargs,
    ):
        self.callback = callback
        self.fcm_config = fcm_config
        self.credentials = credentials
        self.credentials_updated_callback = credentials_updated_callback
        self.received_persistent_ids = kwargs.get("received_persistent_ids")
        self._token = token
        # Matches firebase-messaging 0.4.5: stopping_lock is None until start()!
        self.stopping_lock = None
        self.tasks: list[asyncio.Task] = []
        self._running = False

    def is_started(self) -> bool:
        return self._running

    async def checkin_or_register(self) -> str:
        return self._token

    async def start(self) -> None:
        self.stopping_lock = asyncio.Lock()
        self._running = True
        self.tasks = [asyncio.create_task(asyncio.sleep(3600))]

    async def stop(self) -> None:
        # Matches firebase-messaging 0.4.5: crashes if stopping_lock is None,
        # and cancels tasks without awaiting them.
        async with self.stopping_lock:
            self._running = False
            for task in self.tasks:
                if not task.done():
                    task.cancel()


def test_is_valid_fcm_credentials():
    """Validates firebase-messaging credential structure and rejects corrupt dicts."""
    assert _is_valid_fcm_credentials(_valid_fcm_creds()) is True
    assert _is_valid_fcm_credentials("not-a-dict") is False
    assert _is_valid_fcm_credentials({"gcm": "bad", "fcm": {}, "keys": {}}) is False
    assert (
        _is_valid_fcm_credentials({"gcm": {}, "fcm": {"registration": "x"}, "keys": {}})
        is False
    )
    assert (
        _is_valid_fcm_credentials(
            {
                "gcm": {"android_id": 1},
                "fcm": {"registration": {"token": "t"}},
                "keys": {},
            }
        )
        is False
    )
    assert (
        _is_valid_fcm_credentials(
            {
                "gcm": {"android_id": 1, "security_token": 2},
                "fcm": {"registration": {"token": ""}},
                "keys": {},
            }
        )
        is False
    )


def test_extract_notification_fields():
    """Sanitized notification extraction handles notification, data, and malformed shapes."""
    assert _extract_notification_fields("not-a-dict") == {
        "title": None,
        "body": None,
        "data": {},
    }
    assert _extract_notification_fields(
        {
            "notification": {"title": "Generator Running", "body": "Utility loss"},
            "data": {"apparatusId": "393361"},
        }
    ) == {
        "title": "Generator Running",
        "body": "Utility loss",
        "data": {"apparatusId": "393361"},
    }
    assert _extract_notification_fields(
        {"data": {"title": "Fault", "message": "Overcrank"}}
    ) == {
        "title": "Fault",
        "body": "Overcrank",
        "data": {"title": "Fault", "message": "Overcrank"},
    }
    assert _extract_notification_fields(
        {"notification": {"title": 123, "body": 456}}
    ) == {
        "title": None,
        "body": None,
        "data": {},
    }


def test_normalize_b64url_header_and_decrypt_wrapper():
    """Multi-segment and unpadded Crypto-Key / Encryption headers are normalized."""
    # Exact format observed live from Generac Mobile Link / Google MCS
    raw_ck = (
        "BNW83-13FU0STBaBTqlVFVcvweKHOo-kwj1ojyESJaffS2xPs2qJnkMph7MAucZDmiM5HcRMhAmnS-ogHt_T51E"
        "; p256ecdsa=BDOU99-h67HcA6JeFXHbSNMu7e2yNNu3RzoMj8TM4W88jITfq7ZmPvIM1Iv-4_l2LxQcYwhqby2xGpWwzjfAnG4"
    )
    norm_ck = _normalize_b64url_header(raw_ck)
    assert ";" not in norm_ck
    assert len(norm_ck) % 4 == 0
    assert norm_ck.startswith("BNW83-")

    assert _normalize_b64url_header("dh=YWJj") == "YWJj"
    assert _normalize_b64url_header("salt=c3Dsn7MO5boOW79XiQ4s1A==") == (
        "c3Dsn7MO5boOW79XiQ4s1A=="
    )

    with patch(
        "custom_components.generac.push.FcmPushClient._decrypt_raw_data",
        return_value=b'{"ok":true}',
    ) as mock_dec:
        out = _GeneracFcmPushClient._decrypt_raw_data({}, raw_ck, "YWJj", b"cipher")
    assert out == b'{"ok":true}'
    mock_dec.assert_called_once_with({}, norm_ck, "YWJj", b"cipher")


async def test_safe_stop_fcm_client_edges():
    """_safe_stop_fcm_client handles None, unstarted client, timeout abort, errors, and CancelledError."""
    await _safe_stop_fcm_client(None, started=False)

    # Unstarted client with stopping_lock=None must not raise TypeError.
    unstarted = _RealisticFakeFcmClient(lambda *a: None, MagicMock())
    await _safe_stop_fcm_client(unstarted, started=False)

    # Timeout waiting for TLS close_notify aborts writer transport cleanly.
    hung_task = asyncio.create_task(asyncio.sleep(3600))
    hung = MagicMock()
    hung.stopping_lock = asyncio.Lock()
    hung.stop = AsyncMock()
    hung.tasks = [hung_task]
    hung.writer = MagicMock()
    hung.writer.transport = MagicMock()
    await _safe_stop_fcm_client(hung, started=True, timeout=0.01)
    hung.writer.transport.abort.assert_called_once()
    hung_task.cancel()
    await asyncio.gather(hung_task, return_exceptions=True)

    # Exception in stop() is swallowed.
    broken = MagicMock()
    broken.stopping_lock = asyncio.Lock()
    broken.stop = AsyncMock(side_effect=RuntimeError("stop boom"))
    await _safe_stop_fcm_client(broken, started=True)

    # CancelledError in stop() propagates.
    cancelling = MagicMock()
    cancelling.stopping_lock = asyncio.Lock()
    cancelling.stop = AsyncMock(side_effect=asyncio.CancelledError)
    with pytest.raises(asyncio.CancelledError):
        await _safe_stop_fcm_client(cancelling, started=True)


async def test_push_manager_start_rotate_notify_dedup_and_stop(hass):
    """Full lifecycle: start, token rotation, event emission, dedup, debounced refresh, stop."""
    entry = _make_entry()
    entry.add_to_hass(hass)

    store = Store(hass, STORAGE_VERSION, push_store_key(entry.entry_id))
    await store.async_save(
        {
            "credentials": _valid_fcm_creds("old_fcm_tok"),
            "device_token": "old_fcm_tok",
            "user_id": "user-uuid-123",
            "persistent_ids": ["seen-1", "seen-1", 999],
        }
    )

    api = MagicMock(spec=GeneracApiClient)
    api.get_account_user_id = AsyncMock(return_value="user-uuid-123")
    api.register_push_token = AsyncMock(return_value=None)
    on_refresh = AsyncMock()

    created: list[_RealisticFakeFcmClient] = []

    def _factory(*args, **kwargs):
        c = _RealisticFakeFcmClient(*args, **kwargs)
        created.append(c)
        return c

    manager = GeneracPushManager(hass, entry, api, on_refresh, debounce_seconds=0.01)

    with patch("custom_components.generac.push._GeneracFcmPushClient", _factory):
        assert await manager.async_start() is True
        # Second concurrent/duplicate async_start returns True without creating a second client.
        assert await manager.async_start() is True
        # Watchdog no-ops when already running.
        assert await manager.async_ensure_running() is True

    assert len(created) == 1
    client = created[0]
    assert manager.is_running is True
    assert client.received_persistent_ids == ["seen-1"]
    api.register_push_token.assert_awaited_once_with(
        "user-uuid-123", "new_fcm_tok", old_device_token="old_fcm_tok"
    )

    # Trigger credentials update callback and verify persistence.
    new_creds = _valid_fcm_creds("rotated")
    client.credentials_updated_callback(new_creds)
    client.credentials_updated_callback("not-a-dict")
    await hass.async_block_till_done()
    saved = await store.async_load()
    assert saved["credentials"] == new_creds
    assert saved["device_token"] == "new_fcm_tok"
    assert saved["user_id"] == "user-uuid-123"

    # Receive notifications: duplicate persistent_id ignored, burst coalesced to 1 refresh.
    events = []
    hass.bus.async_listen(EVENT_PUSH_NOTIFICATION, lambda ev: events.append(ev.data))

    client.callback({"notification": {"title": "Dup", "body": "Ignored"}}, "seen-1")
    client.callback(
        {"notification": {"title": "Power Outage", "body": "Generator Running"}},
        "msg-2",
    )
    client.callback(
        {"notification": {"title": "Followup", "body": "Transfer active"}},
        "msg-3",
    )
    await asyncio.sleep(0.05)
    await hass.async_block_till_done()

    assert len(events) == 2
    assert events[0]["title"] == "Power Outage"
    assert events[0]["persistent_id"] == "msg-2"
    assert events[1]["persistent_id"] == "msg-3"
    assert on_refresh.await_count == 1

    # Eviction when exceeding MAX_PERSISTENT_IDS.
    for idx in range(MAX_PERSISTENT_IDS + 5):
        manager._record_persistent_id(f"bulk-{idx}")
    assert len(manager._persistent_ids) == MAX_PERSISTENT_IDS

    # Notification without persistent_id still fires and refreshes.
    client.callback({"notification": {"title": "No ID", "body": "Hi"}}, "")
    await asyncio.sleep(0.05)
    await hass.async_block_till_done()
    assert on_refresh.await_count == 2

    # Client without is_started callable still reports is_running True while active.
    client.is_started = None
    assert manager.is_running is True
    diag = manager.diagnostics_info()
    assert diag["enabled"] is True
    assert diag["running"] is True
    assert isinstance(diag["last_push_at"], str)

    # Watchdog restarts client if firebase-messaging silently aborted.
    client.is_started = lambda: False
    with patch("custom_components.generac.push._GeneracFcmPushClient", _factory):
        assert await manager.async_ensure_running() is True
    assert len(created) == 2

    # Stop cleanly and verify FcmPushClient internal tasks are awaited & done.
    await manager.async_stop()
    assert manager.is_running is False
    assert await manager.async_ensure_running() is False
    assert all(t.done() for t in created[-1].tasks)
    client.callback({"notification": {"title": "After Stop"}}, "msg-after")
    client.credentials_updated_callback(_valid_fcm_creds("ignored"))
    manager._schedule_refresh()
    assert len(events) == 3


async def test_push_manager_account_switch_and_corrupt_creds(hass):
    """Account switch drops old creds/IDs; corrupt stored creds trigger fresh registration."""
    entry = _make_entry("push_switch")
    entry.add_to_hass(hass)
    store = Store(hass, STORAGE_VERSION, push_store_key(entry.entry_id))
    await store.async_save(
        {
            "credentials": _valid_fcm_creds("acct_a_tok"),
            "device_token": "acct_a_tok",
            "user_id": "account-a",
            "persistent_ids": ["acct-a-msg"],
        }
    )

    api = MagicMock(spec=GeneracApiClient)
    api.get_account_user_id = AsyncMock(return_value="account-b")
    api.register_push_token = AsyncMock(return_value=None)

    created: list[_RealisticFakeFcmClient] = []

    def _factory(*args, **kwargs):
        c = _RealisticFakeFcmClient(*args, token="acct_b_tok", **kwargs)
        created.append(c)
        return c

    manager = GeneracPushManager(hass, entry, api, AsyncMock(), debounce_seconds=0)
    with patch("custom_components.generac.push._GeneracFcmPushClient", _factory):
        assert await manager.async_start() is True

    # Old credentials and persistent_ids were dropped; old_device_token was None.
    assert created[0].credentials is None
    assert created[0].received_persistent_ids == []
    api.register_push_token.assert_awaited_once_with(
        "account-b", "acct_b_tok", old_device_token=None
    )
    await manager.async_stop()

    # Corrupt stored credentials are ignored and re-registered cleanly.
    await store.async_save(
        {
            "credentials": {"fcm": {"token": "wrong-schema"}},
            "device_token": "old_tok",
            "user_id": "account-b",
        }
    )
    created.clear()
    manager2 = GeneracPushManager(hass, entry, api, AsyncMock(), debounce_seconds=0)
    with patch("custom_components.generac.push._GeneracFcmPushClient", _factory):
        assert await manager2.async_start() is True
    assert created[0].credentials is None
    await manager2.async_stop()


async def test_push_manager_start_stop_race_and_failure_cleanup(hass):
    """Startup errors (before client.start()), cancellation, and start/stop races are safe."""
    entry = _make_entry("push_entry_err")
    entry.add_to_hass(hass)
    api = MagicMock(spec=GeneracApiClient)
    api.get_account_user_id = AsyncMock(return_value="uid-1")
    api.register_push_token = AsyncMock(side_effect=RuntimeError("boom"))

    # Fails AFTER client construction (stopping_lock is still None!) — must not TypeError.
    manager = GeneracPushManager(hass, entry, api, AsyncMock(), debounce_seconds=0)
    with patch(
        "custom_components.generac.push._GeneracFcmPushClient", _RealisticFakeFcmClient
    ):
        assert await manager.async_start() is False
    assert manager.is_running is False

    # CancelledError during checkin propagates without TypeError from unstarted stop().
    class CancelClient(_RealisticFakeFcmClient):
        async def checkin_or_register(self) -> str:
            raise asyncio.CancelledError

    manager_cancel = GeneracPushManager(
        hass, entry, api, AsyncMock(), debounce_seconds=0
    )
    with (
        patch("custom_components.generac.push._GeneracFcmPushClient", CancelClient),
        pytest.raises(asyncio.CancelledError),
    ):
        await manager_cancel.async_start()

    # Race: async_stop() called at every await checkpoint in async_start() aborts cleanly.
    for fail_point in ("load", "user_id", "session", "checkin", "register", "save"):
        mgr = GeneracPushManager(hass, entry, api, AsyncMock(), debounce_seconds=0)
        api.get_account_user_id = AsyncMock(return_value="uid-1")
        api.register_push_token = AsyncMock(return_value=None)

        if fail_point == "load":
            orig_load = mgr._async_load

            async def _stop_on_load():
                await orig_load()
                mgr._stopped = True

            mgr._async_load = _stop_on_load
        elif fail_point == "user_id":

            async def _stop_on_uid():
                mgr._stopped = True
                return "uid-1"

            api.get_account_user_id = _stop_on_uid
        elif fail_point == "register":

            async def _stop_on_reg(*_a, **_kw):
                mgr._stopped = True

            api.register_push_token = _stop_on_reg
        elif fail_point == "save":
            orig_save = mgr._async_save

            async def _stop_on_save():
                await orig_save()
                mgr._stopped = True

            mgr._async_save = _stop_on_save

        class CheckinClient(_RealisticFakeFcmClient):
            async def checkin_or_register(self) -> str:
                if fail_point == "checkin":
                    mgr._stopped = True
                return "tok"

        async def _stop_on_session(_hass):
            mgr._stopped = True
            return MagicMock()

        if fail_point == "session":
            with (
                patch(
                    "custom_components.generac.push._GeneracFcmPushClient",
                    CheckinClient,
                ),
                patch(
                    "custom_components.generac.push.async_client_session",
                    new=_stop_on_session,
                ),
            ):
                assert await mgr.async_start() is False
        else:
            with patch(
                "custom_components.generac.push._GeneracFcmPushClient", CheckinClient
            ):
                assert await mgr.async_start() is False
        assert mgr.is_running is False


async def test_push_manager_safe_save_error_and_debounced_refresh(hass):
    """Background save errors and refresh errors are caught; stop cancels debounce."""
    entry = _make_entry("push_entry_debounce")
    entry.add_to_hass(hass)
    api = MagicMock(spec=GeneracApiClient)
    on_refresh = AsyncMock(side_effect=RuntimeError("refresh failed"))

    manager = GeneracPushManager(hass, entry, api, on_refresh, debounce_seconds=0.0)
    await manager._async_debounced_refresh()
    on_refresh.assert_awaited_once()

    # Background save exception is swallowed, CancelledError propagates.
    with patch.object(manager._store, "async_save", side_effect=OSError("disk full")):
        await manager._async_safe_save()
    with (
        patch.object(manager._store, "async_save", side_effect=asyncio.CancelledError),
        pytest.raises(asyncio.CancelledError),
    ):
        await manager._async_safe_save()

    # Stopped manager skips saving inside _async_save.
    manager._stopped = True
    with patch.object(manager._store, "async_save", new_callable=AsyncMock) as save_m:
        await manager._async_save()
        save_m.assert_not_awaited()

    # Cancel while sleeping in debounce
    manager_slow = GeneracPushManager(
        hass, entry, api, AsyncMock(), debounce_seconds=60.0
    )
    manager_slow._schedule_refresh()
    assert len(manager_slow._background_tasks) == 1
    await manager_slow.async_stop()
    assert len(manager_slow._background_tasks) == 0


async def test_async_remove_push_store_paths(hass):
    """Store cleanup unregisters token best-effort and handles errors/cancellation."""
    await async_remove_push_store(None, MagicMock(entry_id="x"))
    await async_remove_push_store(hass, MagicMock(entry_id=None))

    entry = _make_entry("push_rm_1")
    entry.add_to_hass(hass)
    store = Store(hass, STORAGE_VERSION, push_store_key(entry.entry_id))
    await store.async_save({"user_id": "uid-1", "device_token": "tok-1"})

    api = MagicMock(spec=GeneracApiClient)
    api.unregister_push_token = AsyncMock()
    await async_remove_push_store(hass, entry, api)
    api.unregister_push_token.assert_awaited_once_with("uid-1", "tok-1")
    assert await store.async_load() is None

    # Unregister error is swallowed; store still removed.
    await store.async_save({"user_id": "uid-2", "device_token": "tok-2"})
    api.unregister_push_token = AsyncMock(side_effect=RuntimeError("net err"))
    await async_remove_push_store(hass, entry, api)
    assert await store.async_load() is None

    # Unregister CancelledError propagates.
    await store.async_save({"user_id": "uid-3", "device_token": "tok-3"})
    api.unregister_push_token = AsyncMock(side_effect=asyncio.CancelledError)
    with pytest.raises(asyncio.CancelledError):
        await async_remove_push_store(hass, entry, api)

    # Store load and remove failures are handled gracefully.
    with (
        patch.object(Store, "async_load", side_effect=OSError("corrupt")),
        patch.object(Store, "async_remove", side_effect=OSError("cant remove")),
    ):
        await async_remove_push_store(hass, entry, api)


async def test_api_account_and_push_registration_methods(caplog):
    """GeneracApiClient account userId, push registration, non-JSON 200, 404, and PII log redaction."""
    auth = MagicMock()
    auth.ensure_access_token = AsyncMock(return_value="tok1")
    auth.force_refresh = AsyncMock(return_value="tok2")

    def _resp(status: int, text: str = ""):
        r = MagicMock()
        r.status = status
        r.text = AsyncMock(return_value=text)
        r.json = AsyncMock(return_value=text)
        cm = MagicMock()
        cm.__aenter__ = AsyncMock(return_value=r)
        cm.__aexit__ = AsyncMock(return_value=None)
        return cm

    session = MagicMock()
    client = GeneracApiClient(session, auth)

    # get_account_user_id success and does not log PII in debug logs.
    session.get = MagicMock(
        return_value=_resp(
            200,
            {
                "userId": "  uuid-abc  ",
                "emails": ["secret-pii@example.com"],
            },
        )
    )
    with caplog.at_level(logging.DEBUG):
        assert await client.get_account_user_id() == "uuid-abc"
    assert "secret-pii@example.com" not in caplog.text

    # get_account_user_id non-dict & missing userId
    client._request = AsyncMock(return_value=["not-a-dict"])
    with pytest.raises(IOError, match="Expected dict"):
        await client.get_account_user_id()

    client._request = AsyncMock(return_value={"userId": ""})
    with pytest.raises(IOError, match="Missing userId"):
        await client.get_account_user_id()

    # Restore real _request for push registration tests
    client = GeneracApiClient(session, auth)

    # register_push_token (200 plain text "OK" — non-JSON body must succeed!)
    session.request = MagicMock(return_value=_resp(200, "OK"))
    await client.register_push_token("uid-1", "fcm-tok", old_device_token="old-tok")
    req_args, req_kwargs = session.request.call_args
    assert req_args == ("POST", f"{API_BASE_V6}/Mobile/pushRegistration")
    assert req_kwargs["json"] == {
        "applicationName": PUSH_APPLICATION_NAME,
        "devicePlatform": PUSH_PLATFORM_FCM,
        "userId": "uid-1",
        "deviceToken": "fcm-tok",
        "oldDeviceToken": "old-tok",
    }

    # _send with expect_json=True handles empty and JSON bodies
    session.request = MagicMock(return_value=_resp(200, ""))
    assert await client._request("POST", "/test", json_body={"a": 1}) is None
    session.request = MagicMock(return_value=_resp(200, '{"ok": true}'))
    assert await client._request("POST", "/test", json_body={"a": 1}) == {"ok": True}

    # unregister_push_token (204 and 404 both treated as success)
    session.request = MagicMock(return_value=_resp(204, ""))
    await client.unregister_push_token("uid-1", "fcm-tok")
    req_args, req_kwargs = session.request.call_args
    assert req_args == ("DELETE", f"{API_BASE_V6}/Mobile/pushRegistration")
    assert req_kwargs["params"] == {
        "applicationName": PUSH_APPLICATION_NAME,
        "userId": "uid-1",
        "devicePlatforms": PUSH_PLATFORM_FCM,
        "deviceToken": "fcm-tok",
    }
    session.request = MagicMock(return_value=_resp(404, ""))
    await client.unregister_push_token("uid-1", "fcm-tok")

    # 401 refresh then success
    session.request = MagicMock(side_effect=[_resp(401), _resp(204)])
    await client.unregister_push_token("uid-1", "fcm-tok")
    auth.force_refresh.assert_awaited_once_with("tok1")

    # Non-2xx error raises SessionExpiredException (and handles text() failure)
    bad_resp = _resp(500)
    bad_resp.__aenter__.return_value.text = AsyncMock(side_effect=RuntimeError("read"))
    session.request = MagicMock(return_value=bad_resp)
    with pytest.raises(SessionExpiredException):
        await client.register_push_token("uid-1", "fcm-tok")

    # Non-GET transport error does not retry
    session.request = MagicMock(side_effect=aiohttp.ClientConnectionError("down"))
    with pytest.raises(IOError, match="POST"):
        await client.register_push_token("uid-1", "fcm-tok")


async def test_setup_unload_push_lifecycle_and_remove_entry_cleanup(
    hass, bypass_get_data
):
    """Push starts in background after setup, cancels/stops on unload, and cleans up on remove."""
    # 1. Push enabled: starts in background and stops cleanly on unload (even while starting).
    started_event = asyncio.Event()
    release_event = asyncio.Event()

    async def _slow_start(self):
        started_event.set()
        await release_event.wait()
        return True

    entry_en = _make_entry(
        "push_enabled_entry", options={CONF_PUSH_NOTIFICATIONS: True}
    )
    entry_en.add_to_hass(hass)
    with (
        patch.object(GeneracPushManager, "async_start", _slow_start),
        patch("custom_components.generac.install_bundled_blueprints"),
    ):
        assert await hass.config_entries.async_setup(entry_en.entry_id) is True
        await started_event.wait()
        coordinator = hass.data[DOMAIN][entry_en.entry_id]
        assert coordinator.push_manager is not None
        assert coordinator.push_start_task is not None
        # Unload cancels the in-flight push_start_task and stops push_manager cleanly.
        assert await hass.config_entries.async_unload(entry_en.entry_id) is True
        assert coordinator.push_start_task is None

    # 2. Push disabled: removes/unregisters stored push state.
    entry = _make_entry("push_disabled_entry", options={CONF_PUSH_NOTIFICATIONS: False})
    entry.add_to_hass(hass)

    with (
        patch(
            "custom_components.generac.async_remove_push_store",
            new_callable=AsyncMock,
        ) as mock_remove_push,
        patch("custom_components.generac.install_bundled_blueprints"),
    ):
        assert await hass.config_entries.async_setup(entry.entry_id) is True
        await hass.async_block_till_done()
        mock_remove_push.assert_awaited_once()
        coordinator = hass.data[DOMAIN][entry.entry_id]
        assert coordinator.push_manager is None
        assert await hass.config_entries.async_unload(entry.entry_id) is True

    # 3. async_remove_entry with valid creds constructs api client for unregistration.
    with patch(
        "custom_components.generac.async_remove_push_store",
        new_callable=AsyncMock,
    ) as mock_remove_push:
        await async_remove_entry(hass, entry)
        assert mock_remove_push.await_args.args[2] is not None

    # 4. async_remove_entry with unreadable PEM still removes push store with api=None.
    bad_entry = _make_entry(
        "push_bad_pem",
        data={
            CONF_USERNAME: "user@example.com",
            CONF_REFRESH_TOKEN: "rt_123",
            CONF_DPOP_PEM: "not-a-pem",
        },
    )
    bad_entry.add_to_hass(hass)
    with patch(
        "custom_components.generac.async_remove_push_store",
        new_callable=AsyncMock,
    ) as mock_remove_push:
        await async_remove_entry(hass, bad_entry)
        assert mock_remove_push.await_args.args[2] is None


async def test_coordinator_poll_invokes_push_watchdog(hass):
    """Coordinator poll runs push_manager.async_ensure_running when startup finished."""
    from custom_components.generac.coordinator import GeneracDataUpdateCoordinator

    entry = _make_entry("push_watchdog_entry")
    entry.add_to_hass(hass)
    api = MagicMock(spec=GeneracApiClient)
    api.async_get_data = AsyncMock(return_value={})
    coordinator = GeneracDataUpdateCoordinator(hass, api, entry)
    coordinator.push_manager = MagicMock()
    coordinator.push_manager.async_ensure_running = AsyncMock(return_value=True)

    await coordinator._async_update_data()
    coordinator.push_manager.async_ensure_running.assert_awaited_once()
