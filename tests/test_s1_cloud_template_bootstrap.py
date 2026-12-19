"""S1 cloud unlock-template bootstrap contracts."""

from __future__ import annotations

import base64
import hashlib
import logging
from unittest.mock import AsyncMock, Mock, patch

import pytest
from bleak.backends.device import BLEDevice
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ServiceValidationError
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.tuya_ble.const import (
    CONF_ACCESS_ID,
    CONF_ACCESS_SECRET,
    CONF_ENDPOINT,
    DOMAIN,
)
from custom_components.tuya_ble.devices import (
    TuyaBLECoordinator,
    TuyaBLEProductInfo,
)
from custom_components.tuya_ble.lock import (
    S1_CLOUD_DEFAULT_ENDPOINT,
    S1_CLOUD_DP70_STATUS_CODE,
    S1_CLOUD_DP71_STATUS_CODE,
    S1_CLOUD_TIMEOUT_SECONDS,
    S1_DP71_MIN_LENGTH,
    S1_DP_UNLOCK_CONFIRM,
    S1_DP_UNLOCK_REQUEST,
    S1_UNLOCK_ERROR_TRANSLATION_KEY,
    TuyaBLES1Lock,
    TuyaBLES1TemplateStore,
    _async_ensure_s1_cloud_templates,
    _fetch_s1_cloud_templates_sync,
)
from custom_components.tuya_ble.tuya_ble import TuyaBLEDevice
from custom_components.tuya_ble.tuya_ble.manager import TuyaBLEDeviceCredentials

SYNTHETIC_DEVICE_ID = "synthetic-s1-device"
SYNTHETIC_ADDRESS = "00:00:00:00:00:01"
SYNTHETIC_TIMESTAMP = 1_700_000_123
SYNTHETIC_DP70 = hashlib.shake_256(b"tuya-ble-test-only:cloud-bootstrap-dp70").digest(
    16
)
SYNTHETIC_DP73_PREFIX = hashlib.shake_256(
    b"tuya-ble-test-only:cloud-bootstrap-dp73-prefix"
).digest(13)
SYNTHETIC_DP71 = (
    SYNTHETIC_DP73_PREFIX
    + SYNTHETIC_TIMESTAMP.to_bytes(4, "big", signed=False)
    + b"\x00\x00"
)
SYNTHETIC_OPTIONS = {
    CONF_ENDPOINT: "https://openapi.tuyaeu.com",
    CONF_ACCESS_ID: "synthetic-access-id",
    CONF_ACCESS_SECRET: "synthetic-access-secret",
}


def _encoded(raw_value: bytes) -> str:
    return base64.b64encode(raw_value).decode("ascii")


class _BackingStore:
    def __init__(self) -> None:
        self.delayed_saves: list[tuple[object, float]] = []

    def async_delay_save(self, data_func, delay: float = 0) -> None:
        self.delayed_saves.append((data_func, delay))


def _make_response(payload: object) -> Mock:
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = payload
    return response


def _make_device() -> TuyaBLEDevice:
    device = TuyaBLEDevice(
        Mock(),
        BLEDevice(
            name="Synthetic S1",
            address=SYNTHETIC_ADDRESS,
            details={},
            rssi=-50,
        ),
    )
    device._device_info = TuyaBLEDeviceCredentials(
        uuid="synthetic-s1-uuid",
        local_key="synthetic-key-01",
        device_id=SYNTHETIC_DEVICE_ID,
        category="jtmspro",
        product_id="xqeob8h6",
        device_name="Synthetic S1",
        product_model="SYNTHETIC",
        product_name="Synthetic S1",
        functions=[],
        status_range=[],
    )
    device._send_datapoints = AsyncMock()
    device._send_datapoints_no_replay = AsyncMock()
    return device


def _add_entry(hass: HomeAssistant) -> MockConfigEntry:
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={"address": SYNTHETIC_ADDRESS},
        options=SYNTHETIC_OPTIONS.copy(),
    )
    entry.add_to_hass(hass)
    return entry


def test_fetch_builds_dp71_from_authenticated_cloud_status() -> None:
    """Cloud status yields the cloud DP70 and timestamped DP71 pair."""
    token_response = _make_response({"result": {"access_token": "synthetic-token"}})
    device_response = _make_response(
        {
            "result": {
                "status": [
                    {
                        "code": S1_CLOUD_DP70_STATUS_CODE,
                        "value": _encoded(SYNTHETIC_DP70),
                    },
                    {
                        "code": S1_CLOUD_DP71_STATUS_CODE,
                        "value": _encoded(SYNTHETIC_DP73_PREFIX),
                    },
                ]
            }
        }
    )
    with (
        patch(
            "requests.get", side_effect=[token_response, device_response]
        ) as request_get,
        patch(
            "custom_components.tuya_ble.lock.time.time",
            return_value=float(SYNTHETIC_TIMESTAMP),
        ),
    ):
        result = _fetch_s1_cloud_templates_sync(SYNTHETIC_OPTIONS, SYNTHETIC_DEVICE_ID)

    assert result == (SYNTHETIC_DP70, SYNTHETIC_DP71)
    assert request_get.call_count == 2
    token_call, device_call = request_get.call_args_list
    assert token_call.args[0] == f"{S1_CLOUD_DEFAULT_ENDPOINT}/v1.0/token"
    assert token_call.kwargs["params"] == {"grant_type": "1"}
    assert token_call.kwargs["timeout"] == S1_CLOUD_TIMEOUT_SECONDS
    assert token_call.kwargs["headers"]["access_token"] == ""
    assert device_call.args[0] == (
        f"{S1_CLOUD_DEFAULT_ENDPOINT}/v1.0/devices/{SYNTHETIC_DEVICE_ID}"
    )
    assert device_call.kwargs["headers"]["access_token"] == "synthetic-token"
    assert len(SYNTHETIC_DP71) >= S1_DP71_MIN_LENGTH


@pytest.mark.parametrize(
    "device_payload",
    (
        {"result": {}},
        {"result": {"status": "synthetic-not-a-list"}},
        {
            "result": {
                "status": [
                    {
                        "code": S1_CLOUD_DP70_STATUS_CODE,
                        "value": _encoded(SYNTHETIC_DP70),
                    }
                ]
            }
        },
        {
            "result": {
                "status": [
                    {
                        "code": S1_CLOUD_DP70_STATUS_CODE,
                        "value": "not-base64!",
                    },
                    {
                        "code": S1_CLOUD_DP71_STATUS_CODE,
                        "value": _encoded(SYNTHETIC_DP73_PREFIX),
                    },
                ]
            }
        },
        {
            "result": {
                "status": [
                    {
                        "code": S1_CLOUD_DP70_STATUS_CODE,
                        "value": _encoded(b""),
                    },
                    {
                        "code": S1_CLOUD_DP71_STATUS_CODE,
                        "value": _encoded(SYNTHETIC_DP73_PREFIX),
                    },
                ]
            }
        },
        {
            "result": {
                "status": [
                    {
                        "code": S1_CLOUD_DP70_STATUS_CODE,
                        "value": _encoded(SYNTHETIC_DP70),
                    },
                    {
                        "code": S1_CLOUD_DP71_STATUS_CODE,
                        "value": _encoded(SYNTHETIC_DP73_PREFIX[:-1]),
                    },
                ]
            }
        },
    ),
)
def test_fetch_rejects_missing_or_invalid_cloud_status(device_payload: object) -> None:
    """Incomplete or malformed cloud material never yields templates."""
    token_response = _make_response({"result": {"access_token": "synthetic-token"}})
    device_response = _make_response(device_payload)
    with patch("requests.get", side_effect=[token_response, device_response]):
        assert (
            _fetch_s1_cloud_templates_sync(SYNTHETIC_OPTIONS, SYNTHETIC_DEVICE_ID)
            is None
        )


def test_fetch_requires_cloud_credentials_without_requesting() -> None:
    """Missing cloud credentials fail closed before any network request."""
    with patch("requests.get") as request_get:
        assert _fetch_s1_cloud_templates_sync({}, SYNTHETIC_DEVICE_ID) is None
    request_get.assert_not_called()


def test_seed_templates_persists_only_valid_scoped_pairs(hass: HomeAssistant) -> None:
    """Cloud seeding uses the same private atomic store contract as capture."""
    backing_store = _BackingStore()
    template_store = TuyaBLES1TemplateStore(hass, backing_store, {})

    assert template_store.seed_templates(
        SYNTHETIC_DEVICE_ID, SYNTHETIC_DP70, SYNTHETIC_DP71
    )
    assert len(backing_store.delayed_saves) == 1
    data_func, delay = backing_store.delayed_saves[0]
    assert delay == 0
    assert data_func() == {
        SYNTHETIC_DEVICE_ID: {
            "category": "jtmspro",
            "product_id": "xqeob8h6",
            "format_version": 1,
            "dp70_b64": _encoded(SYNTHETIC_DP70),
            "dp71_b64": _encoded(SYNTHETIC_DP71),
        }
    }
    assert template_store.templates_for(SYNTHETIC_DEVICE_ID) == (
        SYNTHETIC_DP70,
        SYNTHETIC_DP71,
    )

    assert template_store.seed_templates(
        SYNTHETIC_DEVICE_ID, SYNTHETIC_DP70, SYNTHETIC_DP71
    )
    assert len(backing_store.delayed_saves) == 1
    assert template_store.seed_templates("", SYNTHETIC_DP70, SYNTHETIC_DP71) is False
    assert (
        template_store.seed_templates(SYNTHETIC_DEVICE_ID, b"", SYNTHETIC_DP71) is False
    )
    assert (
        template_store.seed_templates(
            SYNTHETIC_DEVICE_ID, SYNTHETIC_DP70, SYNTHETIC_DP71[:-1]
        )
        is False
    )
    assert (
        template_store.seed_templates(SYNTHETIC_DEVICE_ID, "not-bytes", SYNTHETIC_DP71)
        is False
    )


def test_seed_templates_rejects_conflicting_stored_metadata(
    hass: HomeAssistant,
) -> None:
    """A conflicting product record cannot be overwritten by cloud seeding."""
    conflicting = {
        SYNTHETIC_DEVICE_ID: {
            "category": "jtmspro",
            "product_id": "synthetic-conflicting-product",
        }
    }
    backing_store = _BackingStore()
    template_store = TuyaBLES1TemplateStore(hass, backing_store, conflicting)

    assert (
        template_store.seed_templates(
            SYNTHETIC_DEVICE_ID, SYNTHETIC_DP70, SYNTHETIC_DP71
        )
        is False
    )
    assert backing_store.delayed_saves == []
    assert template_store.templates_for(SYNTHETIC_DEVICE_ID) is None


async def test_ensure_resolves_entry_options_and_seeds_once(
    hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    """The owning config entry supplies cloud access without logging secrets."""
    _add_entry(hass)
    device = _make_device()
    backing_store = _BackingStore()
    template_store = TuyaBLES1TemplateStore(hass, backing_store, {})
    caplog.set_level(logging.DEBUG)
    with patch(
        "custom_components.tuya_ble.lock._fetch_s1_cloud_templates_sync",
        return_value=(SYNTHETIC_DP70, SYNTHETIC_DP71),
    ) as fetch:
        assert (
            await _async_ensure_s1_cloud_templates(hass, device, template_store) is True
        )
        assert (
            await _async_ensure_s1_cloud_templates(hass, device, template_store) is True
        )

    fetch.assert_called_once()
    options, device_id = fetch.call_args.args
    assert device_id == SYNTHETIC_DEVICE_ID
    assert options[CONF_ACCESS_ID] == "synthetic-access-id"
    assert options[CONF_ACCESS_SECRET] == "synthetic-access-secret"
    assert options[CONF_ENDPOINT] == "https://openapi.tuyaeu.com"
    assert template_store.templates_for(SYNTHETIC_DEVICE_ID) == (
        SYNTHETIC_DP70,
        SYNTHETIC_DP71,
    )
    for private in (
        "synthetic-access-id",
        "synthetic-access-secret",
        SYNTHETIC_DEVICE_ID,
        _encoded(SYNTHETIC_DP70),
    ):
        assert private not in caplog.text


async def test_unlock_bootstraps_missing_templates_before_local_write(
    hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    """A missing pair is fetched before the existing local S1 DP70/DP71 write."""
    _add_entry(hass)
    device = _make_device()
    coordinator = TuyaBLECoordinator(hass, device)
    backing_store = _BackingStore()
    template_store = TuyaBLES1TemplateStore(hass, backing_store, {})
    entity = TuyaBLES1Lock(
        hass,
        coordinator,
        device,
        TuyaBLEProductInfo("S1-TY-BLE-PRO", lock=1),
        template_store,
    )
    entity.async_write_ha_state = Mock()
    caplog.set_level(logging.DEBUG)

    async def ensure_synthetic_session() -> None:
        if device.current_session_epoch is None:
            client = Mock(is_connected=True)
            token = device._claim_connection_session(client)
            device._is_paired = True
            device._notifications_active = True
            device._connected_notified_token = token

    device._ensure_connected = AsyncMock(side_effect=ensure_synthetic_session)
    with (
        patch(
            "custom_components.tuya_ble.lock._fetch_s1_cloud_templates_sync",
            return_value=(SYNTHETIC_DP70, SYNTHETIC_DP71),
        ) as fetch,
        patch("custom_components.tuya_ble.lock.asyncio.sleep", AsyncMock()),
        patch(
            "custom_components.tuya_ble.lock.time.time",
            return_value=float(SYNTHETIC_TIMESTAMP),
        ),
    ):
        await entity.async_unlock()

    fetch.assert_called_once()
    assert device._send_datapoints_no_replay.await_args_list == [
        (([S1_DP_UNLOCK_REQUEST],), {}),
        (([S1_DP_UNLOCK_CONFIRM],), {}),
    ]
    assert entity.is_unlocking is False
    assert backing_store.delayed_saves
    for private in (
        "synthetic-access-secret",
        SYNTHETIC_DEVICE_ID,
        _encoded(SYNTHETIC_DP70),
    ):
        assert private not in caplog.text


async def test_unlock_still_fails_closed_when_cloud_bootstrap_fails(
    hass: HomeAssistant,
) -> None:
    """Unavailable cloud data never falls back to guessed templates."""
    _add_entry(hass)
    device = _make_device()
    coordinator = TuyaBLECoordinator(hass, device)
    backing_store = _BackingStore()
    template_store = TuyaBLES1TemplateStore(hass, backing_store, {})
    entity = TuyaBLES1Lock(
        hass,
        coordinator,
        device,
        TuyaBLEProductInfo("S1-TY-BLE-PRO", lock=1),
        template_store,
    )
    entity.async_write_ha_state = Mock()

    async def ensure_synthetic_session() -> None:
        if device.current_session_epoch is None:
            client = Mock(is_connected=True)
            token = device._claim_connection_session(client)
            device._is_paired = True
            device._notifications_active = True
            device._connected_notified_token = token

    device._ensure_connected = AsyncMock(side_effect=ensure_synthetic_session)
    with patch(
        "custom_components.tuya_ble.lock._fetch_s1_cloud_templates_sync",
        return_value=None,
    ):
        with pytest.raises(ServiceValidationError) as raised:
            await entity.async_unlock()
    device._send_datapoints_no_replay.assert_not_awaited()
    assert raised.value.translation_domain == "tuya_ble"
    assert raised.value.translation_key == S1_UNLOCK_ERROR_TRANSLATION_KEY
    assert backing_store.delayed_saves == []
    assert entity.is_unlocking is False
