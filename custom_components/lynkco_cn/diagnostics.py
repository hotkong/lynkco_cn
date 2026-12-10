"""Diagnostics support: a redacted snapshot of the entry and coordinator state.

Exposed as *设置 → 设备与服务 → 领克 → 下载诊断信息*. Tokens, VIN, device ids and
the plate are never included — only "set/missing" flags and expiry timestamps —
so the dump can be pasted into an issue without leaking credentials.
"""

from __future__ import annotations

from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant

from . import auth as lynk_auth
from .coordinator import LynkCoordinator

_SENSITIVE_KEYS = (
    "access_token",
    "app_code",
    "app_device_id",
    "business_device_id",
    "ca_key",
    "ca_secret",
    "device_id",
    "gric_secret",
    "jwt",
    "plate",
    "refresh_token",
    "token",
    "vehicle_identifier",
    "vin",
)


def _credential_flags(data: dict[str, Any]) -> dict[str, str]:
    """Replace every credential value with a set/missing flag."""
    return {key: "set" if data.get(key) else "missing" for key in _SENSITIVE_KEYS}


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: ConfigEntry
) -> dict[str, Any]:
    """Return redacted diagnostics for one config entry."""
    coordinator: LynkCoordinator | None = getattr(entry, "runtime_data", None)
    state = lynk_auth.load_state()
    payload = (coordinator.data if coordinator else None) or {}

    return {
        "entry": {
            "title": entry.title,
            "version": entry.version,
            "options": dict(entry.options),
            "credentials": _credential_flags(dict(entry.data)),
        },
        "vehicle": {
            "device_name": coordinator.device_name if coordinator else None,
            "model_name": coordinator.model_name if coordinator else None,
            "plate": "set" if (coordinator and coordinator.plate) else "missing",
        },
        "auth": {
            "state_file": lynk_auth.state_path(),
            "has_refresh_token": bool(state.get("refresh_token")),
            "refresh_expire_at": state.get("refresh_expire_at"),
            "jwt_issued_at": state.get("jwt_iat"),
            "jwt_expires_at": lynk_auth.jwt_exp(state.get("jwt") or ""),
        },
        "coordinator": {
            "last_update_success": coordinator.last_update_success if coordinator else None,
            "last_ok_ts": coordinator.last_ok_ts if coordinator else None,
            "update_interval_seconds": (
                coordinator.update_interval.total_seconds()
                if coordinator and coordinator.update_interval
                else None
            ),
            "payload_sections": sorted(payload),
            # 轮询闸门的观测值：真正发出去的请求 vs 被挡下的轮询
            "poll_interval_seconds": coordinator.poll_interval if coordinator else None,
            "polls": coordinator.polls if coordinator else None,
            "skipped_polls": coordinator.skipped_polls if coordinator else None,
            "unchanged_polls": coordinator.unchanged_polls if coordinator else None,
            "fast_poll_enabled": coordinator.fast_poll_enabled if coordinator else None,
            "fast_poll_active": coordinator.fast_poll_active if coordinator else None,
            "poll_mode": coordinator.poll_mode if coordinator else None,
            "today_km": coordinator.today_km if coordinator else None,
            "today_trip_count": coordinator.today_trip_count if coordinator else None,
            "has_last_trip": bool(coordinator and coordinator.last_trip),
            "address_resolved": bool(coordinator and coordinator.address),
        },
    }
