"""Shared entity base and payload helpers.

All platforms expose the same single device (the car), so the device metadata,
the "dotted path" reader and the coordinator plumbing live here instead of
being copied into every platform module.
"""

from __future__ import annotations

from typing import Any

from homeassistant.helpers.entity import DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, MANUFACTURER
from .coordinator import LynkCoordinator


def dig(data: dict[str, Any] | None, path: str) -> Any:
    """Read a dotted path out of the status payload, never raising."""
    current: Any = data or {}
    for part in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def build_device_info(coordinator: LynkCoordinator) -> DeviceInfo:
    """Device-registry metadata for the (single) vehicle of this entry."""
    info = DeviceInfo(
        identifiers={(DOMAIN, "vehicle")},
        name=coordinator.device_name,
        manufacturer=MANUFACTURER,
    )
    if coordinator.model_name:
        info["model"] = coordinator.model_name
    return info


class LynkEntity(CoordinatorEntity[LynkCoordinator]):
    """Base entity: shared device info + HA naming convention."""

    _attr_has_entity_name = True

    @property
    def device_info(self) -> DeviceInfo:
        return build_device_info(self.coordinator)
