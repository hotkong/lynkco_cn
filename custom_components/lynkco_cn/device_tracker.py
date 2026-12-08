"""GPS tracker built from `basic.position`, with the address from the coordinator.

The tracker is the device's **main entity** (`_attr_name = None`), which is what
makes HA render it above the divider on the device page (see docs 05 §5.7).
"""

from __future__ import annotations

from typing import Any

from homeassistant.components.device_tracker import SourceType, TrackerEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .coordinator import LynkCoordinator
from .entity import LynkEntity


async def async_setup_entry(
    hass: HomeAssistant, entry: ConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    coordinator: LynkCoordinator = entry.runtime_data
    async_add_entities([LynkTracker(coordinator)])


class LynkTracker(LynkEntity, TrackerEntity):
    """One GPS tracker for the car; HA derives home/not_home from zones."""

    _attr_name = None
    _attr_icon = "mdi:car"
    # TrackerEntity defaults to DIAGNOSTIC; keep it a first-class entity.
    _attr_entity_category = None

    def __init__(self, coordinator: LynkCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = "vehicle_tracker"

    @property
    def _pos(self) -> dict[str, Any]:
        return ((self.coordinator.data or {}).get("basic") or {}).get("position") or {}

    @property
    def latitude(self) -> float | None:
        try:
            return float(self._pos.get("latitude"))
        except (TypeError, ValueError):
            return None

    @property
    def longitude(self) -> float | None:
        try:
            return float(self._pos.get("longitude"))
        except (TypeError, ValueError):
            return None

    @property
    def source_type(self) -> SourceType:
        return SourceType.GPS

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        pos = self._pos
        attrs: dict[str, Any] = {
            "park_time": (self.coordinator.data or {}).get("basic", {}).get("parkTime"),
            "can_be_trusted": pos.get("posCanBeTrusted"),
        }
        if self.coordinator.address:
            attrs["address"] = self.coordinator.address
        return attrs
