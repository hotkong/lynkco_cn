"""Binary sensors: doors, windows, locks, engine bay and tyre warnings.

Table-driven (`const.BINARY_SENSORS`); the lock polarity rule lives in `is_on`.
"""

from __future__ import annotations

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import (
    BINARY_SENSORS,
    INVERTED_SIGNALS,
    LOCKED_WHEN_ZERO,
    SENTINEL_FFFF,
    BinarySensorSpec,
)
from .coordinator import LynkCoordinator
from .entity import LynkEntity, dig


async def async_setup_entry(
    hass: HomeAssistant, entry: ConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    coordinator: LynkCoordinator = entry.runtime_data
    async_add_entities(
        LynkBinarySensor(coordinator, key, spec)
        for key, spec in BINARY_SENSORS.items()
    )


class LynkBinarySensor(LynkEntity, BinarySensorEntity):
    """Raw payload value interpreted as a binary state."""

    def __init__(
        self, coordinator: LynkCoordinator, key: str, spec: BinarySensorSpec
    ) -> None:
        super().__init__(coordinator)
        self._key = key
        self._path = spec.path
        self._is_lock = spec.device_class == "lock"
        self._attr_unique_id = f"vehicle_bin_{key}"
        self._attr_name = spec.name
        if spec.device_class:
            self._attr_device_class = BinarySensorDeviceClass(spec.device_class)
        if spec.icon:
            self._attr_icon = spec.icon

    @property
    def is_on(self) -> bool | None:
        value = dig(self.coordinator.data, self._path)
        if value is None:
            return None
        number: float | None
        try:
            number = float(value)
        except (TypeError, ValueError):
            number = None
        if number == SENTINEL_FFFF:      # 0xFFFF = 车辆休眠时的“无效”值
            return None
        active = number != 0 if number is not None else str(value).lower() in ("true", "1", "on")

        if self._is_lock:
            # HA 对 lock 二进制传感器的约定：on = 已解锁，off = 已锁定。
            # 四门/中控 1 = 已锁；后备箱锁相反（0 = 已锁），见 LOCKED_WHEN_ZERO。
            locked = (not active) if self._key in LOCKED_WHEN_ZERO else active
            return not locked

        # 少数字段的编码与直觉相反（0 = 触发），见 INVERTED_SIGNALS。
        if self._key in INVERTED_SIGNALS:
            return not active

        return active
