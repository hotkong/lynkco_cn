"""Sensors for the Lynk & Co integration.

Most sensors are table-driven (`const.SENSORS`); the classes below it only
exist because they need custom conversion (timestamps, trip maths, JSON attrs).
Everything shares `LynkEntity`, which owns the device metadata.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorStateClass,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory, UnitOfDensity
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import SENSORS, SENTINEL_FFFF, SensorSpec
from .coordinator import LynkCoordinator
from .entity import LynkEntity, dig

# `basic.engineStatus` 实测 0 = 运行、1 = 已熄火（见 const.INVERTED_SIGNALS）
_ENGINE_STATE = {"0": "运行中", "1": "已熄火"}


def _vehicle_active(coordinator: LynkCoordinator) -> bool:
    """True while the car is driving or its engine/ignition is on.

    停车时间/停车时长只在“车已停下”时有意义：行驶中接口的 `parkTime` 会变成
    本次出发时刻，直接显示会得到“已停车 N 分钟”却在以 100 km/h 行驶的荒谬值。
    车辆休眠时 `speed` 会返回 0xFFFF（无效值），必须当成 0 处理。
    """
    engine = dig(coordinator.data, "basic.engineStatus")
    if engine is not None and str(engine).strip() == "0":
        return True
    try:
        speed = float(dig(coordinator.data, "basic.speed"))
    except (TypeError, ValueError):
        return False
    if speed == SENTINEL_FFFF:
        return False
    return speed > 0


async def async_setup_entry(
    hass: HomeAssistant, entry: ConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    coordinator: LynkCoordinator = entry.runtime_data
    entities: list[SensorEntity] = [
        LynkSensor(coordinator, key, spec) for key, spec in SENSORS.items()
    ]
    entities.extend(
        (
            LynkEngineStatusSensor(coordinator),
            LynkLocationSensor(coordinator),
            LynkParkTimeSensor(coordinator),
            LynkParkDurationSensor(coordinator),
            LynkTodayDistanceSensor(coordinator),
            LynkLastTripSensor(coordinator),
            LynkUpdatedSensor(coordinator),
            LynkPollModeSensor(coordinator),
            LynkPlateSensor(coordinator),
            LynkInteriorPM25Sensor(coordinator),
            LynkRawStatusSensor(coordinator),
        )
    )
    async_add_entities(entities)


class LynkSensor(LynkEntity, SensorEntity):
    """Numeric value straight out of the status payload."""

    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: LynkCoordinator, key: str, spec: SensorSpec) -> None:
        super().__init__(coordinator)
        self._spec = spec
        self._attr_unique_id = f"vehicle_{key}"
        self._attr_name = spec.name
        self._attr_native_unit_of_measurement = spec.unit
        self._attr_device_class = spec.device_class
        if spec.icon:
            self._attr_icon = spec.icon
        if spec.diagnostic:
            self._attr_entity_category = EntityCategory.DIAGNOSTIC

    @property
    def native_value(self) -> Any:
        value = dig(self.coordinator.data, self._spec.path)
        if value is None:
            return None
        try:
            num = float(value)
        except (TypeError, ValueError):
            return value
        if num == SENTINEL_FFFF:      # 0xFFFF = 车辆休眠时的“无效”值
            return None
        if self._spec.scale != 1.0:   # 接口单位 ≠ HA 单位（小计里程是 0.1 km）
            return round(num * self._spec.scale, 1)
        if self._spec.device_class is None and self._spec.unit is None:
            return int(num)
        return num


class LynkEngineStatusSensor(LynkEntity, SensorEntity):
    """Engine state as text: `basic.engineStatus` 0 = 运行中, 1 = 已熄火.

    原始码与直觉相反（0 = 运行），所以这里不暴露数字，免得用户/自动化再做一次
    心算就搞反；原始值放进属性便于排障。
    """

    _attr_name = "车况·发动机"
    _attr_icon = "mdi:engine"

    def __init__(self, coordinator: LynkCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = "vehicle_engine_status"

    @property
    def native_value(self) -> str | None:
        raw = dig(self.coordinator.data, "basic.engineStatus")
        if raw is None:
            return None
        return _ENGINE_STATE.get(str(raw).strip())

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {
            "raw": dig(self.coordinator.data, "basic.engineStatus"),
            "polarity": "0=运行中 / 1=已熄火",
        }


class LynkLocationSensor(LynkEntity, SensorEntity):
    """State = reverse-geocoded address, falling back to "lat, lon".

    Mirrors `huawei_find`'s `sensor.*_last_location`: the map uses the
    device_tracker, this entity is the text version.
    """

    _attr_name = "位置·地址"
    _attr_icon = "mdi:map-marker"

    def __init__(self, coordinator: LynkCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = "vehicle_location"

    @property
    def _pos(self) -> dict[str, Any]:
        return ((self.coordinator.data or {}).get("basic") or {}).get("position") or {}

    @property
    def native_value(self) -> str | None:
        if self.coordinator.address:
            return self.coordinator.address[:250]
        pos = self._pos
        lat, lon = pos.get("latitude"), pos.get("longitude")
        if lat is None or lon is None:
            return None
        return f"{lat}, {lon}"

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        pos = self._pos
        return {
            "latitude": pos.get("latitude"),
            "longitude": pos.get("longitude"),
            "can_be_trusted": pos.get("posCanBeTrusted"),
        }


class LynkParkTimeSensor(LynkEntity, SensorEntity):
    """When the car parked: epoch milliseconds → timestamp entity."""

    _attr_name = "位置·停车时间"
    _attr_icon = "mdi:parking"
    _attr_device_class = SensorDeviceClass.TIMESTAMP

    def __init__(self, coordinator: LynkCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = "vehicle_park_time"

    @property
    def native_value(self) -> datetime | None:
        if _vehicle_active(self.coordinator):
            # 行驶中 parkTime 会变成出发时刻，显示成“停在何时”是错的
            return None
        raw = dig(self.coordinator.data, "basic.parkTime")
        try:
            ts = float(raw)
        except (TypeError, ValueError):
            return None
        if ts > 1e12:
            ts /= 1000
        return datetime.fromtimestamp(ts, tz=timezone.utc)


class LynkParkDurationSensor(LynkEntity, SensorEntity):
    """How long the car has been parked (hours), computed from `parkTime`.

    `停车时间` answers "when", this one answers "for how long" — the same pair
    the App shows under 基础信息.

    Unit is **hours with one decimal** (2026-12-12, was minutes): observed park
    durations run 0–803 min (13.4 h), and `212.00 min` reads far worse than
    `3.5 h`. 0.1 h = 6 min granularity; short stops still show e.g. `0.4 h`.
    """

    _attr_name = "位置·停车时长"
    _attr_icon = "mdi:timer-sand"
    _attr_device_class = SensorDeviceClass.DURATION
    _attr_native_unit_of_measurement = "h"
    _attr_suggested_display_precision = 1
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: LynkCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = "vehicle_park_duration"

    @property
    def native_value(self) -> float | None:
        if _vehicle_active(self.coordinator):
            return None
        raw = dig(self.coordinator.data, "basic.parkTime")
        try:
            ts = float(raw)
        except (TypeError, ValueError):
            return None
        if ts <= 0:          # 没有停车记录（例如刚启动/行驶中）
            return None
        if ts > 1e12:        # 毫秒 → 秒
            ts /= 1000
        return max(round((time.time() - ts) / 3600, 1), 0.0)


class LynkTodayDistanceSensor(LynkEntity, SensorEntity):
    """Today's distance: sum of `traveledDistance` over today's trips.

    Comes from `/ms-vehicle-trail/.../trip/listForPage` — a second request,
    refreshed on the coordinator's own 15-minute schedule.
    """

    _attr_name = "里程·今日里程"
    _attr_icon = "mdi:map-marker-path"
    _attr_device_class = SensorDeviceClass.DISTANCE
    _attr_native_unit_of_measurement = "km"
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: LynkCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = "vehicle_today_distance"

    @property
    def native_value(self) -> float | None:
        return self.coordinator.today_km

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"today_trip_count": self.coordinator.today_trip_count}


class LynkLastTripSensor(LynkEntity, SensorEntity):
    """Distance of the last completed trip; times/speed/consumption in attributes.

    Named 「里程·上次行程」 to pair with 「里程·本次行程」 (`tripMeter2`, which is
    live and resets on every ignition): this one comes from the trip-record API
    and only changes when a trip *ends*. entity_id/unique_id unchanged.
    """

    _attr_name = "里程·上次行程"
    _attr_icon = "mdi:routes"
    _attr_device_class = SensorDeviceClass.DISTANCE
    _attr_native_unit_of_measurement = "km"
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: LynkCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = "vehicle_last_trip"

    @property
    def native_value(self) -> float | None:
        dist = (self.coordinator.last_trip or {}).get("traveledDistance")
        try:
            return float(dist) if dist is not None else None
        except (TypeError, ValueError):
            return None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        trip = self.coordinator.last_trip or {}

        def _ts(ms: Any) -> datetime | None:
            try:
                return datetime.fromtimestamp(float(ms) / 1000, tz=timezone.utc)
            except (TypeError, ValueError):
                return None

        return {
            "trip_id": trip.get("tripId"),
            "start_time": _ts(trip.get("startTime")),
            "end_time": _ts(trip.get("endTime")),
            "avg_speed_kmh": trip.get("avgSpeed"),
            "fuel_consumption_l": trip.get("fuelConsumption"),
            "start_odometer_km": trip.get("startOdometer"),
            "end_odometer_km": trip.get("endOdometer"),
        }


class LynkUpdatedSensor(LynkEntity, SensorEntity):
    """Vehicle data timestamp: the API's `updateTime`, i.e. what the App shows.

    **Not** the HA polling time — it stays put while the car is parked, which is
    correct. Liveness is visible from the entities going `unavailable` when the
    coordinator fails, so no extra "last poll" entity is needed.
    """

    _attr_name = "数据更新"
    _attr_icon = "mdi:clock-check-outline"
    _attr_device_class = SensorDeviceClass.TIMESTAMP
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: LynkCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = "vehicle_updated"

    @property
    def native_value(self) -> datetime | None:
        raw = dig(self.coordinator.data, "updateTime")
        try:
            ts = float(raw)
        except (TypeError, ValueError):
            return None
        if ts > 1e12:        # 毫秒 → 秒
            ts /= 1000
        return datetime.fromtimestamp(ts, tz=timezone.utc)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """当前轮询间隔（秒）与模式（普通/快速）。

        属性名用中文（HA 的属性名不经过翻译文件，写英文就直接显示英文，
        见 docs 05 §5.14）；只在间隔变化（发动机启停）时才变。
        累计请求数属于流水，放在「下载诊断信息」里，不进实体属性。
        """
        return {
            "轮询间隔（秒）": self.coordinator.poll_interval,
            "轮询模式": self.coordinator.poll_mode,
        }


class LynkPollModeSensor(LynkEntity, SensorEntity):
    """轮询模式（普通 / 快速），诊断用，**默认禁用**。

    只给想观察节拍的人用：默认禁用（`entity_registry_enabled_default = False`），
    在实体注册表里手动启用后才有状态；“数据更新”的属性里本来就有一份同样的值，
    做成实体只是为了能进历史库、能上卡片、能做自动化触发。
    """

    _attr_name = "轮询模式"
    _attr_icon = "mdi:timer-sync-outline"
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_entity_registry_enabled_default = False
    _attr_device_class = SensorDeviceClass.ENUM
    _attr_options = ["普通轮询", "快速轮询", "仅手动刷新"]

    def __init__(self, coordinator: LynkCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = "vehicle_poll_mode"

    @property
    def native_value(self) -> str:
        return self.coordinator.poll_mode

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"轮询间隔（秒）": self.coordinator.poll_interval}


class LynkPlateSensor(LynkEntity, SensorEntity):
    """Licence plate, filled from favorite-vehicles during the config flow.

    Disabled by default: it is diagnostic-only (the plate is already in the
    device name) and HA conventions say pure-observability entities should not
    pollute every install (公共规范 §7). ``enabled_default`` applies to the
    **first registration only** — an already-enabled registry entry stays
    enabled until it is disabled by hand (same boundary as 原始状态, 05 §5.17).
    """

    _attr_name = "车牌"
    _attr_icon = "mdi:car"
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_entity_registry_enabled_default = False

    def __init__(self, coordinator: LynkCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = "vehicle_plate"

    @property
    def native_value(self) -> str | None:
        return self.coordinator.plate or None


class LynkInteriorPM25Sensor(LynkEntity, SensorEntity):
    """Cabin PM2.5; `-1` means "sensor not present", not a reading.

    The field exists in every status payload even on cars without the hardware,
    where it is `-1`. Map negative values (and the generic 0xFFFF sentinel) to
    unknown. Disabled by default: users whose car reports a value can enable it,
    while unsupported cars would only ever show unknown.
    """

    _attr_name = "车况·车内 PM2.5"
    _attr_icon = "mdi:air-filter"
    _attr_device_class = SensorDeviceClass.PM25
    _attr_native_unit_of_measurement = UnitOfDensity.MICROGRAMS_PER_CUBIC_METER
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_entity_registry_enabled_default = False

    def __init__(self, coordinator: LynkCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = "vehicle_interior_pm25"

    @property
    def native_value(self) -> float | None:
        raw = dig(self.coordinator.data, "pollutionStatus.interiorPM25")
        if raw is None:
            return None
        try:
            value = float(raw)
        except (TypeError, ValueError):
            return None
        if value < 0 or value == SENTINEL_FFFF:
            return None
        return value


class LynkRawStatusSensor(LynkEntity, SensorEntity):
    """The whole vehicle-status payload, untouched, for diagnostics only.

    No field is picked, renamed or converted: ``raw`` is the API ``data`` object
    verbatim (9 sections, 57 leaves, ~1.7 KB at 2026-12-12). It has to live in
    an attribute because HA rejects any state longer than 255 characters
    (``homeassistant.core.MAX_LENGTH_STATE_STATE``), so the state is just the
    payload's own ``updateTime`` — also untouched, no reformatting.

    Disabled by default: it is a big JSON blob, not something to pollute the
    device page with. Enable it from the entity registry when debugging.
    """

    _attr_name = "原始状态"
    _attr_icon = "mdi:code-json"
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_entity_registry_enabled_default = False

    def __init__(self, coordinator: LynkCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = "vehicle_raw_status"

    @property
    def native_value(self) -> str | None:
        # 只能是短标量：整份 JSON 超过 HA 的 255 字符状态上限
        data = self.coordinator.data or {}
        value = data.get("updateTime")
        return None if value is None else str(value)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        # 原样透出接口 data：不挑字段、不改名、不换算
        return {"raw": self.coordinator.data}
