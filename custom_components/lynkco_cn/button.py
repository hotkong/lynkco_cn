"""Button：按一下立刻拉一次车况，不等下一个轮询周期。

写法参考 `huawei_find` 的刷新按钮：`async_press()` 里把刷新丢进后台任务，
前端点完立刻返回，不用等那一个 HTTP 请求跑完。

它不是「多功能遥控」——本集成仍然只读，这个按钮只触发一次 `status/latest`。
"""

from __future__ import annotations

from homeassistant.components.button import ButtonEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .coordinator import LynkCoordinator
from .entity import LynkEntity


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coordinator: LynkCoordinator = entry.runtime_data
    async_add_entities([LynkRefreshButton(coordinator)])


class LynkRefreshButton(LynkEntity, ButtonEntity):
    """按一下 = 立刻请求一次车况（绕过轮询周期）。"""

    _attr_name = "刷新车况"
    _attr_icon = "mdi:car-sync"
    _attr_should_poll = False

    def __init__(self, coordinator: LynkCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = "vehicle_refresh"

    @property
    def available(self) -> bool:
        """接口失败时也让按钮可用——它正是用来手动重试的。"""
        return True

    async def async_press(self) -> None:
        """后台刷新一次；失败不影响按钮状态（协调器自己会记日志/置 unavailable）。"""
        self.hass.async_create_task(
            self.coordinator.async_refresh(),
            name=f"{self.coordinator.name} manual refresh",
        )
