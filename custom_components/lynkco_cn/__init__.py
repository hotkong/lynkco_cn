"""Setup for the Lynk & Co (Geely CN) integration."""

from __future__ import annotations

import logging

import aiohttp

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryNotReady
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from . import auth as lynk_auth
from .const import (
    CONF_AMAP_KEY,
    CONF_APP_CODE,
    CONF_CA_KEY,
    CONF_CA_SECRET,
    CONF_FAST_INTERVAL,
    CONF_FAST_POLL,
    CONF_GEOCODE_PROVIDER,
    CONF_GRIC_SECRET,
    CONF_SCAN_INTERVAL,
    CREDENTIAL_LABELS,
    DEFAULT_FAST_INTERVAL,
    DEFAULT_FAST_POLL,
    DEFAULT_GEOCODE_PROVIDER,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
    TOKEN_FILE_NAME,
)
from .coordinator import LynkCoordinator
from .notifications import async_dismiss_reauth

_LOGGER = logging.getLogger(__name__)

type LynkConfigEntry = ConfigEntry[LynkCoordinator]

PLATFORMS: list[Platform] = [
    Platform.SENSOR,
    Platform.BINARY_SENSOR,
    Platform.BUTTON,
    Platform.DEVICE_TRACKER,
]

# 登录态字段：来自配置流程（手机号+验证码），写进状态文件后由 auth.py 滚动
_SEED_KEYS = (
    "refresh_token",
    "access_token",
    "expire_at",
    "refresh_expire_at",
    "app_device_id",
    "business_device_id",
    "vehicle_identifier",
    "vehicle_series",
)


def _device_id(entry: ConfigEntry) -> str:
    """Business device id (falls back to the app-generated one)."""
    return str(
        entry.data.get("business_device_id") or entry.data.get("device_id") or ""
    )


def _seed_auth_state(entry: ConfigEntry) -> None:
    """把配置条目里的登录态写进状态文件（仅当状态文件还没有登录态时）。

    续期可能换发新的 refreshToken（2026-12-14 实测当前服务端值未变、只顺延到期）
    并写入状态文件，而 config entry 只在配置流程
    （登录/重新配置）时更新，里面仍是登录那一刻的旧 token。因此一旦状态文件
    已有 refreshToken，就必须以它为准——绝不能拿 entry 覆盖滚动后的 token，
    否则续期后重启/重载条目会退回旧 token（2026-12-14 发现并修复）。
    配置流程在创建/更新条目之前已经调用 `save_state()`，所以重新登录时
    状态文件也会先被更新，不需要靠 entry 来覆盖。
    """
    data = entry.data
    if not data.get("refresh_token"):
        return
    state = lynk_auth.load_state()
    if state.get("refresh_token"):
        return
    seeded = {key: data[key] for key in _SEED_KEYS if data.get(key)}
    if data.get("token"):
        seeded["jwt"] = data["token"]
    lynk_auth.save_state(seeded)
    _LOGGER.info("lynkco: seeded auth state from config entry %s", entry.entry_id)


async def async_migrate_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """把旧条目升到当前版本（v3），不改实体。

    - v1 → v2：仅版本号；
    - v2 → v3：仅版本号；`app_code` 现在改为可选兜底，不再删除旧值。

    配置流程现在是 VERSION=3；没有这个 handler 时，旧条目会报
    “Migration handler not found”。
    """
    if entry.version < 2:
        hass.config_entries.async_update_entry(entry, version=2)
        _LOGGER.info("lynkco: bumped entry %s to version 2", entry.entry_id)
    if entry.version < 3:
        hass.config_entries.async_update_entry(entry, version=3)
        _LOGGER.info("lynkco: bumped entry %s to version 3", entry.entry_id)
    return True


async def _async_backfill_plate(
    hass: HomeAssistant, entry: ConfigEntry, coordinator: LynkCoordinator
) -> None:
    """Older entries have no plate: fetch it once, never blocking setup."""
    if coordinator.plate:
        return
    try:
        car = await lynk_auth.favorite_vehicles(
            async_get_clientsession(hass),
            entry.data.get("token", ""),
            _device_id(entry),
        )
    except (aiohttp.ClientError, TimeoutError, ValueError) as err:
        _LOGGER.debug("lynkco: plate lookup failed: %s", err)
        return
    if car and car.get("plate"):
        coordinator.plate = str(car["plate"])


async def async_setup_entry(hass: HomeAssistant, entry: LynkConfigEntry) -> bool:
    # State files live in the HA config dir (not a hard-coded /config).
    lynk_auth.configure_state_path(hass.config.path(lynk_auth.AUTH_FILE_NAME))
    # 签名参数来自配置条目（用户安装时填写）；仓库里不含任何厂商密钥。
    lynk_auth.configure_credentials(
        ca_key=entry.data.get(CONF_CA_KEY, ""),
        ca_secret=entry.data.get(CONF_CA_SECRET, ""),
        gric_secret=entry.data.get(CONF_GRIC_SECRET, ""),
        app_code=entry.data.get(CONF_APP_CODE, ""),
    )
    missing = lynk_auth.missing_credentials()
    if missing:
        labels = "、".join(CREDENTIAL_LABELS.get(name, name) for name in missing)
        raise ConfigEntryNotReady(
            f"缺少签名参数：{labels}。请在集成条目里点「重新配置」补填后重试。"
        )
    _seed_auth_state(entry)

    model_name = str(entry.data.get("model_name") or "")
    # 设备名：优先「领克 + 车型」（来自 favorite-vehicles），否则用条目标题
    device_name = f"领克 {model_name}" if model_name else entry.title
    # 车型代码不再内置兜底：缺失时宁可让条目加载失败（用户重新认证即可补回），
    # 也不能拿别人的车型去签请求——空值会签出 `x-vehicle-series:` 并被网关拒绝。
    vehicle_series = str(entry.data.get("vehicle_series") or "")
    if not vehicle_series:
        raise ConfigEntryNotReady("缺少 vehicle_series（车型代码），请重新添加该集成")

    coordinator = LynkCoordinator(
        hass,
        token=entry.data.get("token", ""),
        device_id=_device_id(entry),
        vehicle_identifier=entry.data.get("vehicle_identifier", ""),
        vehicle_series=vehicle_series,
        scan_interval=int(entry.options.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)),
        token_file=hass.config.path(TOKEN_FILE_NAME),
        geocode_provider=entry.options.get(
            CONF_GEOCODE_PROVIDER, DEFAULT_GEOCODE_PROVIDER
        ),
        amap_key=entry.options.get(CONF_AMAP_KEY, ""),
        device_name=device_name,
        model_name=model_name,
        plate=str(entry.data.get("plate") or ""),
        sign_key=str(entry.data.get(CONF_GRIC_SECRET) or ""),
        # 发动机工作时切到快速周期（默认关），其它情况固定 scan_interval 轮询
        fast_poll=bool(entry.options.get(CONF_FAST_POLL, DEFAULT_FAST_POLL)),
        fast_interval=int(
            entry.options.get(CONF_FAST_INTERVAL, DEFAULT_FAST_INTERVAL)
        ),
        entry=entry,
    )
    await coordinator.async_config_entry_first_refresh()
    # 登录已经恢复（或这次是正常加载）：清掉之前留下的重新授权通知。
    async_dismiss_reauth(hass, entry.entry_id)
    entry.runtime_data = coordinator

    await _async_backfill_plate(hass, entry, coordinator)

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    entry.async_on_unload(entry.add_update_listener(_async_update_options))
    return True


async def _async_update_options(hass: HomeAssistant, entry: ConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: LynkConfigEntry) -> bool:
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """删除集成条目时，清理集成自己写在配置目录里的运行态文件。

    HA 删条目时会连带删除 entry.data（含 3 个签名参数），但**不会**删除集成
    用普通文件 I/O 写出来的东西。这里把 refreshToken/JWT 状态文件和 token
    热加载文件一并删掉，避免「删了集成、凭据还在磁盘上」。
    多条目（未来多车）时只在最后一条被删时清理，避免误删别的条目的状态。
    """
    async_dismiss_reauth(hass, entry.entry_id)
    others = [
        other
        for other in hass.config_entries.async_entries(DOMAIN)
        if other.entry_id != entry.entry_id
    ]
    if others:
        return
    lynk_auth.configure_state_path(hass.config.path(lynk_auth.AUTH_FILE_NAME))
    removed = await hass.async_add_executor_job(
        lynk_auth.remove_runtime_files, hass.config.path(TOKEN_FILE_NAME)
    )
    _LOGGER.info("lynkco: removed runtime files on entry deletion: %s", removed)
