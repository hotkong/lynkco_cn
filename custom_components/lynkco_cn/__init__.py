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
    CONF_IDLE_BACKOFF,
    CONF_IDLE_INTERVAL_MAX,
    CONF_SCAN_INTERVAL,
    CREDENTIAL_LABELS,
    DEFAULT_FAST_INTERVAL,
    DEFAULT_FAST_POLL,
    DEFAULT_GEOCODE_PROVIDER,
    DEFAULT_IDLE_BACKOFF,
    DEFAULT_IDLE_INTERVAL_MAX,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
    TOKEN_FILE_NAME,
)
from .coordinator import LynkCoordinator

_LOGGER = logging.getLogger(__name__)

type LynkConfigEntry = ConfigEntry[LynkCoordinator]

PLATFORMS: list[Platform] = [
    Platform.SENSOR,
    Platform.BINARY_SENSOR,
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
    """把配置条目里的登录态写进状态文件（新装或重新登录时）。

    如果文件里已有**不同**的 refreshToken（用户重新登录过），以条目为准；
    否则保留文件——那里有滚动后的最新 token。
    """
    data = entry.data
    if not data.get("refresh_token"):
        return
    state = lynk_auth.load_state()
    if state.get("refresh_token") == data["refresh_token"]:
        return
    seeded = {key: data[key] for key in _SEED_KEYS if data.get(key)}
    if data.get("token"):
        seeded["jwt"] = data["token"]
    lynk_auth.save_state(seeded)
    _LOGGER.info("lynkco: seeded auth state from config entry %s", entry.entry_id)


async def async_migrate_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """把旧条目（v1）升到 v2，仅改版本号，不改实体。

    配置流程现在是 VERSION=2；没有这个 handler 时，v1 条目会报
    “Migration handler not found”。
    """
    if entry.version < 2:
        hass.config_entries.async_update_entry(entry, version=2)
        _LOGGER.info("lynkco: bumped entry %s to version 2", entry.entry_id)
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
        app_code=entry.data.get(CONF_APP_CODE, ""),
        gric_secret=entry.data.get(CONF_GRIC_SECRET, ""),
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
        # 数据没变化时不真的打接口/拉行程，并把请求间隔逐级拉长（见 coordinator）
        idle_backoff=bool(
            entry.options.get(CONF_IDLE_BACKOFF, DEFAULT_IDLE_BACKOFF)
        ),
        idle_interval_max=int(
            entry.options.get(CONF_IDLE_INTERVAL_MAX, DEFAULT_IDLE_INTERVAL_MAX)
        ),
        # 发动机工作时切到快速周期（默认关）；与空闲退避互斥，见 coordinator
        fast_poll=bool(entry.options.get(CONF_FAST_POLL, DEFAULT_FAST_POLL)),
        fast_interval=int(
            entry.options.get(CONF_FAST_INTERVAL, DEFAULT_FAST_INTERVAL)
        ),
    )
    await coordinator.async_config_entry_first_refresh()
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

    HA 删条目时会连带删除 entry.data（含 4 个签名参数），但**不会**删除集成
    用普通文件 I/O 写出来的东西。这里把 refreshToken/JWT 状态文件和 token
    热加载文件一并删掉，避免「删了集成、凭据还在磁盘上」。
    多条目（未来多车）时只在最后一条被删时清理，避免误删别的条目的状态。
    """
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
