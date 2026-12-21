"""Coordinator: poll the signed vehicle-status endpoint and renew the JWT in-place."""

from __future__ import annotations

import json
import logging
import os
import time
from datetime import timedelta
from typing import Any

import aiohttp
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from . import auth as lynk_auth
from .const import (
    DOMAIN,
    FAST_EXIT_POLLS,
    HOST,
    MIN_FAST_INTERVAL,
    MIN_SCAN_INTERVAL,
    SENTINEL_FFFF,
    STATUS_PATH,
    build_headers,
)
from .geocode import async_reverse_geocode
from .notifications import async_notify_reauth

_LOGGER = logging.getLogger(__name__)

# errors that mean "the JWT is no longer good" -> renew once and retry
_JWT_ERRORS = {"00A12", "00A06", "00A02"}

# 行程记录另算一次请求，别跟着 5 分钟的轮询走（避免请求量翻倍）
_TRIP_INTERVAL = 15 * 60
# 一次拉 7 天：既够算「今日里程」，也能取到「最近一次行程」（今天没开车时仍有值）
_TRIP_WINDOW_DAYS = 7


def clamp_interval(value: int, *, low: int, high: int | None = None) -> int:
    """把配置里的秒数夹到安全范围（低值防手改配置把接口打爆）。"""
    value = max(int(value), low)
    return min(value, high) if high is not None else value


class LynkCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Fetch /status/latest with a freshly computed signature every poll."""

    def __init__(
        self,
        hass: HomeAssistant,
        token: str,
        device_id: str,
        vehicle_identifier: str,
        vehicle_series: str,
        scan_interval: int,
        token_file: str,
        geocode_provider: str = "auto",
        amap_key: str = "",
        device_name: str = "领克",
        model_name: str = "",
        plate: str = "",
        sign_key: str = "",
        fast_poll: bool = False,
        fast_interval: int = 60,
        entry: ConfigEntry | None = None,
    ) -> None:
        # 0 = 只手动刷新：「不做轮询」在 HA 里的正确表达是 update_interval=None
        # （调度器直接不排下一次），而不是给一个很小的秒数。
        base = int(scan_interval)
        base = 0 if base <= 0 else clamp_interval(base, low=MIN_SCAN_INTERVAL)
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=timedelta(seconds=base) if base else None,
            config_entry=entry,
        )
        self._session = async_get_clientsession(hass)
        self._token = token
        self._device_id = device_id
        self._vehicle_identifier = vehicle_identifier
        self._vehicle_series = vehicle_series
        self._token_file = token_file
        self._token_mtime: float = 0.0
        self._geocode_provider = geocode_provider
        self._amap_key = amap_key
        # 逆地理编码结果（给「位置地址」传感器用）
        self.address: str | None = None
        self.last_ok_ts: float = 0.0
        # 行程记录（15 分钟一取）——失败不影响主轮询
        self.today_km: float | None = None
        self.today_trip_count: int | None = None
        self.last_trip: dict[str, Any] | None = None
        self._trip_ts: float = 0.0
        self._trips: list[dict[str, Any]] | None = None
        self._trips_dirty = True
        # 上一轮是否在行车：行车中和「刚停下那一次」都要重拉行程
        self._was_moving = False
        self._address_key: tuple[float, float] | None = None
        self._address_ts: float = 0.0
        self.device_name = device_name
        self.model_name = model_name
        self.plate = plate
        # 固定轮询（见 _apply_interval）：普通周期；0 表示只手动刷新。
        # 非 0 时夹到安全区间：选项表单有校验，但条目的 options 可能被手改/来自旧版本
        self._base_interval = base
        # 上一次见到的 `updateTime` 原值（字符串化后比较，类型漂移也不会误判）。
        # 只用来判断行程记录要不要重拉，不再用于跳过主请求。
        self._last_update_key: str | None = None
        self._current_interval = self._base_interval
        # HA 的唤醒间隔（= 当前间隔）；模式切换时一起改，靠 _async_refresh 的
        # finally -> _schedule_refresh() 立即生效，无需私有 API。
        self._wake_interval = self._base_interval
        self._polls = 0
        # 发动机快速轮询：周期 clamp 到 <= 普通周期（见 const 里的说明）
        self._fast_enabled = bool(fast_poll)
        self._fast_interval = (
            clamp_interval(fast_interval, low=MIN_FAST_INTERVAL, high=self._base_interval)
            if self._base_interval
            else 0
        )
        self._fast_active = False
        self._fast_off_polls = 0
        # 用户填写的签名密钥（来自 config entry，不在仓库里）
        self._sign_key = sign_key
        # 续期状态（refreshToken / 会话 token / JWT）——存在 /config/lynkco_auth.json
        self._auth_state = lynk_auth.load_state()
        jwt = self._auth_state.get("jwt") or ""
        if jwt and lynk_auth.jwt_exp(jwt) > time.time() + 300:
            self._token = jwt

    # ------------------------------------------------------------------ 凭证
    def _refresh_credentials(self) -> None:
        """Pick up a rotated JWT from the token file without a reload.

        The file is written by tools/re/lynk_auth.py, tools/re/lynk_token_pull.py
        --push, or the integration itself; keeping it external means the 7-day
        token can be replaced over SSH instead of via the config flow.
        """
        try:
            stat = os.stat(self._token_file)
        except OSError:
            return
        if stat.st_mtime <= self._token_mtime:
            return
        try:
            with open(self._token_file, encoding="utf-8") as fh:
                data = json.load(fh)
            token = (data.get("token") or "").strip()
            if not token:
                return
            self._token = token
            self._device_id = data.get("device_id", self._device_id) or self._device_id
            self._vehicle_identifier = (
                data.get("vehicle_identifier", self._vehicle_identifier) or self._vehicle_identifier
            )
            self._vehicle_series = data.get("vehicle_series", self._vehicle_series) or self._vehicle_series
            self._token_mtime = stat.st_mtime
            _LOGGER.info("lynkco: rotated credentials from %s", self._token_file)
        except (OSError, ValueError) as err:
            _LOGGER.warning("lynkco: cannot read %s: %s", self._token_file, err)

    async def _async_renew(self, force: bool = False) -> bool:
        """Renew the JWT in-process (refreshToken → accessCode → JWT)."""
        if not force and not lynk_auth.needs_renew(self._auth_state):
            return False
        try:
            jwt = await lynk_auth.renew(self._session, self._auth_state)
        except lynk_auth.LynkAuthError as err:
            # 会话被顶掉 / refreshToken 过期：这是需要用户重新登录的错误，
            # 必须抛 ConfigEntryAuthFailed，HA 才会启动 reauth 并展示「修复」卡片。
            if self.config_entry is not None:
                async_notify_reauth(
                    self.hass,
                    self.config_entry.entry_id,
                    self.config_entry.title,
                    err.code,
                )
            raise ConfigEntryAuthFailed(
                f"Lynk & Co login expired ({err.code}); please sign in again"
            ) from err
        except (aiohttp.ClientError, TimeoutError, ValueError) as err:
            _LOGGER.warning("lynkco: token renewal failed: %s", err)
            return False
        if not jwt:
            return False
        self._token = jwt
        # 顺手把轮换后的 JWT 写回热加载文件，保持两条路径一致
        try:
            lynk_auth.save_token_file(self._token_file, {
                "token": jwt,
                "device_id": self._device_id,
                "vehicle_identifier": self._vehicle_identifier,
                "vehicle_series": self._vehicle_series,
            })
            self._token_mtime = os.stat(self._token_file).st_mtime
        except OSError as err:
            _LOGGER.debug("lynkco: cannot write %s: %s", self._token_file, err)
        return True

    # ------------------------------------------------------------------- 轮询
    async def async_address(self, latitude: float, longitude: float) -> str | None:
        """逆地理编码（带缓存；失败不影响定位）。"""
        return await async_reverse_geocode(
            self.hass, self._geocode_provider, self._amap_key, latitude, longitude
        )

    @staticmethod
    def _decode(body: str) -> dict[str, Any]:
        """Parse a gateway response body, tolerating HTML/empty bodies."""
        try:
            payload = json.loads(body)
        except ValueError:
            return {}
        return payload if isinstance(payload, dict) else {}

    async def _async_fetch(self) -> tuple[int, str]:
        headers = build_headers(
            self._token,
            self._device_id,
            self._vehicle_identifier,
            self._vehicle_series,
            self._sign_key,
        )
        # The gateway validates every header it receives: aiohttp's default
        # `Accept: */*` (3 chars) trips "ACCEPT ... expected at least 16",
        # and extra headers would also change the signed header set.
        async with self._session.get(
            HOST + STATUS_PATH,
            headers=headers,
            skip_auto_headers=("Accept", "Accept-Encoding", "User-Agent", "Content-Type"),
            timeout=aiohttp.ClientTimeout(total=25),
        ) as resp:
            return resp.status, await resp.text()

    async def _async_update_data(self) -> dict[str, Any]:
        self._refresh_credentials()
        await self._async_renew()

        try:
            status, body = await self._async_fetch()
            payload = self._decode(body)

            if status == 401 or str(payload.get("code")) in _JWT_ERRORS:
                # token 被顶掉 / 过期：强制走一次续期再试
                if await self._async_renew(force=True):
                    status, body = await self._async_fetch()
                    payload = self._decode(body)
        except (aiohttp.ClientError, TimeoutError) as err:
            raise UpdateFailed(f"connection error: {err}") from err

        if status != 200:
            raise UpdateFailed(f"HTTP {status}: {body[:200]}")
        if not payload:
            raise UpdateFailed(f"not json: {body[:200]}")

        code = str(payload.get("code"))
        if code != "0":
            raise UpdateFailed(f"api code {code}: {str(payload.get('message'))[:200]}")

        data = payload.get("data")
        if not isinstance(data, dict):
            # 网关偶尔会返回 data: [] / data: null；别让它抛 AttributeError 变成"未知错误"
            raise UpdateFailed(f"unexpected data type: {type(data).__name__}")
        self.last_ok_ts = time.time()
        self._polls += 1
        self._apply_interval(data)
        await self._async_resolve_address(data)
        await self._async_refresh_trips()
        self._recompute_trips()
        return data

    # ------------------------------------------------------------------ 节拍
    def _apply_interval(self, data: dict[str, Any]) -> None:
        """决定 HA 下一次唤醒的间隔：发动机工作中用快速周期，否则用普通周期。

        主轮询是**固定周期**（默认 300 秒），不跳过来省请求——理由见 const.py 的说明。
        这里只用 `updateTime` 判断「行程记录要不要重拉」，停车时省掉每 15 分钟一次的
        行程请求（那是一次独立的 HTTP 调用）。
        """
        if not self._base_interval:
            # 只手动刷新：不排下一次唤醒、也不维护快速模式（没轮询就发现不了发车）
            self._fast_active = False
            self._current_interval = 0
            return

        moving = self._engine_running(data)
        self._update_fast_mode(moving)

        # 行程记录要等行程**结束**才会有新条目：所以行车中每一轮都允许重拉
        # （真正请求受 _TRIP_INTERVAL 节流），并在「刚停下」的那一轮再补一次，
        # 否则 今日里程/上次行程 会停在开车前的数字上。
        if moving or self._was_moving:
            self._trips_dirty = True
        self._was_moving = moving

        raw = data.get("updateTime")
        key = None if raw in (None, "") else str(raw)
        if key is None:
            # 缺字段时不敢假设「没变化」，照常允许重拉
            self._trips_dirty = True
        else:
            if key != self._last_update_key:
                # 车上报了新数据 → 行程/里程该刷新了（真正请求仍受 _TRIP_INTERVAL 节流）
                self._trips_dirty = True
            self._last_update_key = key

        interval = self._fast_interval if self._fast_active else self._base_interval
        if interval == self._wake_interval:
            self._current_interval = interval
            return
        previous = self._wake_interval
        self._wake_interval = interval
        self._current_interval = interval
        # `_async_refresh` 的 finally 会用新值 `_schedule_refresh()`，下一次唤醒立即生效
        self.update_interval = timedelta(seconds=interval)
        reason = (
            "发动机工作中，进入快速轮询"
            if self._fast_active
            else "发动机已熄火，回到普通轮询"
        )
        _LOGGER.info("lynkco: 轮询间隔 %d -> %d 秒（%s）", previous, interval, reason)

    def _update_fast_mode(self, moving: bool) -> None:
        """发动机工作中进入快速模式；连续 `FAST_EXIT_POLLS` 次不工作才退出。

        进入立即生效（发车要马上变快）；退出加两次防抖，躲开自动启停、
        红绿灯怠速熄火这类抖动，避免间隔在 60/300 之间反复横跳。
        """
        if not self._fast_enabled:
            self._fast_active = False
            return
        if moving:
            if not self._fast_active:
                _LOGGER.info("lynkco: 检测到发动机工作，轮询间隔切到 %d 秒", self._fast_interval)
            self._fast_active = True
            self._fast_off_polls = 0
            return
        if not self._fast_active:
            return
        self._fast_off_polls += 1
        if self._fast_off_polls >= FAST_EXIT_POLLS:
            _LOGGER.info(
                "lynkco: 发动机已熄火 %d 个周期，轮询间隔回到普通模式",
                self._fast_off_polls,
            )
            self._fast_active = False
            self._fast_off_polls = 0

    @staticmethod
    def _engine_running(data: dict[str, Any]) -> bool:
        """发动机是否在工作。

        `basic.engineStatus` 实测 **0 = 运行、1 = 已熄火**（见 const.INVERTED_SIGNALS）；
        纯电车没有这个字段，退化为「车速 > 0」。休眠快照的 0xFFFF 哨兵不算数，
        否则停在原地也会被当成在跑。
        """
        basic = data.get("basic") or {}
        engine = basic.get("engineStatus")
        if engine is not None and str(engine).strip() == "0":
            return True
        try:
            speed = float(basic.get("speed"))
        except (TypeError, ValueError):
            return False
        return 0 < speed < SENTINEL_FFFF

    # ---------------------------------------------------------- 观测（诊断/属性）
    @property
    def poll_interval(self) -> int:
        """当前轮询间隔（秒）：普通周期，或发动机工作时的快速周期。"""
        return self._current_interval

    @property
    def polls(self) -> int:
        """本次加载以来发出去的请求次数。"""
        return self._polls

    @property
    def poll_mode(self) -> str:
        """当前节拍模式（给实体/属性用，中文）：普通轮询 / 快速轮询 / 仅手动刷新。"""
        if not self._base_interval:
            return "仅手动刷新"
        return "快速轮询" if self._fast_active else "普通轮询"

    @property
    def fast_poll_enabled(self) -> bool:
        """选项里是否勾选了「发动机工作时快速轮询」。"""
        return self._fast_enabled

    @property
    def fast_poll_active(self) -> bool:
        """当前是否处于快速模式（发动机工作，或熄火未满两次防抖周期）。"""
        return self._fast_active

    async def _async_refresh_trips(self) -> None:
        """按 _TRIP_INTERVAL 拉一次行程，算出「今日里程」和「最近一次行程」。

        两道闸门：①车况数据没变化（`updateTime` 没动）就不去请求——停车时能省掉
        每 15 分钟一次；②两次请求之间至少隔 _TRIP_INTERVAL。
        任何异常都吞掉并只记 debug：行程接口失败**绝不能**让车况实体变 unavailable。
        """
        if not self._trips_dirty:
            return
        now = time.time()
        if now - self._trip_ts < _TRIP_INTERVAL:
            # 底层数据变了但还没到最小间隔：保留 dirty，等下一次到期再拉
            return

        today0_ms = int(dt_util.start_of_local_day().timestamp() * 1000)
        start_ms = today0_ms - _TRIP_WINDOW_DAYS * 86400 * 1000
        end_ms = int(now * 1000)
        try:
            trips = await lynk_auth.fetch_trips(
                self._session, self._token, self._device_id,
                self._vehicle_identifier, self._vehicle_series,
                start_ms, end_ms, page_size=20,
            )
        except Exception as err:  # noqa: BLE001 - 行程是附加功能，不阻断主流程
            _LOGGER.debug("lynkco: trips fetch failed: %s", err)
            return

        if trips is None:
            # 取失败：保留上一次的值，不把实体打成 unknown；
            # 且**不**更新 _trip_ts / 不清 dirty，让下次轮询就能重试
            return
        self._trip_ts = now
        self._trips_dirty = False
        self._trips = trips
        self._recompute_trips()

    def _recompute_trips(self) -> None:
        """按**当前**本地零点重算「今日里程」——跨零点时即使没动车也会归零。"""
        if self._trips is None:
            return
        today0_ms = int(dt_util.start_of_local_day().timestamp() * 1000)
        todays = [t for t in self._trips if (t.get("startTime") or 0) >= today0_ms]
        self.today_trip_count = len(todays)
        self.today_km = round(sum(float(t.get("traveledDistance") or 0) for t in todays), 1)
        if self._trips:
            self.last_trip = max(self._trips, key=lambda t: t.get("endTime") or 0)

    async def _async_resolve_address(self, data: dict[str, Any]) -> None:
        """坐标变化时做一次逆地理编码，结果缓存到 self.address 供传感器读取。"""
        pos = (data.get("basic") or {}).get("position") or {}
        try:
            lat = float(pos.get("latitude"))
            lon = float(pos.get("longitude"))
        except (TypeError, ValueError):
            return
        key = (round(lat, 3), round(lon, 3))
        now = time.time()
        if key == self._address_key:
            # 同一坐标已经有地址了就别再问一次（原来 1 小时后会白问一次）；
            # 上次解析失败（address 仍为空）时才按 1 小时节流重试。
            if self.address or now - self._address_ts < 3600:
                return
        self._address_key = key
        self._address_ts = now
        try:
            address = await self.async_address(lat, lon)
        except (aiohttp.ClientError, TimeoutError, ValueError) as err:
            _LOGGER.debug("lynkco: reverse geocode failed: %s", err)
            return
        if address:
            self.address = address
