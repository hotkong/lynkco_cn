"""Config flow：手机号 + 短信验证码 + 3 个必填签名参数（可选续期访问码兜底），一步接入。

流程：
  1. `mobileCodeLogin` 登录 → 会话 token + 30 天 refreshToken
  2. refreshToken → accessCode → 7 天 JWT
  3. favorite-vehicles → VIN / 车型代码 → 算出车辆头
  4. 写 config entry（含签名参数）；日常续期由 coordinator + auth.py 自己完成

签名参数（登录密钥 ID / 登录密钥 / 车辆接口签名密钥）由用户填写；
另可选填续期访问码（APP_CODE），仅在 CA 续期失败时作兜底（见 auth._refresh_session）。
随 config entry 保存，本仓库不内置任何厂商密钥。车辆标识用的 AES key/iv 是算法
常量，不算用户机密，继续内置在 auth.py。
"""

from __future__ import annotations

import base64
import json
import logging
import re
import uuid
from typing import Any

import aiohttp
import voluptuous as vol
from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.data_entry_flow import FlowResult, section
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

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
    CONF_MOBILE,
    CONF_SCAN_INTERVAL,
    CONF_VERIFICATION_CODE,
    CREDENTIAL_FIELDS,
    DEFAULT_FAST_INTERVAL,
    DEFAULT_FAST_POLL,
    DEFAULT_GEOCODE_PROVIDER,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
    GEOCODE_PROVIDERS,
    MIN_FAST_INTERVAL,
    MIN_SCAN_INTERVAL,
    OPTIONAL_CREDENTIAL_FIELDS,
    TOKEN_FILE_NAME,
)

_SECTION_ACCOUNT = "account"
_SECTION_CREDENTIALS = "credentials"
_ALL_CREDENTIAL_FIELDS = CREDENTIAL_FIELDS + OPTIONAL_CREDENTIAL_FIELDS
_HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")
_LOGGER = logging.getLogger(__name__)


def _secret() -> TextSelector:
    """密码样式的输入框（可点眼睛显示），避免密钥明文显示在屏幕上。"""
    return TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))


def _jwt_claims(token: str) -> dict[str, Any]:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:  # noqa: BLE001
        return {}


def _flatten(user_input: dict[str, Any]) -> dict[str, Any]:
    """把 section 的嵌套输入拍平（同时兼容 HA 未来可能给出的扁平结构）。"""
    if not any(isinstance(value, dict) for value in user_input.values()):
        return dict(user_input)
    flat: dict[str, Any] = {}
    for value in user_input.values():
        if isinstance(value, dict):
            flat.update(value)
    return flat


def _normalize_credentials(flat: dict[str, Any]) -> dict[str, str]:
    return {name: str(flat.get(name) or "").strip() for name in _ALL_CREDENTIAL_FIELDS}


def _credentials_error(keys: dict[str, str]) -> str | None:
    """返回错误 key（对应 strings.json 的 error 段），None 表示通过。"""
    if any(not keys.get(name) for name in CREDENTIAL_FIELDS):
        return "missing_credentials"
    # 签名密钥直接参与 HMAC-SHA256，长度为 0 或非十六进制时签出来的值永远对不上，
    # 用户在界面上就能发现，别等到续期时才失败。
    if not _HEX32.match(keys[CONF_GRIC_SECRET]):
        return "invalid_gric_secret"
    return None


def _credentials_schema(defaults: dict[str, Any] | None = None) -> vol.Schema:
    values = defaults or {}
    return vol.Schema(
        {
            vol.Required(
                CONF_CA_KEY, default=str(values.get(CONF_CA_KEY) or "")
            ): TextSelector(),
            vol.Required(
                CONF_CA_SECRET, default=str(values.get(CONF_CA_SECRET) or "")
            ): _secret(),
            vol.Required(
                CONF_GRIC_SECRET, default=str(values.get(CONF_GRIC_SECRET) or "")
            ): _secret(),
            vol.Optional(
                CONF_APP_CODE, default=str(values.get(CONF_APP_CODE) or "")
            ): _secret(),
        }
    )


def _polling_fields(defaults: dict[str, Any] | None = None) -> dict[Any, Any]:
    """轮询相关字段（间隔 / 空闲退避 / 快速轮询）。

    **添加集成和选项表单共用这一份**，保证两处永远同构、默认值一致；
    数据仍然只有一个来源——config entry 的 `options`。
    """
    values = defaults or {}
    return {
        vol.Optional(
            CONF_SCAN_INTERVAL,
            default=values.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL),
        ): vol.All(int, vol.Range(min=0, max=3600)),
        vol.Optional(
            CONF_FAST_POLL,
            default=values.get(CONF_FAST_POLL, DEFAULT_FAST_POLL),
        ): bool,
        vol.Optional(
            CONF_FAST_INTERVAL,
            default=values.get(CONF_FAST_INTERVAL, DEFAULT_FAST_INTERVAL),
        ): vol.All(int, vol.Range(min=MIN_FAST_INTERVAL, max=3600)),
    }


def _polling_error(flat: dict[str, Any]) -> str | None:
    """快速轮询必须比普通轮询快，否则「快速」反而更慢 —— 两个表单共用判据。"""
    if not flat.get(CONF_FAST_POLL):
        return None
    try:
        fast = int(flat.get(CONF_FAST_INTERVAL, DEFAULT_FAST_INTERVAL))
        scan = int(flat.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL))
    except (TypeError, ValueError):
        return "fast_interval_not_faster"
    if scan <= 0:
        # 0 = 只手动刷新：此时"快速轮询"没有意义，不做交叉校验
        return None
    return None if fast < scan else "fast_interval_not_faster"


def _polling_options(flat: dict[str, Any]) -> dict[str, Any]:
    """从表单输入里挑出轮询相关的键（带默认值），用于写进 entry.options。"""
    return {
        CONF_SCAN_INTERVAL: int(flat.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)),
        CONF_FAST_POLL: bool(flat.get(CONF_FAST_POLL, DEFAULT_FAST_POLL)),
        CONF_FAST_INTERVAL: int(flat.get(CONF_FAST_INTERVAL, DEFAULT_FAST_INTERVAL)),
    }


def _merged_options(existing: dict[str, Any], flat: dict[str, Any]) -> dict[str, Any]:
    """把表单里的轮询字段合并进已有 options：新值覆盖旧的，其余键（逆地理编码等）原样保留。"""
    return {**dict(existing), **_polling_options(flat)}


def _save_token_cache(path: str, payload: dict[str, Any]) -> None:
    """写 token 热加载副本；失败不能阻断登录（coordinator 仍会自己续期）。"""
    try:
        lynk_auth.save_token_file(path, payload)
    except OSError as err:
        _LOGGER.debug("lynkco: cannot write token cache %s: %s", path, err)


_SECTION_POLLING = "polling"


class LynkConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 3

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            flat = _flatten(user_input)
            keys = _normalize_credentials(flat)
            error = _credentials_error(keys) or _polling_error(flat)
            if error:
                errors["base"] = error
            else:
                return await self._async_login_and_create(flat, keys, errors)

        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema(
                {
                    vol.Required(_SECTION_ACCOUNT): section(
                        vol.Schema(
                            {
                                vol.Required(CONF_MOBILE): str,
                                vol.Required(CONF_VERIFICATION_CODE): str,
                            }
                        )
                    ),
                    vol.Required(_SECTION_CREDENTIALS): section(
                        _credentials_schema()
                    ),
                    # 轮询这类可调参数放最后、默认折叠：想调的人能一次调好，
                    # 不想调的人不必被它加长表单（与「配置」里是同一份字段）
                    vol.Optional(_SECTION_POLLING): section(
                        vol.Schema(_polling_fields()), {"collapsed": True}
                    ),
                }
            ),
            errors=errors,
        )

    async def _async_login_and_create(
        self,
        flat: dict[str, Any],
        keys: dict[str, str],
        errors: dict[str, str],
    ) -> FlowResult:
        mobile = str(flat[CONF_MOBILE]).strip()
        code = str(flat[CONF_VERIFICATION_CODE]).strip()
        device_id = str(uuid.uuid4())
        session = async_get_clientsession(self.hass)
        # 登录态文件放在 HA 配置目录里（与运行时同一个路径）
        lynk_auth.configure_state_path(self.hass.config.path(lynk_auth.AUTH_FILE_NAME))
        lynk_auth.configure_credentials(**keys)

        try:
            state = await lynk_auth.login(session, mobile, code, device_id)
        except (aiohttp.ClientError, TimeoutError):
            state = None
            errors["base"] = "cannot_connect"
        else:
            if not state:
                errors["base"] = "invalid_auth"
        if not state:
            errors.setdefault("base", "invalid_auth")
            return self.async_show_form(
                step_id="user", data_schema=self._user_schema(), errors=errors
            )
        try:
            jwt = await lynk_auth.renew(session, state)
        except (aiohttp.ClientError, TimeoutError, lynk_auth.LynkAuthError):
            jwt = None
        if not jwt:
            errors["base"] = "cannot_connect"
            return self.async_show_form(step_id="user", data_schema=self._user_schema(), errors=errors)
        claims = _jwt_claims(jwt)
        business_device = str(claims.get("deviceId") or device_id)
        car = await lynk_auth.favorite_vehicles(session, jwt, business_device)
        if not car or not car.get("vin") or not car.get("series_code"):
            # 不猜车型：seriesCode 缺失时车辆头会被网关拒绝（00A02）
            errors["base"] = "no_vehicle"
            return self.async_show_form(step_id="user", data_schema=self._user_schema(), errors=errors)

        series = base64.b64encode(str(car["series_code"]).encode()).decode()
        identifier = lynk_auth.vehicle_identifier(car["vin"])
        # 把车辆信息补进续期状态，日常换票无需再查
        state["jwt"] = jwt
        state["business_device_id"] = business_device
        state["vehicle_identifier"] = identifier
        state["vehicle_series"] = series
        lynk_auth.save_state(state)
        # 同步热加载文件，否则 coordinator 启动时 _refresh_credentials() 会用
        # 磁盘上的旧 JWT 覆盖刚保存的新登录态，白白多一次 401 + 强制续期。
        _save_token_cache(
            self.hass.config.path(TOKEN_FILE_NAME),
            {
                "token": jwt,
                "device_id": business_device,
                "vehicle_identifier": identifier,
                "vehicle_series": series,
            },
        )

        new_data = {
            "refresh_token": state["refresh_token"],
            "access_token": state["access_token"],
            "expire_at": state.get("expire_at"),
            "refresh_expire_at": state.get("refresh_expire_at"),
            "app_device_id": device_id,
            "business_device_id": business_device,
            "vehicle_identifier": identifier,
            "vehicle_series": series,
            "vin": car["vin"],
            "plate": car.get("plate") or "",
            # 用户可见的系列名：优先 secondCategoryName（如 "03"），其次 seriesName，
            # 再退 itemName（"03劲Pro"）、modelCode，最后才是内部代号 modelName（"CS11"）
            "model_name": car.get("second_category_name")
            or car.get("series_name")
            or car.get("item_name")
            or car.get("model_code")
            or car.get("model_name")
            or "",
            "token": jwt,
            **keys,
        }
        options = _polling_options(flat)
        # 已经有条目：就地更新（换会话/重新登录），不新建、不产生重复实体。
        # ⚠️ options 必须**合并**：这份表单只有轮询字段，直接覆盖会把
        # 逆地理编码/高德 Key/空闲退避/快速轮询的现有设置全部冲掉（v1.2.1 前是 bug）
        existing = self._async_current_entries()
        if existing:
            self.hass.config_entries.async_update_entry(
                existing[0],
                data=new_data,
                options=_merged_options(dict(existing[0].options), flat),
            )
            await self.hass.config_entries.async_reload(existing[0].entry_id)
            return self.async_abort(reason="reauth_successful")

        await self.async_set_unique_id(str(claims.get("sub") or mobile))
        self._abort_if_unique_id_configured()
        title = f"领克 {car.get('plate') or car['vin'][-6:]}"
        return self.async_create_entry(title=title, data=new_data, options=options)

    @staticmethod
    def _user_schema() -> vol.Schema:
        return vol.Schema(
            {
                vol.Required(_SECTION_ACCOUNT): section(
                    vol.Schema(
                        {
                            vol.Required(CONF_MOBILE): str,
                            vol.Required(CONF_VERIFICATION_CODE): str,
                        }
                    )
                ),
                vol.Required(_SECTION_CREDENTIALS): section(_credentials_schema()),
                vol.Optional(_SECTION_POLLING): section(
                    vol.Schema(_polling_fields()), {"collapsed": True}
                ),
            }
        )

    async def async_step_reauth(self, entry_data: dict[str, Any]) -> FlowResult:
        """HA 在续期被服务端拒绝时启动这个流程（ConfigEntryAuthFailed）。"""
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """重新输入手机号 + 短信验证码；保留现有签名参数与车辆信息。"""
        entry = self._get_reauth_entry()
        errors: dict[str, str] = {}
        if user_input is not None:
            mobile = str(user_input[CONF_MOBILE]).strip()
            code = str(user_input[CONF_VERIFICATION_CODE]).strip()
            keys = _normalize_credentials(dict(entry.data))
            credentials_error = _credentials_error(keys)
            if credentials_error:
                errors["base"] = credentials_error
            else:
                session = async_get_clientsession(self.hass)
                lynk_auth.configure_state_path(
                    self.hass.config.path(lynk_auth.AUTH_FILE_NAME)
                )
                lynk_auth.configure_credentials(**keys)
                old_state = lynk_auth.load_state()
                device_id = str(old_state.get("app_device_id") or uuid.uuid4())
                try:
                    state = await lynk_auth.login(
                        session, mobile, code, device_id
                    )
                except (aiohttp.ClientError, TimeoutError):
                    state = None
                    errors["base"] = "cannot_connect"
                else:
                    if not state:
                        errors["base"] = "invalid_auth"
                    else:
                        try:
                            # 先不落盘：确认账号一致（claims.sub）之后才写 state，
                            # 否则换错账号时旧的登录态已经被覆盖。
                            jwt = await lynk_auth.renew(session, state, save=False)
                        except (
                            aiohttp.ClientError,
                            TimeoutError,
                            lynk_auth.LynkAuthError,
                        ):
                            jwt = None
                        if not jwt:
                            errors["base"] = "cannot_connect"
                        else:
                            claims = _jwt_claims(jwt)
                            account = str(claims.get("sub") or "").strip()
                            if (
                                account
                                and entry.unique_id
                                and account != str(entry.unique_id)
                            ):
                                errors["base"] = "wrong_account"
                            else:
                                business_device = str(
                                    claims.get("deviceId")
                                    or old_state.get("business_device_id")
                                    or entry.data.get("business_device_id")
                                    or device_id
                                )
                                state.update({
                                    "jwt": jwt,
                                    "business_device_id": business_device,
                                    "vehicle_identifier": (
                                        entry.data.get("vehicle_identifier")
                                        or old_state.get("vehicle_identifier", "")
                                    ),
                                    "vehicle_series": (
                                        entry.data.get("vehicle_series")
                                        or old_state.get("vehicle_series", "")
                                    ),
                                })
                                lynk_auth.save_state(state)
                                _save_token_cache(
                                    self.hass.config.path(TOKEN_FILE_NAME),
                                    {
                                        "token": jwt,
                                        "device_id": business_device,
                                        "vehicle_identifier": state.get(
                                            "vehicle_identifier", ""
                                        ),
                                        "vehicle_series": state.get(
                                            "vehicle_series", ""
                                        ),
                                    },
                                )
                                self.hass.config_entries.async_update_entry(
                                    entry,
                                    data={
                                        **entry.data,
                                        "refresh_token": state["refresh_token"],
                                        "access_token": state["access_token"],
                                        "expire_at": state.get("expire_at"),
                                        "refresh_expire_at": state.get(
                                            "refresh_expire_at"
                                        ),
                                        "app_device_id": device_id,
                                        "business_device_id": business_device,
                                        "token": jwt,
                                    },
                                )
                                await self.hass.config_entries.async_reload(
                                    entry.entry_id
                                )
                                return self.async_abort(reason="reauth_successful")

        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_MOBILE): str,
                    vol.Required(CONF_VERIFICATION_CODE): str,
                }
            ),
            errors=errors,
        )

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """更新签名参数（含可选续期访问码），保留当前登录态（不必重新登录）。"""
        entry = self._get_reconfigure_entry()
        errors: dict[str, str] = {}
        if user_input is not None:
            keys = _normalize_credentials(_flatten(user_input))
            error = _credentials_error(keys)
            if error:
                errors["base"] = error
            else:
                self.hass.config_entries.async_update_entry(
                    entry, data={**entry.data, **keys}
                )
                await self.hass.config_entries.async_reload(entry.entry_id)
                return self.async_abort(reason="reconfigure_successful")

        return self.async_show_form(
            step_id="reconfigure",
            data_schema=vol.Schema(
                {
                    vol.Required(_SECTION_CREDENTIALS): section(
                        _credentials_schema(dict(entry.data))
                    )
                }
            ),
            errors=errors,
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: config_entries.ConfigEntry) -> config_entries.OptionsFlow:
        return LynkOptionsFlow()


class LynkOptionsFlow(config_entries.OptionsFlow):
    """Options: polling interval and reverse-geocoding provider."""

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            error = _polling_error(user_input)
            if error:
                errors["base"] = error
            else:
                return self.async_create_entry(title="", data=user_input)
        defaults = dict(self.config_entry.options)
        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(
                {
                    **_polling_fields(defaults),
                    vol.Optional(
                        CONF_GEOCODE_PROVIDER,
                        default=defaults.get(
                            CONF_GEOCODE_PROVIDER, DEFAULT_GEOCODE_PROVIDER
                        ),
                    ): vol.In(GEOCODE_PROVIDERS),
                    vol.Optional(
                        CONF_AMAP_KEY, default=defaults.get(CONF_AMAP_KEY, "")
                    ): str,
                }
            ),
            errors=errors,
        )
