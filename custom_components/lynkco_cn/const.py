"""Constants and the signing routine for the Lynk & Co (Geely CN) integration.

The telematics gateway expects a business signature (v2.1):

    canonical = sorted("k:v" for every request header)
                + "\n" + query
                + "\n" + METHOD
                + "\n" + path
    x-signature = base64(HMAC-SHA256(KEY, canonical))

Every header participates, including `authorization`, so the signature changes
with every request.

The signing key is a user-supplied credential: it is entered in the config flow
and stored in the config entry, never bundled with this repository (see
README). The vehicle-identifier AES key/IV are algorithm constants tied to the
app version, not user secrets, so they stay in `auth.py`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
import uuid
from typing import NamedTuple

DOMAIN = "lynkco_cn"
MANUFACTURER = "领克"

HOST = "https://gric-hf-api.geely.com"
STATUS_PATH = "/ms-vehicle-status/api/v2.0/vehicle/status/latest?latest=&target=new"
# 车辆能力集：无 query，是 sign canonical 空 query 坑的“照妖镜”（见 canonical()）
CAPABILITY_PATH = "/ms-vehicle-capability-set/api/app/v1/vehicle/capability/available"

SIGN_VERSION = "2.1"

# ---------------------------------------------------------------- config keys
# 账号相关
CONF_MOBILE = "mobile"
CONF_VERIFICATION_CODE = "verification_code"
CONF_SCAN_INTERVAL = "scan_interval"
# 签名参数（发布仓库里不含任何厂商密钥，全部由用户在配置流程里填写）
CONF_CA_KEY = "ca_key"
CONF_CA_SECRET = "ca_secret"
CONF_GRIC_SECRET = "gric_secret"
# 续期访问码（可选兜底）。主路径是 CA 签名；配置了它且 CA 续期失败时，
# 集成会额外用 APPCODE 再试一次（见 auth._refresh_session）。
CONF_APP_CODE = "app_code"

# 需要用户提供的 3 个签名参数。车辆标识的 AES key/iv 是算法常量（跟 App 版本走），
# 不属于用户机密，因此继续内置在 auth.py，不在此列。
CREDENTIAL_FIELDS: tuple[str, ...] = (
    CONF_CA_KEY,
    CONF_CA_SECRET,
    CONF_GRIC_SECRET,
)

# 非必填参数：留空即禁用对应兜底路径，不影响启动与日常续期。
OPTIONAL_CREDENTIAL_FIELDS: tuple[str, ...] = (CONF_APP_CODE,)

# 界面上显示的字段名（用于日志/报错，提示缺哪个）
CREDENTIAL_LABELS: dict[str, str] = {
    CONF_CA_KEY: "登录密钥 ID",
    CONF_CA_SECRET: "登录密钥",
    CONF_GRIC_SECRET: "车辆接口签名密钥",
    CONF_APP_CODE: "续期访问码（可选兜底）",
}

# headers the app always sends (values are part of the signature)
BASE_HEADERS: dict[str, str] = {
    "accept-language": "zh_CN",
    "x-app-id": "GEELYCNCH001M0001",
    "x-app-version": "4.3.1",
    "x-device-brand": "xiaomi",
    "x-device-model": "MI5X",
    "x-device-os-version": "Android 8.1.0 (API 27)",
    "x-platform": "Android",
    "x-sales-platform": "LYNKCO",
    "x-tenant-id": "LYNKCO",
    "x-tsp-platform": "2",
    "x-vehicle-brand": "LYNKCO",
}

DEFAULT_SCAN_INTERVAL = 300
MIN_SCAN_INTERVAL = 60

# ---------------------------------------------------------------- 轮询策略
# 主轮询：**固定按 scan_interval（默认 300 秒）**，不跳过、不退避——因为
#   ① 没有推送、也没有「只查 updateTime」的轻量接口（响应里就是全部车况字段），
#      所以「少发请求」等于「更晚发现发车」，二者不可兼得；
#   ② 用户 2026-12-10 明确要求：发车必须 5 分钟内被发现，退避不可接受。
# `updateTime`（App 的「数据更新」）只用来判断**行程记录要不要重拉**：
# 停车时它长时间不变（实测数小时），于是每 15 分钟一次的行程请求就被省掉了。
# 想立刻拿最新数据 → 按「刷新车况」按钮（button 平台，见 button.py）。

# ------------------------------------------------------------ 发动机快速轮询
# 发动机工作（行车/怠速）时改用快速周期采样，熄火后回到普通周期。
# 快速周期一律 clamp 到「≤ 普通周期」，所以它永远只是"更快"，不会反而变慢。
# 进入立即生效；退出要连续 FAST_EXIT_POLLS 次「不工作」，躲开自动启停抖动。
CONF_FAST_POLL = "fast_poll_enabled"
CONF_FAST_INTERVAL = "fast_interval"
DEFAULT_FAST_POLL = False
DEFAULT_FAST_INTERVAL = 60
MIN_FAST_INTERVAL = 30
# 发动机连续多少次「不工作」才退出快速模式：躲开自动启停/红绿灯的抖动
FAST_EXIT_POLLS = 2

# 逆地理编码（可选）：把 WGS-84 坐标换成可读地址
CONF_GEOCODE_PROVIDER = "geocode_provider"
CONF_AMAP_KEY = "amap_key"
GEOCODE_PROVIDERS = ["auto", "amap", "osm", "none"]
DEFAULT_GEOCODE_PROVIDER = "auto"

# Credentials can be refreshed without touching the UI: this file is re-read on
# every poll, so replacing it swaps the JWT (and vehicle headers) at runtime.
# Format: {"token": "...", "device_id": "...", "vehicle_identifier": "...", "vehicle_series": "..."}
# Only the file name lives here; the coordinator resolves it with hass.config.path()
# so the integration also works when the config dir is not /config.
TOKEN_FILE_NAME = "lynk_token.json"


def canonical(headers: dict[str, str], method: str, path: str, query: str) -> str:
    """Build the string the gateway signs.

    ⚠️ The query is only a line when it is non-empty. For a URL without
    ``?...`` the canonical has **no query line at all**; appending an empty line
    makes the gateway compute a different string and answer ``00A06``.
    车况接口永远带 query（`latest=&target=new`），所以这个坑只在无 query 的接口
    （能力集等）上暴露——2026-12-08 实测。
    """
    lines = [f"{k}:{v}" for k, v in sorted(headers.items())]
    if query:
        lines.append(query)
    lines.append(method.upper())
    lines.append(path)
    return "\n".join(lines)


def build_headers(
    token: str,
    device_id: str,
    vehicle_identifier: str,
    vehicle_series: str,
    sign_key: str | bytes,
    path: str = STATUS_PATH,
) -> dict[str, str]:
    """Build a signed header set for a gric-hf-api GET request.

    ``sign_key`` is the user-supplied signing key (config entry); it is encoded
    to ASCII/UTF-8 bytes if given as text. ``path`` defaults to the vehicle
    status endpoint; pass another gric-hf-api path (e.g. the capability set) to
    sign that request with the same scheme.
    """
    key = sign_key.encode("utf-8") if isinstance(sign_key, str) else sign_key
    path_only, _, query = path.partition("?")
    headers = dict(BASE_HEADERS)
    headers["authorization"] = token
    headers["x-device-id"] = device_id
    headers["x-vehicle-identifier"] = vehicle_identifier
    headers["x-vehicle-series"] = vehicle_series
    headers["x-api-signature-nonce"] = str(uuid.uuid4())
    headers["x-api-signature-version"] = SIGN_VERSION
    headers["x-timestamp"] = str(int(time.time() * 1000))
    msg = canonical(headers, "GET", path_only, query).encode("utf-8")
    headers["x-signature"] = base64.b64encode(
        hmac.new(key, msg, hashlib.sha256).digest()
    ).decode()
    return headers


class SensorSpec(NamedTuple):
    """One status-payload field exposed as a sensor.

    ``device_class`` stays a plain string so this module keeps working without
    importing homeassistant (the platform layer converts it to the enum).

    ``scale`` multiplies the raw payload value before it is published. Use it
    for fields whose API unit differs from the HA unit (e.g. trip meters are
    reported in 0.1 km); leave it at 1.0 for a straight passthrough.
    """

    path: str
    name: str
    unit: str | None = None
    device_class: str | None = None
    icon: str | None = None
    diagnostic: bool = False
    scale: float = 1.0


class BinarySensorSpec(NamedTuple):
    """One status-payload field exposed as a binary sensor."""

    path: str
    name: str
    device_class: str | None = None
    icon: str | None = None


# name 是显示名，约定 `类型·名称`：设备页按显示名的拼音排序，同前缀天然相邻（见 docs 01 §3）。
SENSORS: dict[str, SensorSpec] = {
    # fuelLevel 是「升」不是百分比（2026-12-08 用 App 交叉验证：23.6 L ↔ 续航 290 km，
    # 续航÷油量 12.3~12.5 km/L 两次一致，反推油耗 ≈8.1 L/100km，与 aveFuelConsumption 8.5 吻合）
    "fuel_level": SensorSpec("runningStatus.fuelLevel", "能耗·剩余油量", "L", None, "mdi:gas-station"),
    "range": SensorSpec("basic.distanceToEmpty", "能耗·续航", "km", "distance", "mdi:map-marker-distance"),
    "odometer": SensorSpec("additionalMaintenanceStatus.odometer", "里程·总里程", "km", "distance", "mdi:counter"),
    "coolant_temp": SensorSpec("runningStatus.engineCoolantTemperature", "车况·水温", "°C", "temperature"),
    "speed": SensorSpec("basic.speed", "车况·车速", "km/h", "speed", "mdi:speedometer"),
    # tripMeter1/2 的单位是 **0.1 km**，不是 km：2026-12-12 用总里程交叉验证，
    # 8 天里 odometer +172 km 而 tripMeter1 +1721（÷10 = 172.1），按天也一一对上。
    # 不换算的话屏上会放大 10 倍（39429 应为 3942.9 km），见 docs 05 §5.20。
    #
    # 命名（2026-12-12 用户拍板）：tripMeter1 = 长期累计（只增）、tripMeter2 = 本次行程
    # （每次发车自动清零）。显示名带语义，不用「小计里程 1/2」这种靠编号猜的写法；
    # 只改显示名，entity_id 仍是 ..._xiao_ji_li_cheng_1/2，旧自动化不受影响。
    "trip1": SensorSpec("runningStatus.tripMeter1", "里程·累计行程", "km", "distance", "mdi:map-marker-path", scale=0.1),
    "trip2": SensorSpec("runningStatus.tripMeter2", "里程·本次行程", "km", "distance", "mdi:map-marker-path", scale=0.1),
    "avg_speed": SensorSpec("runningStatus.avgSpeed", "里程·平均车速", "km/h", "speed", "mdi:speedometer"),
    "avg_fuel": SensorSpec("runningStatus.aveFuelConsumption", "能耗·平均油耗", "L/100km", None, "mdi:fuel"),
    "soc": SensorSpec("electricVehicleStatus.stateOfCharge", "能耗·电量", "%", "battery", "mdi:battery"),
    "service_distance": SensorSpec("additionalMaintenanceStatus.distanceToService", "养护·剩余里程", "km", "distance", "mdi:wrench"),
    "service_days": SensorSpec("additionalMaintenanceStatus.daysToService", "养护·剩余天数", "d", "duration", "mdi:wrench"),
    # 内部/维护信息 → 设备页「诊断」卡片
    # 显示名对齐 App「发动机舱状态」里的「蓄电池」，同时保留原始字段 voltage 的语义。
    # 实测 12.0–14.6 V（行驶充电时升到 14.x）；"12V" 只是标称电压，写进名字会误导。
    # 只改显示名，unique_id（vehicle_voltage）与 entity_id（..._12v_dian_ya）保持不变。
    "voltage": SensorSpec("additionalMaintenanceStatus.voltage", "车况·蓄电池电压", "V", "voltage", "mdi:car-battery", diagnostic=True),
}

# 约定：值 != 0 为该字段“触发”（开启/报警/运行…）。
# 例外：lock 类必须遵循 HA 规范 —— on = 已解锁（Unlocked），off = 已锁定（Locked）。
# 名称同样用 `类型·名称` 前缀，让设备页里同类相邻；MDI 只有单个 car-door，四门靠名称区分。
BINARY_SENSORS: dict[str, BinarySensorSpec] = {
    "door_driver": BinarySensorSpec("drivingSafetyStatus.doorOpenStatusDriver", "车门·主驾", "opening", "mdi:car-door"),
    "door_passenger": BinarySensorSpec("drivingSafetyStatus.doorOpenStatusPassenger", "车门·副驾", "opening", "mdi:car-door"),
    "door_rear_left": BinarySensorSpec("drivingSafetyStatus.doorOpenStatusDriverRear", "车门·左后", "opening", "mdi:car-door"),
    "door_rear_right": BinarySensorSpec("drivingSafetyStatus.doorOpenStatusPassengerRear", "车门·右后", "opening", "mdi:car-door"),
    "trunk": BinarySensorSpec("drivingSafetyStatus.trunkOpenStatus", "车门·后备箱", "opening", "mdi:car-back"),
    "hood": BinarySensorSpec("drivingSafetyStatus.engineHoodOpenStatus", "车门·引擎盖", "opening", "mdi:car"),
    "win_driver": BinarySensorSpec("climateStatus.winPosDriver", "车窗·主驾", "opening", "mdi:car-windshield"),
    "win_passenger": BinarySensorSpec("climateStatus.winPosPassenger", "车窗·副驾", "opening", "mdi:car-windshield"),
    "win_rear_left": BinarySensorSpec("climateStatus.winPosDriverRear", "车窗·左后", "opening", "mdi:car-windshield"),
    "win_rear_right": BinarySensorSpec("climateStatus.winPosPassengerRear", "车窗·右后", "opening", "mdi:car-windshield"),
    "sunroof": BinarySensorSpec("climateStatus.sunroofPos", "车窗·天窗", "opening", "mdi:car-windshield-outline"),
    "central_lock": BinarySensorSpec("drivingSafetyStatus.centralLockingStatus", "车锁·中控", "lock", "mdi:car-key"),
    "engine_on": BinarySensorSpec("basic.engineStatus", "车况·发动机运行", "running", "mdi:engine"),
    # 四门锁（1 = 已锁定）
    "lock_driver": BinarySensorSpec("drivingSafetyStatus.doorLockStatusDriver", "车锁·主驾", "lock", "mdi:car-door-lock"),
    "lock_passenger": BinarySensorSpec("drivingSafetyStatus.doorLockStatusPassenger", "车锁·副驾", "lock", "mdi:car-door-lock"),
    "lock_rear_left": BinarySensorSpec("drivingSafetyStatus.doorLockStatusDriverRear", "车锁·左后", "lock", "mdi:car-door-lock"),
    "lock_rear_right": BinarySensorSpec("drivingSafetyStatus.doorLockStatusPassengerRear", "车锁·右后", "lock", "mdi:car-door-lock"),
    "trunk_lock": BinarySensorSpec("drivingSafetyStatus.trunkLockStatus", "车锁·后备箱", "lock", "mdi:car-door-lock"),
    # 电子手刹（1 = 拉起）
    "epb": BinarySensorSpec("drivingSafetyStatus.electricParkBrakeStatus", "车况·电子手刹", None, "mdi:car-brake-parking"),
    # 远程空调（字符串 "true"/"false"）
    "preclimate": BinarySensorSpec("climateStatus.preClimateActive", "车况·远程空调", None, "mdi:air-conditioner"),
    # 胎压报警（!=0 = 报警）
    "tyre_driver": BinarySensorSpec("additionalMaintenanceStatus.tyrePreWarningDriver", "胎压·左前", "problem", "mdi:car-tire-alert"),
    "tyre_passenger": BinarySensorSpec("additionalMaintenanceStatus.tyrePreWarningPassenger", "胎压·右前", "problem", "mdi:car-tire-alert"),
    "tyre_rear_left": BinarySensorSpec("additionalMaintenanceStatus.tyrePreWarningDriverRear", "胎压·左后", "problem", "mdi:car-tire-alert"),
    "tyre_rear_right": BinarySensorSpec("additionalMaintenanceStatus.tyrePreWarningPassengerRear", "胎压·右后", "problem", "mdi:car-tire-alert"),
    # 发动机舱状态（App「发动机舱状态」那 6 项里除水温/蓄电池外的 4 项）
    # 极性与胎压一致：0 = 正常，非 0 = 异常 → is_on(problem) = 值 != 0，无需取反
    "oil_level": BinarySensorSpec("runningStatus.engineOilLevelStatus", "告警·机油油位", "problem", "mdi:oil-level"),
    "brake_fluid": BinarySensorSpec("additionalMaintenanceStatus.brakeFluidLevelStatus", "告警·制动液液位", "problem", "mdi:car-brake-fluid-level"),
    "coolant_level": BinarySensorSpec("runningStatus.engineCoolantLevelStatus", "告警·冷却液液位", "problem", "mdi:car-coolant-level"),
    "oil_pressure": BinarySensorSpec("runningStatus.engineOilPressureWarning", "告警·机油压力", "problem", "mdi:gauge"),
}

# “锁定”编码为 0 的 lock 字段（其余 lock 字段 1 = 已锁定）
# 实测（2026-12-08 锁车停放）：centralLockingStatus=1、doorLockStatus*=1、trunkLockStatus=0
LOCKED_WHEN_ZERO: set[str] = {"trunk_lock"}

# 编码与直觉相反（0 = 触发）的二进制字段。
# engineStatus 实测 **0 = 发动机运行、1 = 已熄火**：2026-12-07 09:27–09:57 与
# 19:27–19:57、2026-12-08 09:21–09:46 三段行车里，车速 >0 时该字段都是 0，停车后才变 1。
INVERTED_SIGNALS: set[str] = {"engine_on"}

# 车辆休眠/无数据时，数值字段会用 0xFFFF 表示“无效”。实测 2026-12-08 12:52
# 停放快照里 basic.speed = 65535.0（车速不可能），同一快照其它字段正常。
# 这类值一律按 unknown 处理，别让 65535 km/h 或“行驶中”的误判污染实体。
SENTINEL_FFFF = 65535
