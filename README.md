# 领克车况 · Home Assistant 集成（lynkco_cn）

[![hacs_badge](https://img.shields.io/badge/HACS-Custom-41BDF5.svg)](https://github.com/hacs/integration) [![GitHub release](https://img.shields.io/github/v/release/hotkong/lynkco_cn)](https://github.com/hotkong/lynkco_cn/releases)
<img width="280" height="560" alt="image" src="https://github.com/user-attachments/assets/3d796666-45b6-4088-9a03-d99405f55245" />

> 把领克（Lynk & Co） 的车况接进 Home Assistant：油量、续航、里程、水温、车门/车窗/天窗、四门锁、胎压、12V 电压、定位与地址，共 **51 个实体**。
> 手机号 + 短信验证码登录一次，之后 token 在集成内部自动续期，不需要手机常驻、不需要 adb、不需要 PC。
<img width="376" height="432" alt="image" src="https://github.com/user-attachments/assets/cdf2eaae-df8a-4705-9e82-6aaff94e588c" />
<img width="574" height="513" alt="image" src="https://github.com/user-attachments/assets/bdbda171-4041-4e7c-bbdd-d36d51fbe839" />

## 功能

| 类别 | 内容 |
|---|---|
| 传感器（22） | 剩余油量（L）、续航、总里程、水温、车速、发动机（运行中/已熄火）、小计里程 1/2、平均车速、平均油耗、电量、保养剩余里程/天数、12V 电压、位置地址、停车时间、停车时长、今日里程、最近行程、车辆数据更新、车牌、原始状态 |
| 二进制（28） | 四门、后备箱、引擎盖、四车窗、天窗、中控锁、发动机运行、四门锁、后备箱锁、电子手刹、远程空调、四轮胎压报警、发动机舱 4 项告警 |
| 定位（1） | `device_tracker`（GPS），属性含停车时间、可信度、地址 |

> 只读集成：不含远控（开锁/启动等）能力。

## 安装

1. HACS → 自定义仓库 → 添加本仓库地址 → 安装「领克车况」；
2. 重启 Home Assistant；
3. 「设置 → 设备与服务 → 添加集成 → 领克」；
4. 填写 **手机号 + 短信验证码**，以及 **4 个签名参数**（见下节），提交即可。

> 已有条目时再次添加会**就地更新**登录态，不会产生重复实体。
>
> 想更换签名参数：集成条目右上角菜单 →「重新配置」，不会动登录状态，也不用重新收验证码。

## 签名参数（必须自行准备）

本仓库**不内置任何厂商密钥**。安装时需要在「签名参数」分组里填写下面 4 项；集成只把它们保存在本机 HA 的配置条目里，不会上传到任何地方。

| 字段 | 必填 | 含义 |
|---|---|---|
| 登录密钥 ID | 是 | 登录、换取授权码时用来标识所用密钥（一串数字） |
| 登录密钥 | 是 | 与密钥 ID 配对，用于给登录、换码请求签名 |
| 续期访问码 | 是 | 会话快过期时用它续期，换取新的访问令牌 |
| 车辆接口签名密钥 | 是 | 读取车况、行程等车辆接口时用于计算请求签名（32 位十六进制字符） |

> 车辆标识用到的 AES key/iv 是算法常量、不属于用户机密，已内置在代码里，无需填写。
>
> 填错时添加流程会直接提示：4 项必须全部填写，签名密钥必须是 32 位十六进制字符。

## 选项

| 选项 | 说明 |
|---|---|
| 轮询间隔 | 默认 300 秒（60–3600 秒可调） |
| 逆地理编码 | `auto` / `amap` / `osm` / `none`；`amap` 需填高德 Web 服务 Key |
| 高德 Key | 选 `amap` 时必填（内部自动做 WGS-84 → GCJ-02） |

## 重要限制

- **账号是单会话的「续期会话」**：手机上**手动**重新登录会顶掉集成用于续期的会话。已签发的 JWT 仍可用到到期（≤7 天），到期后需要给集成重新登录一次。手机只做后台自动续期时，两边可以长期共存。
- 需要手机和短信验证码完成首次登录（这是厂商的登录方式，无法绕过）。
- 两边**不会立即掉线**：已签发的 JWT 到期前都还能用（最多 7 天），只是续期会话被对方顶掉后，到期需各自重登一次。
- 非官方集成，接口来自官方 App，可能随厂商更新失效。

## 隐私

- 签名参数、登录 token、Refresh Token、VIN / 车辆标识都只保存在本机：`/config/.storage/core.config_entries`（配置条目）与 `/config/lynkco_auth.json`（续期状态，权限 600）。
- 「下载诊断信息」只输出 token/密钥的 `set` / `missing` 标志与到期时间，不会输出任何密钥、token、VIN 或车牌。
- **删除集成时**：config entry（含 4 个签名参数）由 Home Assistant 删除；集成会在条目被移除时一并删除 `lynkco_auth.json` 与 `lynk_token.json`。
- 代码目录不会被自动删除——这是 HA 对所有自定义集成的统一行为（HA 不管理 `custom_components/` 下的文件）。HACS 卸载会删目录；手动安装请自行删除 `custom_components/lynkco_cn`。
- 集成不向开发者或第三方服务器发送任何数据。

## 免责声明

本项目仅供个人学习与自有车辆使用，与领克/吉利无关。使用可能违反厂商服务条款，风险自负；请勿用于商业用途或大规模分发账号凭据。

## 致谢

- 逆地理编码实现移植自 [`hotkong/ha-huawei-find-device`](https://github.com/hotkong/ha-huawei-find-device)（MIT），保留来源说明；
- 签名与认证流程参考了公开项目 [`yujiejobs/lynk_sign_docker`](https://github.com/yujiejobs/lynk_sign_docker) 与 [`githubwkk/LynkCoHelper`](https://github.com/githubwkk/LynkCoHelper) 的思路。

## 许可

MIT
