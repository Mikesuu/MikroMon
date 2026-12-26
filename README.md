# MikroMon

RouterOS / OpenWrt 流量与行为监控面板。单二进制 Go 程序 + SQLite，通过 RouterOS API 采集，内置 Web UI（中/英文、8 套主题）。

## 功能

- 实时总览：接口速率、WAN 状态与延迟、在线终端、活跃应用、连接数
- 终端与应用：实时连接、Top 终端/应用、14 天历史、客户端累计流量
- 深度识别：DPI 应用分类（可自定义规则热重载）、Geo/ISP/ASN 归属（本地离线库 + 在线补查）、域名审计（可对接 AdGuard Home）
- 安全态势：高危端口、连接风暴、无 DNS 直连检测；安全事件历史；新设备（陌生 MAC）发现与信任管理；自动封禁联动；RouterOS 安全基线体检
- 路由器操作：防火墙/NAT/地址列表、WireGuard、踢连接、DHCP 静态绑定、Wake-on-LAN、Torch/Ping/Traceroute/DNS 查询、队列
- Webhook 告警：路由器离线/恢复、新设备接入推送（同类事件 5 分钟冷却），设置页可配置并发送测试
- 数据分级保留：原始样本 1 天、5 分钟粒度 7–14 天、1 小时粒度 35 天，自动清理

## 部署

### Docker（推荐）

```bash
docker run -d --name mikromon --restart unless-stopped \
  -p 8080:8080 \
  -v /path/to/data:/app/data \
  -e TZ=Asia/Shanghai \
  ghcr.io/mikesuu/mikromon:latest
```

或使用仓库内的 `docker-compose.yml`（注意把卷路径改成自己的）。打开 `http://<主机>:8080`，首次访问设置管理员密码，然后在设置里添加路由器（RouterOS API，默认端口 8728，TLS 为 8729）。

### 二进制 / .deb

从 [Releases](https://github.com/Mikesuu/MikroMon/releases) 下载对应架构的二进制或 .deb 包，运行 `./mikromon-linux-amd64` 即可，数据默认写到 `./data`。

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `MIKROMON_LISTEN` | `:8080` | HTTP 监听地址 |
| `MIKROMON_DATA` | `./data`（镜像内 `/app/data`） | SQLite 与离线库数据目录 |
| `MIKROMON_POLL_SECONDS` | `2` | 采集轮询间隔（秒，1–60） |
| `MIKROMON_OTA_PATH` | 镜像内 `/app/data/mikromon.bin` | OTA 下载二进制的落盘路径 |
| `MIKROMON_ADMIN_USER` / `MIKROMON_ADMIN_PASS` | — | 首次启动预置管理员账号（可选） |
| `MIKROMON_AUTH_DISABLED` | — | 设为 `true` 关闭 Web 登录鉴权（仅限可信内网，慎用） |
| `MIKRO_HOST` / `MIKRO_PORT` / `MIKRO_USER` / `MIKRO_PASS` | — / `8728` / `admin` / — | 首次启动从环境变量种子一台路由器（已有路由器时忽略） |
| `MIKRO_NAME` / `MIKRO_TLS` / `MIKRO_TLS_SKIP_VERIFY` | `Main MikroTik` / 按端口 / `true` | 种子路由器的名称与 TLS 选项 |
| `TZ` | — | 时区，如 `Asia/Shanghai` |

命令行参数 `-listen`、`-data` 可覆盖对应环境变量，`-version` 打印版本。

## OTA 在线升级

设置页可检查 GitHub Releases 新版本并一键升级，也可开启自动下载重启（可配 GitHub 加速前缀）。升级包下载后会校验同名 `.sha256` 资产，校验失败或缺失校验文件时拒绝安装；新二进制写入数据目录，容器入口脚本优先运行较新的 OTA 二进制。旧版本若没有 `.sha256` 资产，将无法通过 OTA 升级到带校验的版本，需手动更新镜像或二进制一次。

## 安全说明

- Web 登录：PBKDF2-HMAC-SHA256（21 万次迭代）存哈希，登录失败 IP 限流，密码至少 8 位；会话 Cookie 为 HttpOnly + SameSite=Lax，HTTPS 下带 Secure。写操作做同源（Origin/Referer）校验防 CSRF，请求体上限 1 MB。
- 路由器与 AdGuard 密码以 AES-256-GCM 加密存入 SQLite（密钥由内部 auth secret 派生），API 返回时不回显密码。
- 面板持有路由器管理凭据，请只在可信内网访问；对外暴露时务必放在 HTTPS 反向代理之后并保留登录鉴权，不要开启 `MIKROMON_AUTH_DISABLED`。
- 前端对设备名、主机名等外部可控字段做 HTML 转义，防存储型 XSS。
