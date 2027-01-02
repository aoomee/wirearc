<div align="center">

<img src="docs/assets/logo.svg" width="84" height="84" alt="WireArc" />

# WireArc

**轻量自托管的多协议节点中枢、可视化智能中转与 WireGuard 专线控制台**

[![CI](https://github.com/aoomee/wirearc/actions/workflows/checks.yml/badge.svg)](https://github.com/aoomee/wirearc/actions/workflows/checks.yml)
[![Release](https://img.shields.io/github/v/release/aoomee/wirearc?display_name=tag&color=007aff)](https://github.com/aoomee/wirearc/releases/latest)
[![GHCR](https://img.shields.io/badge/GHCR-aoomee%2Fwirearc-1d1d1f?logo=docker)](https://github.com/aoomee/wirearc/pkgs/container/wirearc)
[![Arch](https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-34c759)](#快速部署)

[特性](#核心特性) · [快速部署](#快速部署) · [5 分钟上手](#5-分钟快速上手) · [反向代理](#反向代理) · [中转选型](#两种中转方式怎么选) · [智能中转](#智能中转) · [双机专线](#双机专线) · [运维与构建](#运维与构建) · [文档](#文档)

</div>

---

## 核心特性

| 能力 | 说明 |
| :--- | :--- |
| **极简纯 Go 架构** | 多架构 Alpine 容器镜像（`amd64` / `arm64`），单二进制运行、零 Python 依赖、首屏直出零瀑布加载，支持 SQLite 与 PostgreSQL。 |
| **可视化智能中转** | 画布式点选搭建 `WireGuard` 隧道转发或 `公网 TCP` 转发，全面支持 `VLESS / REALITY / Trojan / SS / VMess / AnyTLS / SOCKS5`，内置主备故障转移、最低延迟、加权轮换与多厂商 DDNS。 |
| **WireGuard 双机专线** | 免 SSH 密码，双端受管 Agent 一键建立 `VLESS+REALITY → WireGuard → Shadowsocks` 端口复用专线，具备 fail-closed 异常阻断与配对态免静默重启保护。 |
| **多协议与订阅聚合** | 基于 Sing-box 可视化编排 17 种协议，一键导出 Clash Meta (Mihomo)、Sing-box、Surge、Shadowrocket、Loon、Stash、Quantumult X 订阅，内置机场聚合测速。 |
| **实时遥测与运维** | WebSocket 2 秒级速率与流量统计、精确账单周期追踪、流量限额熔断、Cloudflare 证书 / Tunnel / 优选 IP 与 Telegram Bot 告警。 |

---

## 快速部署

官方镜像 `ghcr.io/aoomee/wirearc:latest` 支持 `linux/amd64` 与 `linux/arm64`，所有数据持久化在 `/app/data`。

### Docker Compose（推荐）

适用于 **1Panel、Portainer、Dockge** 或任意 Linux 服务器，保存为 `compose.yaml` 后执行 `docker compose up -d`：

```yaml
services:
  wirearc:
    image: ghcr.io/aoomee/wirearc:latest
    restart: unless-stopped
    init: true
    environment:
      WIREARC_INITIAL_ADMIN_PASSWORD: ""
      # 同机反代时，请填写面板容器实际看到的反代对端 IP（见下方「反向代理」查询命令）
      WIREARC_TRUSTED_PROXIES: ""
    ports:
      - "127.0.0.1:7878:8080"
    volumes:
      - ./data:/app/data
    stop_grace_period: 75s
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
```

> - **端口暴露**：默认仅监听本机 `127.0.0.1:7878`，强烈建议配合 HTTPS 反向代理对外访问（WireGuard 专线与智能中转均强制要求 HTTPS / WSS）。

<details>
<summary>命令行一键拉取 / Docker Run</summary>

**拉取仓库标准编排**

```bash
mkdir -p /opt/wirearc && cd /opt/wirearc
curl -fsSL https://raw.githubusercontent.com/aoomee/wirearc/main/compose.yaml -o compose.yaml
docker compose up -d
```

**Docker Run**

```bash
mkdir -p /opt/wirearc/data

docker run -d \
  --name wirearc \
  --restart unless-stopped \
  --init \
  --stop-timeout 75 \
  -p 127.0.0.1:7878:8080 \
  -v /opt/wirearc/data:/app/data \
  --log-opt max-size=10m \
  --log-opt max-file=3 \
  ghcr.io/aoomee/wirearc:latest
```

</details>

### 环境变量

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `WIREARC_INITIAL_ADMIN_PASSWORD` | 留空（自动生成） | 首次初始化管理员 `admin` 的密码（12–72 字符）；已有数据库时忽略。 |
| `WIREARC_TRUSTED_PROXIES` | 留空 | 可信反向代理来源 IP / CIDR（逗号分隔），用于识别真实客户端 IP 与信任 `X-Forwarded-Proto: https`。 |
| `TZ` | `Asia/Shanghai` | 容器时区。 |

### 首次登录

默认管理员账号为 **`admin`**。若未在环境变量中指定初始密码，首次启动会自动生成随机高强度密码并写入 `./data/initial-admin-password`（权限 `0600`，不输出到日志）：

```bash
# 在编排目录查看
cat ./data/initial-admin-password

# 或直接从运行中的容器读取
docker exec $(docker ps --format '{{.Names}}' | grep -i wirearc | head -n1) cat /app/data/initial-admin-password
```

> 首次登录修改密码后，该初始密码文件会自动删除。

---

## 5 分钟快速上手

首次部署完成后，按下面 **5 步**即可跑通从接入 VPS 到客户端导入订阅的完整闭环：

1. **配置面板外部访问地址**：使用 HTTPS 域名登录面板，打开右上角 **「系统设置 → 基础设置」**，填入面板公网 HTTPS 地址（如 `https://panel.example.com`）并保存。
2. **添加节点并安装 Agent**：点击顶栏右侧 **`＋`** 新建节点（可按习惯放入「直连」或「落地」分组），随后在节点卡片点击 **「生成部署脚本」**，一键复制命令到对应 VPS 以 `root` 执行。数秒后节点自动上线并完成 64 位独立凭据绑定（服务名 `wirearc-agent.service`，终端快捷命令 `wa`）。
3. **启用协议并推送**：点击节点卡片的 **「编辑节点」**，展开协议卡片启用所需协议（如 `REALITY`、`SS`、`Trojan`、`VMess`、`AnyTLS` 等），点击 **「推送配置」** 下发至 VPS。
4. **（可选）搭建中转加速**：打开顶栏 **「智能中转」** → 点击 **「＋ 新建线路」** → 点选落地节点（单入口自动勾选连线、自动避开占用端口）→ 点击 **「检查变更 → 确认应用」**。数秒后状态从「同步中」变绿，线路即自动同步至订阅。
   - *小贴士*：如果你只想在客户端订阅里使用中转线路、不想暴露落地机的直连裸 IP，只需在首页把落地机拖入「落地」分组（小火箭/V2Ray 订阅默认自动隐藏落地分组直连节点），或在「订阅链接 → 订阅节点与名称」中取消勾选该落地节点即可，**中转线路不受影响**。
5. **一键导入客户端订阅**：点击首页「快捷操作 → **订阅链接**」，选择你的客户端（Clash Meta / Stash / Shadowrocket / Surge / Sing-box / Loon / Quantumult X 等），点击一键导入或复制订阅地址即可使用。

---

## 反向代理

推荐使用 NGINX / OpenResty（含 1Panel）或 Caddy 提供 HTTPS，反代至 `http://127.0.0.1:7878`，并开启 **WebSocket** 与 **关闭缓冲（SSE）**。

### 1. 填写精确的 `WIREARC_TRUSTED_PROXIES`

Docker 部署下，宿主机 NGINX 访问 `127.0.0.1:7878` 时，容器内看到的 TCP 对端通常是 **Docker 网桥网关 IP**（如 `172.17.0.1`、`172.18.0.1` 或 `192.168.x.1`），而非 `127.0.0.1`。可在 `compose.yaml` 目录执行以下命令查询实际网关 IP：

```bash
docker inspect "$(docker compose ps -q wirearc)" --format '{{range $name, $net := .NetworkSettings.Networks}}{{printf "%s: gateway=%s\n" $name $net.Gateway}}{{end}}'
```

将查到的网关 IP（如 `172.18.0.1`）填入 `compose.yaml` 的 `WIREARC_TRUSTED_PROXIES: "172.18.0.1"` 后执行 `docker compose up -d` 重建容器。

> **常见排查**：若你已通过 `https://` 域名访问面板，但签发绑定令牌或打开智能中转时提示 `HTTPS required`，说明 `WIREARC_TRUSTED_PROXIES` 未匹配反代实际来源 IP（或反代未传递 `X-Forwarded-Proto $scheme`）。请避免无脑填写超大宽泛网段，详见 [NGINX HTTPS 反代指南](docs/reverse-proxy.md)。

### 2. NGINX 配置示例

在 `http {}` 内添加 `map`：

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}
```

在你的 HTTPS `server {}` 内配置反代（单层反代请使用 `$remote_addr` 覆盖转发头，防止客户端伪造来源 IP）：

```nginx
location / {
    proxy_pass http://127.0.0.1:7878;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;

    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;

    proxy_buffering off;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}
```

---

## 两种中转方式怎么选

WireArc 同时提供 **「智能中转」** 与 **「双机专线」**，按你的实际需求二选一即可：

| 对比项 | 智能中转（`/relays`，推荐 95% 场景） | 双机专线（节点编辑内，进阶场景） |
| :--- | :--- | :--- |
| **一句话定位** | 独立转发端口 + 可视化拓扑 + 多入口自动调度 | 复用入口机现有 REALITY 端口隐蔽分流到落地 SS |
| **支持的落地协议** | 全部主流 TCP 协议（`REALITY` / `VLESS` / `Trojan` / `SS` / `VMess` / `AnyTLS` / `SOCKS5`） | 固定架构：入口 `VLESS+REALITY` → `WG` → 落地 `SS` |
| **多入口主备 / 负载均衡** | 支持（主备故障转移、最低延迟、剩余流量、额度接力、最少连接、轮询、加权轮换） | 1 对 1 绑定 |
| **DDNS 动态域名入口** | 支持（Cloudflare / 阿里云 / DNSPod / 华为云，故障自动切 IP） | 不涉及（直接使用入口机原地址） |
| **落地机未装 Agent** | 支持（可显式切换为「公网 TCP」转发独立公网 IPv4） | 不支持（需双端 Agent 绑定） |
| **入口端口与分组要求** | 自动分配空闲转发端口；**不限制分组**（直连/落地节点可自由互连、随时拖拽归组） | 不新增公网端口，直接复用入口 REALITY 端口；要求入口在「直连」、落地在「落地」 |

---

## 智能中转

通过 HTTPS 打开面板顶栏「智能中转」（`/relays`）。画布左侧为入口节点，右侧为落地节点：连 1 个入口即单线转发，连多个入口自动组成高可用调度组，一个入口也可同时分流至多个落地。

1. **三步建线**：点击「＋ 新建线路」→ 选择落地节点（若只有 1 台可用入口会自动勾选连线，多入口按勾选顺序排定主备）→ 点击「检查变更 → 确认应用」。
2. **自动避让与灵活调整**：系统自动命名线路并避开节点已有协议及 WG 占用端口；草稿中可展开「协议与端口」自定义，也可随时点「更换」切换落地或点「＋ 落地」扩展多分支。
3. **传输安全**：默认采用内核级 `WireGuard` 私网加密隧道（需两端绑定 Agent）；若落地未绑定 Agent，系统会弹窗确认后使用 `公网 TCP` 转发（需入口绑定 Agent 且落地具备独立公网 IPv4）。任一分支校验失败整批原子回滚。
4. **日常运维与策略**：选中落地卡片即可查看实时吞吐速率与 TCP 延迟曲线，一键调整主备顺序（`↑` `↓`）、重命名线路、增减或暂停入口，或展开「策略与 DDNS」配置自动切换策略（选「加权轮换」后可直接调整各入口 `1–20` 权重）与域名解析。

---

## 双机专线

适用于希望**不额外开放中转监听端口**、直接复用入口机原有 `REALITY` 端口经 WireGuard 内核隧道分流至落地机的场景：

1. 在 **落地节点 B**（分组「落地」）启用 `SS` 并点击 **推送配置**。
2. 在 **入口节点 A**（分组「直连」）启用 `REALITY` 并点击 **推送配置**。
3. 在入口节点 A 的 `REALITY` 卡片标题栏点击出站胶囊，切换为 **经 WG → SS 出站**，选择落地节点 B 并点击 **推送配置**，面板将自动完成双端密钥协商、路由守卫与健康巡检（详见 [WireGuard 双机专线架构](docs/wg-agent.md)）。

---

## 恢复备份后的 WG 转发清理

若曾恢复过早于线路创建时间的旧数据库备份，面板数据库中可能已无旧线路记录，而 VPS Agent 上仍保留着当时的透明转发规则。可一键在线扫描并定点清理：

1. 确保面板与各 VPS Agent 为 `v1.0.35` 或更高版本，且节点在线并已绑定凭据。
2. 通过 HTTPS 打开「智能中转 → 右上角 **DNS 与运维** → 清理与运维」，点击 **「一键检测」** 只读扫描全部在线节点（不影响正常业务连接）。
3. 核对结果中的节点、端口与线路 ID，仅对确认废弃的记录点击「清理残留」即可安全回收监听端口与 WG 接口。

---

## 运维与构建

```bash
# 更新面板镜像
docker compose pull && docker compose up -d

# 离线镜像导入（将 vX.Y.Z 替换为实际版本号）
docker load -i wirearc-vX.Y.Z-linux-amd64.tar.gz
docker compose up -d

# 本地源码构建
git clone https://github.com/aoomee/wirearc.git && cd wirearc
docker compose -f compose.yaml -f compose.build.yaml up -d --build
```

---

## 文档

- [NGINX HTTPS 反向代理与可信网段配置](docs/reverse-proxy.md)
- [WireGuard 双机专线架构与 Fail-Closed 机制](docs/wg-agent.md)
- [开源致谢与组件说明](docs/credits.md)
