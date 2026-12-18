# xray-panel-server

无头（Headless）纯 Server 模式 Xray / Nginx / WireGuard 控制面 API 服务与 CLI 工具，专为与桌面控制端 `xray-panel-desktop` 通过 SSH 隧道或加密通道对接而设计。

## 核心特性

- **无前端零公网后台暴露**：默认仅监听 `127.0.0.1:8082`，无需向公网开放后台登录页，推荐由 `xray-panel-desktop` 通过 SSH `direct-tcpip` 隧道安全访问。
- **纯 Server 模式**：移除 legacy 客户端模式及直连代理分支，专注于 VLESS / Trojan / WireGuard 中转入站、多出站落地（Direct / SOCKS5 / WireGuard / Trojan / VLESS / VMess）、路由与订阅下发。
- **静态 SHA-256 Bearer API Token 认证**：
  - 使用 `xrp_<48 chars>` Token，数据库仅保存 SHA-256 哈希，明文仅在签发时展示一次。
  - 仅接受 `Authorization: Bearer <token>`（显式拒绝 URL Query 参数中的 Token 凭证）。
  - 滑动窗口 IP 失败限流（429 `RATE_LIMITED`）防暴力枚举。
  - 支持配置文件静态 `auth.bootstrap_tokens` 与 CLI/API 动态签发、吊销和删除。
- **OpenAPI 3.0 契约**：完整 REST API 定义位于 [`api/openapi.yaml`](api/openapi.yaml)，所有接口统一返回 `{ success, data, error }` JSON 包裹结构。
- **xhttp path 固定前缀 `/x/`**：入站 path 与优选域名 path 覆盖都归一化到 `/x/` 下（填 `abc` 或 `/abc` 存 `/x/abc`，留空随机生成 `/x/<8位hex>`），方便 CDN Cache Rules 按 `/x/` 前缀一刀 Bypass 禁缓存；ws path、grpc serviceName 不受影响。
- **动态订阅路由与配置校验**：支持管理后台热修改 `sub_path` 即时生效；应用 Xray 配置前先执行 `xray -test -c` 校验，再同步受控 Nginx 配置（含泛域名通配符证书匹配）。

## 快速构建

需要 Go `1.22+`：

```bash
# 本地构建
make build

# 交叉编译 Linux release 二进制产物 (bin/xray-panel-server-linux-amd64 & arm64)
make release

# 本地一键构建并打包 tar.gz + sha256（输出到 dist/）
make package
# 或按需指定架构与版本：
./scripts/build.sh --arch both --version v0.1.0 --out dist --package

# 运行单元测试与接口测试
make test
```

## GitHub Actions 自动构建（`nxovaeng/apiserver`）

仓库已内置 3 套 GitHub Actions 工作流（位于 `.github/workflows/`）：

- [`ci.yml`](.github/workflows/ci.yml)：向 `main` 分支推送或提交 PR 时自动运行 `gofmt` 检查、`go vet ./...`、`go test -race -count=1 ./...`，以及 `linux/amd64` + `linux/arm64` 交叉编译校验。
- [`release.yml`](.github/workflows/release.yml)：推送 `v*` 标签（如 `git tag v0.1.0 && git push origin v0.1.0`）或在 Actions 页面手动触发时自动运行测试、交叉打包，并发布 GitHub Release（同时附带单文件二进制、`apiserver-<version>-linux-<arch>.tar.gz` 与 `.sha256` 校验文件）。
- [`build-flexible.yml`](.github/workflows/build-flexible.yml)：手动按需选择构建架构（`both` / `amd64-only` / `arm64-only`）、是否跑测试、是否创建 Pre-release。

## 服务器安装与运维

使用一键脚本 [`scripts/install.sh`](scripts/install.sh) 部署为系统服务 `xray-panel-server.service`（未指定 `--bin` 时默认从 `nxovaeng/apiserver` 最新 Release 下载）：

```bash
# 在线一键安装（需先在 GitHub Releases 发布过至少一个版本；请使用管道传给 sudo bash）
curl -fsSL https://raw.githubusercontent.com/nxovaeng/apiserver/main/scripts/install.sh | sudo bash -s -- install

# 使用本地编译二进制安装（自动安装 Xray-core、Nginx、生成 config.yaml、创建初始 Token 并注册 systemd）
sudo bash scripts/install.sh install --bin ./bin/xray-panel-server-linux-amd64

# 升级二进制
sudo bash scripts/install.sh update --bin ./bin/xray-panel-server-linux-amd64

# 更新 GeoIP / GeoSite 数据库
sudo bash scripts/install.sh update-geo

# 查看服务状态 / 卸载（传入 --purge 会同时删除 /opt/xray-panel）
sudo bash scripts/install.sh status
sudo bash scripts/install.sh uninstall
```

## CLI 命令参考

```bash
# 启动无头 API 服务
xray-panel-server server --config /opt/xray-panel/config.yaml

# Token 管理（纯 stdout 输出，可安全脚本化）
xray-panel-server token create --name "macbook" --days 365 --config /opt/xray-panel/config.yaml
xray-panel-server token list --config /opt/xray-panel/config.yaml
xray-panel-server token revoke --id <token-id> --config /opt/xray-panel/config.yaml
xray-panel-server token revoke --id <token-id> --purge --config /opt/xray-panel/config.yaml

# Nginx 同步 / 重载 / 为面板生成 HTTPS 反代配置
xray-panel-server nginx sync --config /opt/xray-panel/config.yaml
xray-panel-server nginx reload --config /opt/xray-panel/config.yaml
xray-panel-server nginx panel -d panel.example.com -cert /path/fullchain.cer -key /path/key.key

# 版本信息
xray-panel-server version
```

## 配置文件说明

参考 [`conf/config.yaml.example`](conf/config.yaml.example)：

- `server.listen`: 默认 `"127.0.0.1:8082"`，SSH 隧道模式下保持回环地址即可。
- `auth.bootstrap_tokens`: 可选静态引导 Token 列表（格式 `xrp_...`）。
- `auth.fail_limit` / `auth.fail_window_minutes`: IP 认证失败限流阈值与滑窗分钟数。
- `nginx.config_dir` / `nginx.cert_dir` / `nginx.stream_dir` / `nginx.main_config`: Nginx HTTP 站点配置（`/etc/nginx/conf.d`，内网 8443）及 ACME 证书目录（acme.sh cert-home + 上传证书落盘；手填证书路径不受此目录限制，任意绝对路径均可，保存时校验证书与私钥配对），stream SNI 配置目录（`/etc/nginx/stream.d`，生成 `xray-panel-stream.conf`），以及主配置路径（默认 `/etc/nginx/nginx.conf`，stream include 检测与受管标记块修复的目标文件）。

## SSH 隧道接入（服务端要求与排查）

`xray-panel-desktop` 使用标准 SSH `direct-tcpip` 通道（等效于进程内免端口的 `ssh -L`）经由服务器自带 **OpenSSH (`sshd`)** 转发访问远端 `127.0.0.1:8082`，因此：

1. **无需在服务端额外安装或运行隧道程序**，也无需对公网放行 `8082` 端口（只需 `22` 端口的 SSH 正常可连）。
2. **检查 `/etc/ssh/sshd_config`**：部分安全加固系统或云厂商镜像会关闭转发，请确保：
   ```text
   AllowTcpForwarding yes
   # 不要设置 DisableForwarding yes
   # 如配置过 PermitOpen，需允许 127.0.0.1:8082（默认不限制）
   ```
   修改后重载 SSH 服务：`systemctl reload sshd`（Ubuntu/Debian 为 `systemctl reload ssh`）。
3. **准备 SSH 登录凭据与 API Token**：
   - 将桌面端私钥对应的公钥写入服务端对应用户的 `~/.ssh/authorized_keys`（或确认开启 `PasswordAuthentication yes`）。
   - 确保桌面端 Profile 中的 **远端监听地址:端口** 与服务端 `config.yaml` 的 `server.listen`（默认 `127.0.0.1:8082`）一致，并填入 `install.sh` 或 `xray-panel-server token create` 生成的 `xrp_...` Token。

## 无法访问 / Token 丢失恢复

桌面端连不上、Token 丢失或被吊销时，只要还能 SSH 登录服务器，就能在本机命令行新建 Token，不需要重装：

```bash
sudo /usr/local/bin/xray-panel-server token create --name recovery
```

- 配置文件自动查找（`conf/config.yaml` 或 `/opt/xray-panel/config.yaml`），一般不用带 `--config`；非默认位置才加 `--config <路径>`。
- 新 Token 明文**只显示一次**，请立即保存并填回桌面端 Profile；默认永久有效，限时加 `--days <天数>`。
- 新建**不会自动吊销旧 Token**：确认新 Token 可用后，用 `token list` 查看、`token revoke --id <id>` 吊销旧的（同加 `sudo` 与二进制全路径）。
- 若连 SSH 也无法登录，则只能走云厂商控制台/VNC 等带外通道，本程序没有其他后门。

## Nginx 与共用 443 端口说明

1. **当前生成机制（stream SNI 模式）**：[`internal/nginx`](internal/nginx/templates.go) 在 `stream_dir` 生成**单个** `xray-panel-stream.conf`：`map $ssl_preread_server_name` 按 SNI 分流，节点域名直通 Xray 的 `127.0.0.1:<port>`（Xray 自己终结 TLS，见下），面板 / 订阅 / API / 测速域名转到内网 HTTP `127.0.0.1:8443`。面板里加一个入站，Apply 时自动重生成这一个文件，**不用手改 `nginx.conf`**。
   - **前置要求**：Nginx 须带 `--with-stream` 与 `--with-stream_ssl_preread_module`（Debian/Ubuntu 执行 `sudo apt install libnginx-mod-stream`，`install.sh` 会尝试自动安装、失败只警告不中断；`nginx -V` 核对，动态模块还须经 `modules-enabled/*.conf` 的 `load_module` 加载）；主 `nginx.conf`（`nginx.main_config`，默认 `/etc/nginx/nginx.conf`）顶层须有 `stream { include /etc/nginx/stream.d/*.conf; }`，否则 stream 文件不会被加载。缺失时启用订阅/API 反代的响应会带警告，并指向桌面端「预览并修复 nginx.conf」：后端接口 `GET /api/v1/nginx/stream-include`（状态 `ready|missing|conflict|unknown`）、`GET .../preview`（只预览 diff 不写文件）、`POST .../apply`（幂等写入受管标记块 `# BEGIN/END xray-panel managed stream`，或往现有 `stream` 块插带标记的 include 行；改前备份 `<main_config>.bak.<时间戳>`，同目录临时文件 `nginx -t -c` 校验通过后原子替换并 reload，校验失败回滚不改原文件）。手动写了等价 include 视为已就绪不重复写；主配置里已有 `http` server 或非受管 `stream` server 占用 443 时判定冲突并拒绝自动修改（被 include 的其他文件不扫描，只给警告，靠 `nginx -t` 兜底）。
   - **Xray 侧**：绑定了域名 + 证书的入站改为 `security: tls`（`serverName` 为该入站域名，ALPN 按传输写死且与订阅一致：xhttp/gRPC 为 `h2`，ws 为 `http/1.1`；`type=cdn` 的域名还会生成 `sockopt.trustedXForwardedFor=[CF-Connecting-IP]` 取真实 IP），监听恒为 TCP `127.0.0.1:<port>`（端口 0/随机自动分配，手动端口与已有入站及 `api_port` 查重复）。没有域名的入站同为回环 TCP（`security: none`，经隧道/本地反代接入）。WireGuard 入站监听 `::` 双栈 UDP。
2. **与现有站点共用 443**：`stream` 占了 443，任何 `http` server 都不能再 `listen 443`，只能走内网 `8443` 再由 stream 转发。
   - **节点域名与订阅 / API / 测速域名必须不同**：一个 SNI 只能去一个地方，同名会在 Apply 时报错。订阅与 API 可以共用一个域名（都去 `8443`，在同一个文件里合并）。
   - **同域名且已有手写配置文件**：出于安全考虑，本程序不会覆盖首行没有 `# Managed by Xray Panel` 标记的既有配置文件；此时请勿在入站中绑定该域名，改为在入站设置 **自定义 SNI**。
2.5 **全局前置模式 `front_mode = stream | http`**（设置 `front_mode`，默认 `stream`）：同一台机只有一个公网 443，两种模式整机二选一，不做入站级混搭。
   - `stream`（默认，现状）：如上，TLS 端到端、Xray 自终结，适合无手动站点的专用机。
   - `http`（显式 opt-in）：Nginx 在 `conf.d/<域名>.conf` 的 http server 内终结 TLS（`listen 443 ssl` + `http2 on`，证书取域名记录 / `cert_domain_id` 匹配结果），按 location 分流——xhttp 与 grpc 走 `grpc_pass grpc://127.0.0.1:<port>`（上游 h2c，`grpc_read/send_timeout 2h`、`grpc_buffer_size 64k`、`client_max_body_size 0`），ws 走 `proxy_pass` + Upgrade 长超时；Xray 入站改为 `security: none` 回环明文，真实 IP 靠 `trustedXForwardedFor` 还原（直连信任 `X-Forwarded-For`，CDN 域名 `CF-Connecting-IP` 优先 + `X-Forwarded-For`）。订阅 / API / 面板 / 测速 location 合并进同一域名 server，**可与节点同域名共存**（同名禁令仅 stream 模式保留）；同域名多入站靠不同 path/serviceName 区分，互为前缀的 path/serviceName 在保存与生成时都会被拒绝。手动 location 写在 `# BEGIN/END xray-panel managed locations` 标记**外**会被保留，标记内是生成区不要手改；手动已有同域名 443 server 时拒绝接管、不会覆盖。前置要求：Nginx 带 `--with-http_grpc_module` 与 http2 模块（`nginx -V` 核对，预检接口会查）。订阅链接在两种模式下完全一致，切换不用换链接；CDN 侧清单不变（橙云、Full (Strict)、开 gRPC、`/x/` Bypass、HTTP/2 to origin），只是回源落点从 stream 443 变 http 443、源站证书由 Nginx 出示。
   - **切换是单次事务**：`GET /api/v1/nginx/front-mode/precheck?target=http` 先出结构化预检报告（绑域名入站证书、path 前缀冲突、手动同域名 443 冲突、grpc/stream 模块、443 冲突口径按目标模式反转、手动 stream 条目 / 手动 location 丢失警告、文件增删预览），`POST /api/v1/nginx/front-mode/switch` 带预览信息执行：生成新文件集 → 临时目录组装 `nginx -t` → 原子替换 → 重启 Nginx（443 监听类型变化不能靠 reload 换 socket）+ 重启 Xray，任一步失败回滚文件集、`front_mode` 与 Xray 旧配置。切到 http 时 stream 受管路由与 443 server 被移除、手动 map 条目保留（无 server 引用时警告）；切回 stream 为逆操作，标记外手动 location 将丢失（预检会警告，请先导出）。`PUT /settings` 改 `front_mode` 走同一事务；Apply 的脏检查包含已应用模式。证书续期：新签发默认 reload 命令为 `systemctl reload nginx; systemctl restart xray`（stream 模式 Xray 自终结 TLS、不重读证书，须重启才换新证；http 模式多一次重启无碍），可在签发表单或域名页 acme 管理区逐域名改（仅 reload nginx / 自定义，保存走 `--install-cert` 并立即执行一次）；存量证书不自动改。acme 管理区按帐户列出续期条目（与面板记录对照已关联/仅 acme/仅面板）、移除停续期（`--remove`，文件默认保留，可选删面板记录/删 cert-home 内文件）。多帐户：每帐户独立 config-home/cert-home（`cert_dir/accounts/<slug>`）与续期 cron，DNS 凭据只存各帐户 `account.conf`，默认帐户保持原布局。
3. **多优选域名与传输档位**：入站可挂多个 `endpoints`（只变优选地址/端口/mode；SNI 恒为入站实际域名、Path 恒为入站 path、Host 按传输派生——xhttp 留空取 SNI、ws 等于 SNI 域名，均不可按 endpoint 修改），订阅（base64/plain/json/clash）按启用 endpoint 一条一条展开，无 endpoint 时回落 SNI 域名:443 单链接。xhttp `mode` 由客户端按 endpoint 选择（`packet-up` 默认 / `stream-up` / `stream-one`，空=packet-up；非 xhttp 的 endpoint 带 mode 会被拒绝），服务端入站恒 `mode: auto` 三种全接受，同一入站可 CDN 条目 packet-up 与直连条目 stream-up/one 并存；xhttp 链接带固定 XMUX 预设（`extra.xmux` / Clash `reuse-settings`，maxConnections=3、hMaxRequestTimes=600-900、hMaxReusableSecs=1800-3000），服务端配置不带 xmux。Xray API 端口默认 `61085`（`xray.api_port`），入站随机/手动端口都会避开它。
4. **从旧 HTTP 反代版升级**：下一次 Apply 会自动删掉节点域名旧的 `conf.d/<域名>.conf`（http 443），并把有域名的入站改成 Xray TLS 终结 + TCP 回环端口。升级前确认：有域名的入站都有证书（无证书的域名入站 Apply 会报错），且 `nginx.conf` 已加 `stream` include。升级后验证：`openssl s_client -connect <IP>:443 -servername <节点域名>` 应返回该域名的证书，空闲 2 分钟不断连。

## 目录结构

```text
xray-panel-server/
├── api/openapi.yaml           # OpenAPI 3.0 接口契约
├── cmd/server/main.go         # CLI 与服务端入口
├── conf/config.yaml.example   # 配置模板
├── internal/
│   ├── api/                   # Gin 路由、Bearer/限流中间件、v1 handler、SSE 与 workers
│   ├── config/                # YAML 配置加载
│   ├── database/              # SQLite 初始化、迁移与种子数据
│   ├── dto/                   # 请求/响应数据传输对象
│   ├── geodata/               # geosite.dat / geoip.dat 解析
│   ├── logger/                # 日志封装
│   ├── models/                # GORM 数据模型与默认设置/路由预设
│   ├── nginx/                 # Nginx 前置模式生成器：stream SNI（stream.d）/ http 443 location 聚合（conf.d）
│   ├── service/               # 业务逻辑（Token/User/Inbound/Outbound/Routing/Domain/WG/System/Subscription）
│   ├── system/                # 主机指标采集与 systemd 日志读取
│   ├── utils/                 # 证书解析、随机值、分享链接解析
│   ├── wireguard/             # 内核 WireGuard 管理、环境检测与运行时统计
│   └── xray/                  # 纯 Server 模式 Xray config.json 生成与 gRPC 流量统计
├── scripts/install.sh         # 安装 / 升级 / 卸载 / GeoData 更新脚本
├── Makefile
└── go.mod
```
