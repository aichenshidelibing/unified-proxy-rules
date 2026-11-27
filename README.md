# Unified Proxy Rules（多源聚合去重分流规则库）

[![Build and Publish Unified Proxy Rules](https://github.com/aichenshidelibing/unified-proxy-rules/actions/workflows/build-rules.yml/badge.svg)](https://github.com/aichenshidelibing/unified-proxy-rules/actions/workflows/build-rules.yml)

自动聚合、深度去重、防泄漏冲突消解并编译发布**全平台代理分流规则集**。通过 **GitHub Actions 每 8 小时自动拉取构建**，支持隐私安全地接入你的个人私有规则链接（日志与报告自动脱敏，永不泄露）。

---

## 聚合的 4 个上游权威仓库

| 上游仓库 | 贡献内容 |
| :--- | :--- |
| [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | 直连、代理、广告、Apple CN、Google CN、Windows 更新/隐私、GFW、GreatFire 全量域名库 |
| [Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules) | Clash 核心域名、CN/LAN/Telegram CIDR、非中国 TLD 与直连本地进程名 |
| [DustinWin/ruleset_geodata](https://github.com/DustinWin/ruleset_geodata) | AI、流媒体（YouTube/Netflix/Disney+/Spotify/TikTok 等）、游戏、FakeIP 过滤、测速、BT Tracker 等精细分类 |
| [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) | 防泄漏自定义代理/直连补充、Steam CDN、游戏下载 CDN、加密 DNS、Tailscale STUN、大陆 IPTV |

> 共聚合 **40 个全量规则分类、89 个上游数据源**，并可随时通过 GitHub Secrets 或 `custom/` 叠加你自己的规则。

---

## 核心功能亮点

- **零依赖纯 Python 引擎**：仅使用 Python 3.10+ 标准库，本地与 GitHub Actions 开箱即用。
- **全格式自动解析**：自动识别 `sing-box JSON`、`Clash/Mihomo YAML`、`Surge/Loon/QX/OpenClash .list`、`V2Ray .txt`（`full:`/`domain:`/`keyword:`/`regexp:`/`@attr`）、通配域名（如 `time.*.com`）、`AdGuard ||domain^`、`Hosts` 与纯 IP/CIDR，接入个人规则无需转格式。
- **四级深度去重与优化**：
  1. **归一化清洗**：统一小写、去尾点与注释、中文域名转 IDNA Punycode、过滤无效条目。
  2. **精确去重**：消除多仓库完全重复的域名、IP、进程与端口规则。
  3. **子域名树折叠**：已有 `+.google.com` 时自动剔除冗余的 `+.mail.google.com` 和 `www.google.com`。
  4. **IPv4 / IPv6 网段合并**：自动合并相邻与重叠 CIDR（如 `1.0.0.0/24` + `1.0.1.0/24` → `1.0.0.0/23`）。
- **去污染 / 防泄漏冲突裁决**：
  - 默认优先级：`自定义强制覆盖 (force-*)` > `Reject（广告）` > `Proxy（代理）` > `Direct（直连）`
  - 同一域名或其子域同时出现在直连与代理源时，自动从 `direct` 中移除，避免 DNS 污染与规则打架。
- **全平台产物一键输出**：
  - **Mihomo / Clash Meta / OpenClash**：`.mrs`（稳定文件名：`direct.mrs` / `proxy.mrs` / `reject.mrs` / `cnip.mrs` 等，混合分类额外生成 `*_ip.mrs`）、`.yaml`、`text/.list`
  - **sing-box**：`.srs`（二进制）、`.json`（Rule-Set v2）
  - **V2Ray / Xray**：内置纯 Python Protobuf 编译器生成 `geosite.dat`、`geoip.dat` 与 `.txt`
  - **Surge / Loon / Quantumult X / Shadowrocket**：标准古典 `.list`（IP 规则自动附带 `,no-resolve`）

---

## 自动更新机制（每 8 小时一次）

工作流文件 [`.github/workflows/build-rules.yml`](.github/workflows/build-rules.yml) 已配置为 **每 8 小时自动运行一次**：

```yaml
on:
  schedule:
    # UTC 00:00 / 08:00 / 16:00（北京时间 08:00 / 16:00 / 00:00）
    - cron: "0 */8 * * *"
```

同时支持另外两种触发方式：
- **推送触发**：向 `main` 分支修改 `config/`、`custom/`、`src/` 或工作流文件时自动重新构建。
- **手动触发**：在 GitHub 仓库 **Actions → Build and Publish Unified Proxy Rules → Run workflow** 点击运行，还可临时切换冲突模式（`subdomain` / `exact` / `none`）。

> 如需修改更新频率，直接编辑 [`.github/workflows/build-rules.yml`](.github/workflows/build-rules.yml) 中的 `cron` 表达式即可（例如每 6 小时改为 `0 */6 * * *`，每天一次改为 `0 20 * * *`）。注：GitHub Actions 定时任务高峰期可能有几分钟延迟，属平台正常现象。

---

## 接入你自己的私有分流规则（不泄露链接）

无需把你的私有链接写进仓库代码！打开仓库 **Settings → Secrets and variables → Actions → New repository secret**，按需添加以下 Secret（支持多条 URL 换行或逗号分隔，自动识别任意规则格式）：

| Secret 名称 | 说明 |
| :--- | :--- |
| `PRIVATE_DIRECT_URLS` | 合并到 `direct`（直连） |
| `PRIVATE_PROXY_URLS` | 合并到 `proxy`（代理） |
| `PRIVATE_REJECT_URLS` | 合并到 `reject`（广告拦截） |
| `PRIVATE_FORCE_DIRECT_URLS` | **最高优先级**强制直连（覆盖上游 `proxy`/`reject`） |
| `PRIVATE_FORCE_PROXY_URLS` | **最高优先级**强制代理（覆盖上游 `direct`/`reject`） |
| `PRIVATE_FORCE_REJECT_URLS` | **最高优先级**强制拦截 |
| `PRIVATE_SOURCES_JSON` | 进阶：JSON 映射任意分类，如 `{"ai": ["https://..."], "proxy": ["https://..."]}` |

> **脱敏保障**：运行日志、报错信息及 `REPORT.md` 均只显示 `[secret:PRIVATE_PROXY_URLS#1]`，绝不输出原始链接。更多本地自定义方式见 [`custom/README.md`](custom/README.md)。

---

## 客户端订阅与直链地址

每次构建会自动发布到干净的 **`release` 分支** 以及 **`latest` Release**（附带最新去重明细表 `REPORT.md` 与 `SHA256SUMS.txt`）。

### 直链模板

- **GitHub Raw**：`https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/release/<路径>`
- **jsDelivr CDN 加速**：`https://fastly.jsdelivr.net/gh/aichenshidelibing/unified-proxy-rules@release/<路径>`
- **GitHub Releases（二进制大文件推荐）**：`https://github.com/aichenshidelibing/unified-proxy-rules/releases/download/latest/<文件名>`

### 产物目录结构（`release` 分支）

```text
release/
├── mihomo/
│   ├── mrs/          # 二进制 .mrs（推荐 Mihomo / OpenClash，含 direct.mrs / proxy.mrs / reject.mrs / cnip.mrs 等）
│   ├── yaml/         # YAML 规则集（domain / ipcidr / classical）
│   └── text/         # Mihomo text 格式
├── sing-box/
│   ├── srs/          # 二进制 .srs（推荐 sing-box）
│   └── json/         # sing-box Rule-Set JSON (v2)
├── v2ray/
│   ├── geosite.dat   # V2Ray / Xray 域名数据库
│   ├── geoip.dat     # V2Ray / Xray IP 数据库（含 CN / PRIVATE / TELEGRAM / NETFLIX 别名）
│   ├── txt/          # V2Ray 纯文本域名列表
│   └── ip/           # 纯文本 CIDR 列表
├── surge/
│   └── *.list        # Surge / Loon / Quantumult X / Shadowrocket 标准规则
├── REPORT.md         # 每次构建的去重、折叠与冲突统计报告
├── stats.json        # 机器可读构建统计
└── SHA256SUMS.txt    # 二进制文件 SHA256 校验值
```

### 全量 40 个规则分类一览

- **核心分流**：`reject`、`proxy`、`direct`、`gfw`、`cn`、`cn-lite`、`tld-not-cn`、`private`、`privateip`、`cnip`、`applications`
- **常用服务与 AI**：`ai`、`telegramip`、`apple`、`apple-cn`、`google`、`google-cn`、`microsoft-cn`
- **流媒体**：`youtube`、`netflix`、`netflixip`、`disney`、`appletv`、`primevideo`、`max`、`spotify`、`tiktok`、`bilibili`、`media`、`mediaip`
- **游戏与网络工具**：`games`、`games-cn`、`steam-cdn`、`game-download-cdn`、`encrypted-dns`、`tailscale-stun`、`talkatone`、`fakeip-filter`、`networktest`、`trackerslist`

开箱即用的客户端配置模板见 [`examples/`](examples/)：
- Mihomo / OpenClash：[`examples/mihomo-rule-providers.yaml`](examples/mihomo-rule-providers.yaml)
- sing-box：[`examples/sing-box-route.json`](examples/sing-box-route.json)
- Surge / Loon / Shadowrocket / Quantumult X：[`examples/surge-qx-snippet.conf`](examples/surge-qx-snippet.conf)

---

## 本地运行与测试

```bash
# 运行全部单元测试（无需联网）
PYTHONPATH=src python -m unittest discover -s tests -v

# 仅构建本地 custom/ 规则（离线验证）
PYTHONPATH=src python -m rule_merger build --local-only --output dist

# 拉取全量上游规则并在本地构建（--cache-ttl 3600 缓存下载 1 小时）
PYTHONPATH=src python -m rule_merger build --output dist --cache-ttl 3600

# 仅构建指定分类
PYTHONPATH=src python -m rule_merger build --categories direct,proxy,reject,cnip --output dist

# 校验产物与 geosite.dat / geoip.dat 完整性
PYTHONPATH=src python -m rule_merger verify --output dist
```

> Windows PowerShell 下将 `PYTHONPATH=src` 替换为 `$env:PYTHONPATH="src";` 即可。
