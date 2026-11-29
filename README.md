# Unified Proxy Rules（多源聚合去重分流规则库）

[![Build and Publish Unified Proxy Rules](https://github.com/aichenshidelibing/unified-proxy-rules/actions/workflows/build-rules.yml/badge.svg)](https://github.com/aichenshidelibing/unified-proxy-rules/actions/workflows/build-rules.yml)

自动聚合、深度去重、防泄漏冲突消解并发布**全平台代理分流规则集**。所有合并后的规则文件直接存放在本仓库的 [`rules/`](rules/) 目录中，**Clash / Mihomo / OpenClash / Surge / Loon / Quantumult X / Shadowrocket 统一优先使用 `.list` 格式**，同时完整兼容 `.yaml`、sing-box `.json`/`.srs`、V2Ray `.txt`/`geosite.dat`/`geoip.dat` 及可选的 `.mrs`。

---

## 聚合的 4 个上游权威仓库

| 上游仓库 | 贡献内容 |
| :--- | :--- |
| [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | 直连、代理、广告、Apple CN、Google CN、Windows 更新/隐私、GFW、GreatFire 全量域名库 |
| [Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules) | Clash 核心域名、CN/LAN/Telegram CIDR、非中国 TLD 与直连本地进程名 |
| [DustinWin/ruleset_geodata](https://github.com/DustinWin/ruleset_geodata) | AI、流媒体（YouTube/Netflix/Disney+/Spotify/TikTok 等）、游戏、FakeIP 过滤、测速、BT Tracker 等精细分类 |
| [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) | 防泄漏自定义代理/直连补充、Steam CDN、游戏下载 CDN、加密 DNS、Tailscale STUN、大陆 IPTV |

> 共聚合 **40 个全量规则分类、90 个上游数据源**，原始总计 **132 万+ 条**，经四级去重折叠与防泄漏冲突消解后精简至 **51 万+ 条有效规则**（精简率约 **61.6%**），详细明细见 [`rules/REPORT.md`](rules/REPORT.md)。

---

## 仓库目录结构（直接打开 `rules/` 即可浏览全部规则）

```text
unified-proxy-rules/
├── rules/                      # ★ 自动生成的全部合并规则（每 8 小时自动同步更新）
│   ├── clash/                  # ★ 主力推荐：通用古典 .list（Clash/Mihomo/OpenClash/Surge/Loon/QX/小火箭 全兼容）
│   │   ├── direct.list         #   国内直连（~10.9 万条）
│   │   ├── proxy.list          #   海外代理（~2.65 万条）
│   │   ├── reject.list         #   广告拦截（~22.7 万条）
│   │   ├── cnip.list           #   中国大陆 IP 段（~9,500+ 条）
│   │   ├── private.list        #   局域网域名
│   │   ├── privateip.list      #   局域网 IP 段
│   │   ├── ai.list             #   主流 AI 服务
│   │   ├── gfw.list            #   GFW & GreatFire
│   │   └── ...                 #   共 40 个完整分类 .list
│   ├── clash-domain/           # Clash / Mihomo 精简 text 格式 .list（+.example.com / CIDR，适合 domain/ipcidr 模式）
│   ├── clash-yaml/             # Clash / Mihomo YAML 格式 .yaml（兼容旧版 Clash）
│   ├── sing-box/               # sing-box Rule-Set JSON 格式 .json
│   ├── v2ray/
│   │   ├── txt/                # V2Ray / Xray 纯文本域名列表 .txt
│   │   └── ip/                 # V2Ray / Xray 纯文本 IP 列表 .txt
│   ├── REPORT.md               # 每次构建的去重、折叠、冲突统计明细表
│   └── stats.json              # 机器可读统计数据
├── config/sources.json         # 上游数据源清单与冲突优先级配置
├── custom/                     # 个人补充规则与最高优先级强制覆盖规则（详见 custom/README.md）
└── examples/                   # 开箱即用的各客户端配置模板
```

> **二进制格式兼容性**：如果你需要 `geosite.dat`、`geoip.dat`、sing-box `.srs` 或 Mihomo `.mrs`，每次自动构建也会同步发布到 [`release` 分支](https://github.com/aichenshidelibing/unified-proxy-rules/tree/release) 和 [GitHub Releases (`latest`)](https://github.com/aichenshidelibing/unified-proxy-rules/releases/tag/latest)。

---

## 订阅直链地址（以 `.list` 为例）

- **GitHub Raw（`main` 分支）**：
  `https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/clash/<分类名>.list`
- **jsDelivr CDN 加速（国内网络推荐）**：
  `https://fastly.jsdelivr.net/gh/aichenshidelibing/unified-proxy-rules@main/rules/clash/<分类名>.list`
- **Mihomo/Clash `domain`/`ipcidr` 精简 `.list`**：
  `https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/clash-domain/<分类名>.list`
- **二进制文件（`geosite.dat` / `geoip.dat` / `.srs` / `.mrs`）**：
  `https://github.com/aichenshidelibing/unified-proxy-rules/releases/download/latest/<文件名>`

### 常用 `.list` 直链速查

| 分类 | 说明 | `rules/clash/*.list` 通用直链 |
| :--- | :--- | :--- |
| `direct` | 国内直连合集 | `.../main/rules/clash/direct.list` |
| `proxy` | 海外代理合集 | `.../main/rules/clash/proxy.list` |
| `reject` | 广告与隐私拦截 | `.../main/rules/clash/reject.list` |
| `cnip` | 中国大陆 IPv4/IPv6 | `.../main/rules/clash/cnip.list` |
| `private` | 局域网私有域名 | `.../main/rules/clash/private.list` |
| `privateip` | 局域网保留 IP | `.../main/rules/clash/privateip.list` |
| `ai` | OpenAI/Claude/Gemini 等 | `.../main/rules/clash/ai.list` |
| `gfw` | GFW & GreatFire | `.../main/rules/clash/gfw.list` |
| `telegramip` | Telegram IP 段 | `.../main/rules/clash/telegramip.list` |
| `applications` | 本地直连进程名 | `.../main/rules/clash/applications.list` |

完整客户端配置模板见 [`examples/`](examples/)：
- Clash / Mihomo / OpenClash（`.list`）：[`examples/mihomo-rule-providers.yaml`](examples/mihomo-rule-providers.yaml)
- Surge / Loon / Shadowrocket / Quantumult X（`.list`）：[`examples/surge-qx-snippet.conf`](examples/surge-qx-snippet.conf)
- sing-box（`.srs` / `.json`）：[`examples/sing-box-route.json`](examples/sing-box-route.json)

---

## 核心去重与防泄漏能力

- **全格式自动解析**：兼容 `sing-box JSON`、`Clash YAML`、`Surge/OpenClash .list`、`V2Ray .txt`、通配域名（`time.*.com`）、`AdGuard ||domain^` 与 `Hosts`。
- **四级深度优化**：
  1. 归一化清洗（小写、IDNA Punycode、去注释与脏数据）
  2. 精确去重（跨 4 个仓库去重 80 万+ 条重复项）
  3. 子域名树折叠（存在 `+.example.com` 时自动剔除冗余的 `+.a.example.com` 与 `www.example.com`）
  4. IPv4 / IPv6 网段自动合并（折叠重叠与相邻 CIDR）
- **防泄漏冲突裁决**：默认按 `自定义强制覆盖 (force-*)` > `reject` > `proxy` > `direct` 裁决，同一域名或其子域同时出现在上游直连与代理中时自动偏向走代理，防止 DNS 污染。

---

## 自动更新机制（每 8 小时自动更新）

工作流 [`.github/workflows/build-rules.yml`](.github/workflows/build-rules.yml) 已配置每 8 小时自动拉取 4 个上游最新规则、重新合并去重并更新 `rules/` 目录与 Release：

```yaml
on:
  schedule:
    # UTC 00:00 / 08:00 / 16:00（北京时间 08:00 / 16:00 / 00:00）
    - cron: "0 */8 * * *"
```

同时支持手动在 **Actions → Build and Publish Unified Proxy Rules → Run workflow** 立即触发构建。

---

## 接入你自己的私有分流规则（不泄露链接）

打开仓库 **Settings → Secrets and variables → Actions → New repository secret**，按需添加以下 Secret（支持多条链接换行或逗号分隔，任意格式自动识别，日志与报告自动脱敏）：

| Secret 名称 | 合并目标 |
| :--- | :--- |
| `PRIVATE_DIRECT_URLS` | 合并到 `direct` |
| `PRIVATE_PROXY_URLS` | 合并到 `proxy` |
| `PRIVATE_REJECT_URLS` | 合并到 `reject` |
| `PRIVATE_FORCE_DIRECT_URLS` | 最高优先级强制直连 |
| `PRIVATE_FORCE_PROXY_URLS` | 最高优先级强制代理 |
| `PRIVATE_FORCE_REJECT_URLS` | 最高优先级强制拦截 |
| `PRIVATE_SOURCES_JSON` | 进阶：JSON 映射任意分类 |

更多本地规则自定义方式见 [`custom/README.md`](custom/README.md)。

---

## 本地运行与测试

```bash
# 运行单元测试（无需联网）
PYTHONPATH=src python -m unittest discover -s tests -v

# 拉取全量上游并本地构建
PYTHONPATH=src python -m rule_merger build --output dist --cache-ttl 3600

# 校验构建结果
PYTHONPATH=src python -m rule_merger verify --output dist
```
