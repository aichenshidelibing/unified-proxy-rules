# Unified Proxy Rules（多源聚合去重细粒度分流规则库）

[![Build and Publish Unified Proxy Rules](https://github.com/aichenshidelibing/unified-proxy-rules/actions/workflows/build-rules.yml/badge.svg)](https://github.com/aichenshidelibing/unified-proxy-rules/actions/workflows/build-rules.yml)

自动聚合、深度去重、防泄漏冲突消解并发布**全量 `.list` 细粒度代理分流规则集**。所有合并后的规则文件**全部统一为展开的 `.list` 单文件发布（零压缩包、不生成 `.mrs` / `.srs` / `.dat` 二进制文件）**，开箱即用兼容 **Clash / Mihomo / OpenClash / Surge / Loon / Quantumult X / Shadowrocket**。

---

## 聚合的权威上游仓库

| 上游仓库 | 贡献内容 |
| :--- | :--- |
| [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | 直连、代理、广告、Apple CN、Google CN、Windows 更新/遥测、GFW、GreatFire 全量域名库 |
| [Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules) | Clash 核心域名、CN/LAN/Telegram CIDR、非中国 TLD 与直连本地进程名 |
| [DustinWin/ruleset_geodata](https://github.com/DustinWin/ruleset_geodata) | AI、流媒体（YouTube/Netflix/Disney+/Spotify/TikTok 等）、游戏、FakeIP 过滤、测速、BT Tracker |
| [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) | 防泄漏自定义代理/直连补充、Steam CDN、游戏下载 CDN、加密 DNS、Tailscale STUN、大陆 IPTV |
| [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) & [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script) | 细粒度拆分源（OpenAI/Claude/Gemini/GitHub/Telegram/Twitter/Discord/Steam/Epic/PlayStation/Xbox/Nintendo/国内大厂/轻量广告与隐私拦截/海外主流 IP 段等） |

> 每次构建均启用 `--strict` 与条数严格一致性校验（0 失败源、0 空分类、报告与导出文件条数精确对齐），最新分类统计与跨分类唯一规则总数详见 [`rules/REPORT.md`](rules/REPORT.md)。

---

## ⭐ 核心大类整合包（发布页置顶，全部支持 `raw.githubusercontent.com` 直接调用）

以下 **11 个大类整合包**同步发布在 `main` 分支的 `rules/bundles/` 目录以及 [GitHub Releases (`latest`)](https://github.com/aichenshidelibing/unified-proxy-rules/releases/tag/latest) 最顶部（`00-` ~ `10-` 编号），可直接复制 `raw.githubusercontent.com` 链接调用：

| 置顶文件名 | 建议策略 | 整合内容说明 | `raw.githubusercontent.com` 直链 |
| :--- | :--- | :--- | :--- |
| **`00-china-all.list`** | `DIRECT` 直连 | **国内全量直连整合包**：国内域名(`cn`/`direct` 含 ChinaMax & MetaCubeX CN)、国内 IP(`cnip`)、局域网(`private`/`privateip`)、**国内流媒体(`china-media`)**、国内大厂、Apple/Google/Microsoft CN、国内游戏与下载 CDN、PT/BT Tracker、国内测速、**杀毒软件更新(`antivirus`，含卡巴斯基/火绒/360/金山/ESET/Bitdefender/Avast 等)** | `https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/bundles/00-china-all.list` |
| **`01-tech.list`** | `PROXY` 代理 | **科技与开发整合包**：以 GitHub 为核心，直接内置**模型市场**（HuggingFace/Civitai/Kaggle/Ollama/Replicate/OpenRouter 等）与 **Skill/MCP 市场**（SkillsMP/ClawHub/Smithery/MCP.so/Glama/Dify/n8n 等），及 GitLab、Docker、Cloudflare、AWS/Azure/GCP、Vercel、Supabase、npm/PyPI/Go/Rust、JetBrains、Linux、Notion 等 | `https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/bundles/01-tech.list` |
| **`02-ai.list`** | `PROXY` 代理 | **AI 服务整合包（不含 Google/Gemini）**：已自动剔除全部 Google & Gemini 域名，聚合 OpenAI/ChatGPT、Claude、Copilot、Perplexity、xAI/Grok、Cursor、Windsurf、Poe、DeepSeek、Groq、ElevenLabs、Suno、Manus、Midjourney、Civitai、OpenRouter、Mistral、Runway、Dify 等 | `https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/bundles/02-ai.list` |
| **`03-google-all.list`** | `PROXY` 代理 | **Google 全家桶混合整合包**：聚合 Google 主服务(`google`) + YouTube(`youtube`/`youtubemusic`) + Gemini(`gemini`) + FCM + Google IP（同时提供独立 `google.list`、`youtube.list`、`gemini.list`） | `https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/bundles/03-google-all.list` |
| **`04-telegram.list`** | `PROXY` 代理 | **Telegram 独立整合包**：已从 `social` 独立拆出，包含 Telegram 全部域名 + 全部服务器 IP 段 | `https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/bundles/04-telegram.list` |
| **`05-social.list`** | `PROXY` 代理 | **海外社交媒体整合包（不含 TG）**：已剔除 Telegram，聚合 X/Twitter、Discord、Reddit、Facebook、Instagram、Threads、WhatsApp、LINE、Slack、Zoom、Snapchat、Pinterest、LinkedIn、Bluesky、Mastodon、Signal、Medium、Substack、Patreon 等 | `https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/bundles/05-social.list` |
| **`06-crypto.list`** | `PROXY` 代理 | **加密货币整合包**：聚合 Binance、OKX、Bybit、Coinbase、Kraken、Bitget、Gate.io、KuCoin、HTX、MEXC、Upbit、Bitfinex、Hyperliquid、MetaMask、TrustWallet、Phantom、Uniswap、Polymarket、DexScreener、CoinGecko、TradingView 等 | `https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/bundles/06-crypto.list` |
| **`07-media.list`** | `PROXY` 代理 | **海外影音流媒整合包**：聚合 YouTube/Music、Netflix、Disney+、Apple TV+/Music、Prime Video、HBO Max、Hulu、Twitch、Spotify、TikTok、Emby、Plex、Crunchyroll、Paramount+、Peacock、SoundCloud、Tidal、DAZN、Abema、BBC、TVB、Viu、巴哈姆特等 | `https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/bundles/07-media.list` |
| **`08-cdn-captcha.list`** | 洁净节点 / `PROXY` | **CF + CDN + 人机验证三合一**：聚合 `cloudflare` + 各大海外 `cdn` + 各类人机验证 `captcha`，适合指定洁净/住宅 IP 节点减少人机验证弹窗 | `https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/bundles/08-cdn-captcha.list` |
| **`09-games.list`** | `PROXY` 代理 | **海外游戏平台整合包**：聚合 Steam、Epic、EA、Ubisoft、Blizzard、Riot、PlayStation、Xbox、Nintendo、HoYoverse | `https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/bundles/09-games.list` |
| **`10-nsfw.list`** | 代理 / 按需分流 | **18+ / NSFW 全量整合包**：聚合 E-Hentai/ExHentai (`ehentai`)、PlayHorny (`playhorny.com` + `nexusgamelab.net` 等)、MetaCubeX `category-porn` 全量、18Comic、PicACG、Hanime、nHentai、Kemono/Coomer、MissAV/Jable/JavDB/JavBus、OnlyFans 等 | `https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/bundles/10-nsfw.list` |

---

## 细粒度规则分类总览（239 个独立 APP 与组合总表，统一 `.list` 后缀）

> 所有分类在 `rules/clash/<分类名>.list` 下**统一使用 `.list` 后缀**。每个大类既提供**各 APP 独立 `.list`**，也提供自动去重合并后的**大类组合总表**。

| 分组 | 组合总表 | 包含独立分类（均为 `<分类名>.list`） |
| :--- | :--- | :--- |
| **国内全量直连与安全更新** | **`china-all.list`** | `direct`、`cn`、`cn-lite`、`cnip`、`private`、`privateip`、`antivirus`（卡巴斯基/火绒/360/金山/ESET/Bitdefender/Avast/Dr.Web）、`trackerslist`、`games-cn`、`steam-cn`、`steam-cdn`、`game-download-cdn`、`apple-cn`、`google-cn`、`microsoft-cn`、`iptv-cn` |
| **核心广告拦截与海外总表** | `reject` / `proxy` | `reject`、`reject-lite`、`privacy`、`httpdns-cn`、`proxy`、`gfw`、`tld-not-cn`、`applications` |
| **加密货币（交易所/钱包/DeFi/行情）** | **`crypto.list`** | `binance`、`okx`、`bybit`、`coinbase`、`kraken`、`bitget`、`gateio`、`kucoin`、`htx`、`mexc`、`upbit`、`bitfinex`、`bitflyer`、`deribit`、`crypto-com`、`hyperliquid`、`metamask`、`trustwallet`、`phantom`、`uniswap`、`ethereum`、`opensea`、`polymarket`、`dexscreener`、`coingecko`、`coinmarketcap`、`etherscan`、`tradingview` |
| **科技 / 开发（GitHub / 模型市场 / Skill 市场 / 云）** | **`tech.list`** / **`model-markets.list`** / **`skill-markets.list`** | `github`、`gitlab`、`bitbucket`、`dev`、`huggingface`、`civitai`、`kaggle`、`ollama`、`replicate`、`openrouter`、`model-markets`、`skill-markets`、`docker`、`cloudflare`、`cloudflareip`、`aws`、`azure`、`gcp`、`vercel`、`netlify`、`supabase`、`digitalocean`、`vultr`、`heroku`、`oracle`、`npmjs`、`pypi`、`golang`、`rust`、`jetbrains`、`stackoverflow`、`kubernetes`、`hashicorp`、`homebrew`、`atlassian`、`figma`、`linear`、`replit`、`sentry`、`nvidia`、`linux`、`mozilla`、`notion`、`scholar`、`wikimedia` |
| **CDN / Cloudflare / 人机验证（Captcha）** | **`cdn-captcha.list`** | `cloudflare`（CF 独立）、`cloudflareip`、`cdn`（Akamai / Fastly / CloudFront / BunnyCDN / jsDelivr / unpkg / Gcore / CDN77 等独立）、`captcha`（Turnstile / reCAPTCHA / hCaptcha / Arkose / GeeTest / DataDome / PerimeterX 等独立） |
| **AI 平台细分** | **`ai.list`** | `openai`、`claude`、`gemini`、`copilot`、`perplexity`、`xai`、`cursor`、`windsurf`、`poe`、`deepseek`、`groq`、`elevenlabs`、`suno`、`manus`、`meta-ai`、`midjourney`、`civitai`、`openrouter`、`mistral`、`cohere`、`runway`、`characterai`、`dify`、`ollama`、`replicate`、`huggingface` |
| **影音流媒与二次元** | **`media.list`** | `youtube`、`youtubemusic`、`netflix`、`netflixip`、`disney`、`appletv`、`applemusic`、`primevideo`、`max`、`hulu`、`twitch`、`spotify`、`tiktok`、`biliintl`、`bahamut`、`niconico`、`pixiv`、`paramount`、`peacock`、`crunchyroll`、`vimeo`、`soundcloud`、`deezer`、`tidal`、`pandora`、`emby`、`plex`、`dazn`、`abema`、`bbc`、`tvb`、`viu`、`kkbox`、`kktv`、`hamivideo`、`litv`、`kick`、`rumble`、`mubi`、`dailymotion`（国内：`bilibili`、`iptv-cn`） |
| **18+ / NSFW 分类** | **`nsfw.list`** | `nsfw`（含 `playhorny.com` + MetaCubeX `category-porn` 全量 + ACG/成人影音）、`ehentai`（E-Hentai / ExHentai 独立） |
| **社交媒体与即时通讯** | **`social.list`** | `telegram`、`telegramip`、`twitter`、`twitterip`、`discord`、`reddit`、`facebook`、`facebookip`、`instagram`、`threads`、`whatsapp`、`line`、`slack`、`zoom`、`snapchat`、`pinterest`、`linkedin`、`tumblr`、`bluesky`、`mastodon`、`signal`、`viber`、`kakao`、`clubhouse`、`quora`、`medium`、`substack`、`patreon`、`messenger`、`teams` |
| **科技巨头通用服务** | — | `google`、`google-cn`、`googlefcm`、`googleip`、`apple`、`apple-cn`、`icloud`、`microsoft`、`microsoft-cn`、`onedrive`、`amazon`、`paypal`、`adobe` |
| **游戏平台与下载 CDN** | **`games.list`** | `games-cn`、`steam`、`steam-cn`、`steam-cdn`、`game-download-cdn`、`epic`、`ea`、`ubisoft`、`blizzard`、`riot`、`playstation`、`xbox`、`nintendo`、`hoyoverse` |
| **国内大厂细分** | — | `wechat`、`tencent`、`alibaba`、`bytedance`、`douyin`、`baidu`、`jd`、`netease`、`xiaomi`、`huawei`、`iqiyi`、`youku` |
| **网络工具与辅助** | — | `encrypted-dns`、`fakeip-filter`、`networktest`、`speedtest`、`trackerslist`、`tailscale-stun`、`talkatone` |

---

## 仓库目录结构（纯 `.list` 展开单文件，零压缩包）

```text
unified-proxy-rules/
├── rules/                      # ★ 自动生成的全部合并规则（每 8 小时自动同步更新）
│   ├── bundles/                # ★ 11 个置顶大类整合包（00-china-all.list ~ 10-nsfw.list，可直接通过 raw.githubusercontent.com 调用）
│   ├── clash/                  # ★ 全量 239 个通用古典 .list（Clash/Mihomo/OpenClash/Surge/Loon/QX/小火箭全兼容，与有效分类严格 1:1）
│   ├── clash-domain/           # Mihomo/Clash 精简 text 格式 .list（+.example.com / CIDR，混合分类自动拆出 *_ip.list）
│   ├── REPORT.md               # 每次构建的去重、折叠、冲突、跨分类唯一总数与各目录文件数核对表
│   └── stats.json              # 机器可读统计数据
├── config/sources.json         # 上游数据源清单、组合总表与冲突优先级配置
├── custom/                     # 个人补充规则与最高优先级强制覆盖规则（详见 custom/README.md）
└── examples/                   # 开箱即用的各客户端配置模板
```

> **纯 `.list` 发布**：[`release` 分支](https://github.com/aichenshidelibing/unified-proxy-rules/tree/release) 与 [GitHub Releases (`latest`)](https://github.com/aichenshidelibing/unified-proxy-rules/releases/tag/latest) 均只发布展开的 `.list` 文件与校验元数据，不生成 `.mrs` / `.srs` / `.dat` 及任何压缩包。

---

## 订阅直链地址（全 `.list`）

- **GitHub Raw（`main` 分支，通用古典 `.list`）**：
  `https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/clash/<分类名>.list`
- **jsDelivr CDN 加速（国内网络推荐）**：
  `https://fastly.jsdelivr.net/gh/aichenshidelibing/unified-proxy-rules@main/rules/clash/<分类名>.list`
- **Mihomo/Clash `domain`/`ipcidr` 精简 `.list`**：
  `https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/clash-domain/<分类名>.list`
- **GitHub Releases 单文件 `.list`**：
  `https://github.com/aichenshidelibing/unified-proxy-rules/releases/download/latest/<分类名>.list`

完整客户端配置模板见 [`examples/`](examples/)：
- Clash / Mihomo / OpenClash（`.list`）：[`examples/mihomo-rule-providers.yaml`](examples/mihomo-rule-providers.yaml)
- Surge / Loon / Shadowrocket / Quantumult X（`.list`）：[`examples/surge-qx-snippet.conf`](examples/surge-qx-snippet.conf)
- sing-box（`.srs` / `.json`）：[`examples/sing-box-route.json`](examples/sing-box-route.json)

---

## 核心去重与防泄漏能力

- **全格式自动解析**：兼容 `sing-box JSON`、`Clash YAML`、`Surge/OpenClash .list`、`Mihomo text`、`V2Ray .txt`、通配域名（`time.*.com`）、`AdGuard ||domain^` 与 `Hosts`。
- **四级深度优化**：
  1. 归一化清洗（小写、IDNA Punycode、去注释与脏数据）
  2. 同次构建 URL 去重复用 + 跨源精确去重
  3. 子域名树折叠（存在 `+.example.com` 时自动剔除冗余的 `+.a.example.com` 与 `www.example.com`）
  4. IPv4 / IPv6 网段自动合并（折叠重叠与相邻 CIDR）
- **防泄漏冲突裁决**：默认按 `自定义强制覆盖 (force-*)` > `reject` > `proxy` > `direct` 裁决，并对 `cn` / `cn-lite` 级联剔除与 `reject`/`proxy` 冲突的域名，确保子集关系严谨且不泄漏。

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

# 拉取全量上游并严格模式本地构建
PYTHONPATH=src python -m rule_merger build --output dist --cache-ttl 3600 --strict

# 严格校验构建结果（校验 0 失败源、0 空分类、条数对齐、0 压缩包）
PYTHONPATH=src python -m rule_merger verify --output dist
```
