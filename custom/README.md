# 自定义规则与私有分流规则接入说明

本目录用于存放你的个人补充规则和最高优先级强制覆盖规则，**无需公开你的私有规则链接**即可与上游 4 个仓库合并。

## 方式一：通过 GitHub Secrets 接入你的私有规则链接（推荐，不泄露链接）

在你的 GitHub 仓库中打开：**Settings → Secrets and variables → Actions → New repository secret**，按需添加以下任意 Secret（支持每行一个 URL 或英文逗号分隔多个 URL，支持 Clash YAML / Surge `.list` / Mihomo text / V2Ray `.txt` / sing-box `.json` / AdGuard / Hosts 任意格式，程序自动识别）：

| Secret 名称 | 作用 |
| :--- | :--- |
| `PRIVATE_DIRECT_URLS` | 合并到 `direct`（直连）分类 |
| `PRIVATE_PROXY_URLS` | 合并到 `proxy`（代理）分类 |
| `PRIVATE_REJECT_URLS` | 合并到 `reject`（广告/拒绝）分类 |
| `PRIVATE_FORCE_DIRECT_URLS` | **最高优先级**强制直连（可覆盖上游 `reject`/`proxy`） |
| `PRIVATE_FORCE_PROXY_URLS` | **最高优先级**强制代理（可覆盖上游 `reject`/`direct`） |
| `PRIVATE_FORCE_REJECT_URLS` | **最高优先级**强制拦截 |
| `PRIVATE_SOURCES_JSON` | 进阶：JSON 映射任意分类，例如 `{"ai": ["https://..."], "direct": ["https://..."]}` |

> **隐私保护**：构建日志与 `REPORT.md` 会自动对所有 Secret URL 脱敏，仅输出 `[secret:PRIVATE_PROXY_URLS#1]`，绝不会泄露你的原始链接。

## 方式二：本地调试私有链接（不会被 Git 提交）

在本地创建 `custom/local-secrets.json`（已加入 `.gitignore`）：

```json
{
  "direct": ["https://your-private-host/my-direct.list"],
  "proxy": ["https://your-private-host/my-proxy.yaml"],
  "reject": ["https://your-private-host/my-reject.txt"],
  "force-direct": ["https://your-private-host/must-direct.list"]
}
```

## 方式三：直接编辑本目录的 `.list` 文件

- `force-direct.list` / `force-proxy.list` / `force-reject.list`：最高优先级强制覆盖
- `extra-direct.list` / `extra-proxy.list` / `extra-reject.list`：普通补充规则
- `categories/<分类名>.list`（需手动新建 `categories/` 目录）：为任意分类（如 `ai.list`、`games.list`）追加自定义规则
