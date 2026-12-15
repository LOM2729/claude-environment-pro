# Claude 环境配置与深度清理（v0.26.0 纯净专版）

**专注做好两件核心事：彻底清理 Claude 本地及隐蔽残留 + 严谨配置防漏流/不回落分流环境（附 1 分钟封号倒查）。** 支持 **macOS** 与 **Windows（含原生与 WSL）**，适配 **Mihomo / Clash Verge Rev** 与 **macOS 小火箭 `.conf`**。

[从这里开始](START-HERE.md) · [3 分钟上手指南](点我先看-3分钟上手指南.txt) · [配完必看（含微信直发版）](配完必看-日常使用注意事项.txt) · [macOS Skill](.agents/skills/claude-mac-readiness/SKILL.md) · [Windows Skill](.agents/skills/claude-windows-readiness/SKILL.md) · [深度清理与封号倒查](.agents/skills/claude-mac-readiness/references/deep-cleanup-and-ban-triage.md)

---

## 直接上手（30 秒开跑）

把本仓库或解压包用 **Codex / Cursor / Trae** 打开（务必保留隐藏的 `.agents` 文件夹），直接发下面对应一句即可：

- **① 先彻底清旧环境（换号必做）**：`先读 START-HERE.md 和对应系统 SKILL.md，帮我只读深扫本机所有 Claude 隐蔽残留，列清单等我确认后再做可逆备份隔离。`
- **② 以当前固定 IP 配环境**：`先读 START-HERE.md 和 自动配置启动提示词.txt，以我当前固定节点配置 domestic-v4 分流与防漏环境，最后跑 ban-triage 和双端出口实测。`
- **③ 封号 1 分钟倒查 / 排障**：`先读 START-HERE.md 和对应系统 SKILL.md，帮我跑一次只读 ban-triage 6 维封号倒查，定位漏洞。`

> **交付 3 条黄金口令**：① 空白 Chrome **不登右上角谷歌同步**，Claude 统一**输邮箱手填验证码直登**（别在主浏览器点邮件链接）；② 换号**绝不沿用封过旧号的旧 IP**、**严禁 `--resume` 旧会话**；③ 交机留好 `deep-trace-scan` 清理复扫、`ban-triage` 0 缺口与双端出口一致三份记录，并把 [配完必看-日常使用注意事项.txt](配完必看-日常使用注意事项.txt) 里的微信直发版发给客户。

---

## 一、两大核心能力

### 1. 深度清理（只清 Claude 相关，绝不误伤工作文件与 MCP）
- **一键只读深扫（`deep-trace-scan`）**：零联网、不读聊天正文、不输出任何密钥/邮箱原文，一次性挖出普通退出和卸载漏掉的隐蔽残留：
  - `~/.claude.json` 与数字备份（检测 `userID`、`machineID`、`oauthAccount`、`cachedGrowthBookFeatures`、全局与项目级 `mcpServers`）
  - `~/.claude/{statsig,backups,shell-snapshots,transcripts,telemetry}` 与旧 `projects` 会话桶（大目录支持单项目 UUID 分批）
  - `~/.config/claude-code`、`~/.cache/claude-cli-nodejs`、`~/.local/state/claude`
  - macOS Desktop `ByHost plist`、`ShipIt`、WebKit、HTTPStorages、Saved Application State、Cowork 服务与 Keychain 存在性
  - Windows `Roaming\Claude`、`Local\Claude`、`Local\Claude-Data`、MSIX 与中英文凭据管理器（`CredEnumerateW`）
  - VS Code / Insiders / Cursor / Windsurf / Antigravity 的 `globalStorage/anthropic.claude-code`（含 WSL）
- **多层安全护栏**：
  - 全部走同卷独立备份 → 隔离 → 对账 → 可恢复，**绝不静默硬删**；
  - 全局及项目级 `mcpServers` 强制保护（未显式授权 `configuration` 自动拦截）；
  - `plans`/`uploads` 独立剥离为 `cli-work-materials`；整根 `projects` 及 `memory/`、`<uuid>/` 深层子目录只要混入普通工作文件，**计划阶段直接提前拦截**；
  - 默认保留 `CLAUDE.md`、`skills`、`agents`、正常 MCP 与项目源码/Git；不动主浏览器谷歌账号（推荐新建「不登录谷歌账号继续」的独立空白 Chrome Profile）。

### 2. 环境配置与分流（`domestic-v4`：严防漏流与双 IP 分叉）
- **单节点锁死、绝不回落直连**：生成 `🔒 Claude 专属【固定】` 与 `🤖 其他 AI【固定】` 两个单节点组（`disable-udp: true`，不含 `DIRECT` 或自动测速）。
- **全套域名与遥测/风控三联保护**：覆盖 Anthropic 全系 + 第三方遥测（Sentry / Datadog / Statsig / Sift / Intercom / Fathom）+ Stripe Radar 与支付全套（`js/api/m/q/r.stripe.com`、`m.stripe.network`、`b.stripecdn.com`）+ Persona KYC（`withpersona.com`、`frompersona.com`、`inquiry/api.withpersona.com`）+ Anthropic 官方 IPv4 段离线展开。每个目标均为「**先拒 UDP → 固定单节点 → 失败直接 REJECT**」。
- **双层关 IPv6 + 国内离线直连**：核心与规则层全量拒 IPv6；国内网站与国内视频走本地静态离线规则集直连；末尾兜底 `MATCH` 走固定节点不回落直连；老版 v0.23.0 配置支持平滑升级。
- **可选固定出口保护**：支持 Clash 退出保护与固定 IP 锁，详见 [固定出口保护-绑定换绑卸载.txt](固定出口保护-绑定换绑卸载.txt)。

### 3. 封号 1 分钟只读倒查（`ban-triage`）
零联网综合评估 **6 大维度**：本地指纹与隐蔽残留、非官方 `ANTHROPIC_BASE_URL`/Hook、代理分流漏点（直连、双 IP 分叉、未固定单节点、前置 TCP/逻辑规则遮挡、IPv6/DNS + `sniffer` 与 TLS `client-fingerprint` 加固提醒）、CLI 出口分裂与遥测开关、浏览器 DoH/WebRTC、以及 4 项机外高发因素。

---

## 二、默认策略与边界

| 项目 | 默认策略 |
| --- | --- |
| **系统语言与系统时区** | 系统语言/输入法/键盘固定保留；配置流程中固定询问客户是否将系统时区对齐出口城市（默认保持原样，客户明确同意时才记录原值对齐；Android 拔卡仅作独立社区参考，不纳入默认流程或验收） |
| **浏览器隔离** | 优先新建「不登录谷歌账号继续」的独立空白 Chrome Profile（关 DoH、锁 WebRTC、拒定位）；换号优先干净独立邮箱直登 |
| **清理默认范围** | 仅选确认可再生缓存；历史、登录、隐蔽身份文件与非法插件清理均需只读列出后当场确认 |
| **运行依赖** | Python 3.9+；YAML 解析需 `PyYAML==6.0.3`（JSON 与小火箭 `.conf` 无需第三方库） |
| **验证边界** | macOS 隔离夹具已通过回归；Windows 原生真机与真实目标网络仍需在目标设备按流程实测；任何环境配置均不承诺“绝对免封” |

---

## 三、专题文档索引

| 主题 | 文档 |
| --- | --- |
| 深度隐蔽清理、封号 6 维倒查与 7 层环境全景 | [deep-cleanup-and-ban-triage.md](.agents/skills/claude-mac-readiness/references/deep-cleanup-and-ban-triage.md) |
| 客户端缓存/认证/卸载与浏览器隔离 | [client-cleanup.md](.agents/skills/claude-mac-readiness/references/client-cleanup.md) · [browser-cleanup.md](.agents/skills/claude-mac-readiness/references/browser-cleanup.md) |
| 代理日志、Shell 历史与非法插件排查 | [trace-and-illegal-cleanup.md](.agents/skills/claude-mac-readiness/references/trace-and-illegal-cleanup.md) |
| 标准五步配置与快速模式 | [five-step-setup.md](.agents/skills/claude-mac-readiness/references/five-step-setup.md) · [automatic-configuration.md](.agents/skills/claude-mac-readiness/references/automatic-configuration.md) |
| 分流、IPv6、UDP、小火箭与导入 | [ai-dedicated-routing.md](.agents/skills/claude-mac-readiness/references/ai-dedicated-routing.md) · [unified-ipv4.md](.agents/skills/claude-mac-readiness/references/unified-ipv4.md) · [domestic-video-udp.md](.agents/skills/claude-mac-readiness/references/domestic-video-udp.md) · [shadowrocket-domestic.md](.agents/skills/claude-mac-readiness/references/shadowrocket-domestic.md) · [proxy-import.md](.agents/skills/claude-mac-readiness/references/proxy-import.md) |
| 固定出口保护与换节点核验 | [exit-lock.md](.agents/skills/claude-mac-readiness/references/exit-lock.md) · [exit-path.md](.agents/skills/claude-mac-readiness/references/exit-path.md) · [mac-pin.md](.agents/skills/claude-mac-readiness/references/mac-pin.md) |
| 日常防封避坑与排障恢复 | [anti-ban-guide.md](.agents/skills/claude-mac-readiness/references/anti-ban-guide.md) · [incident-and-cleanup.md](.agents/skills/claude-mac-readiness/references/incident-and-cleanup.md) · [recovery-and-acceptance.md](.agents/skills/claude-mac-readiness/references/recovery-and-acceptance.md) |

---

## 开源协议与出处声明

- 基于 **LOM2729** 开源维护的 [claude-environment-check](https://github.com/LOM2729/claude-environment-check) 修订精简。
- 保留 **[GNU GPL-3.0](LICENSE)** 开源协议：任何二次分发或修改版本须保留原作者署名、原仓库链接并继续以 GPL-3.0 协议开源。
