# 深度隐蔽清理（含 X / L 站盲区）与封号 1 分钟倒查（v0.25.0）

> **核心原则**：**清理（清过去留的雷）+ 分流配置（防以后漏流）** 是防封的一体两面。
>
> **授权边界**：
> - 🟢 **A 档（直接执行）**：`deep-trace-scan`（全维度隐蔽残留只读盘点）、`ban-triage`（封号 6 维度只读倒查），零联网、不读聊天正文、绝不输出任何密钥/令牌/账号原文。
> - 🔴 **C 档（逐项确认）**：任何隔离或清理动作必须先列出命中的具体路径、体积、影响与保留项，经用户当场确认、确认 Claude 全进程退出后，通过 `cleanup-plan → cleanup-quarantine → cleanup-reconcile` 走同卷可逆备份隔离（绝不静默硬删）。

---

## 一、一键深扫隐蔽残留（`deep-trace-scan`）

不在准备退出的 Claude 内部运行，由另一款本地助手执行：

```text
python3 <Skill>/scripts/claude_setup.py deep-trace-scan --target-alias local --out <包外私有新目录>
```
（Windows 将 `python3` 换为 `py -3`；若只看屏幕脱敏摘要，可省略 `--out`。）

### 本命令一次性挖出以下 X / L 站高频遗漏的隐蔽项

| 区域 | 常见漏点（普通卸载 / `claude logout` 清不掉） | 风险说明 | 随包可逆隔离类别（`kind` / `--allow-category`） |
| --- | --- | --- | --- |
| **CLI 身份与遥测文件** | `~/.claude.json`、`~/.claude.json.backup` / `~/.claude.json.backup.<数字>`（不匹配其他自定义 `.claude-*.json` 工作文件） | 含 `userID`、`machineID`、`oauthAccount`（旧 `accountUuid`/`organizationUuid`）、`cachedGrowthBookFeatures`、`cachedStatsigGates` | `cli-identity` / `identity`（**安全护栏：无论全局 `mcpServers` 还是项目级 `projects.*.mcpServers`，或文件无法解析时，脚本均强制拦截，必须另加 `--allow-category configuration` 并先确认保留 MCP**） |
| **CLI 隐藏缓存与快照** | `~/.claude/statsig`、`backups`、`shell-snapshots`、`transcripts`、`telemetry` | 遥测缓存、历史配置备份、终端快照可能夹带旧 IP 或旧状态 | `cli-traces` / `traces` |
| **CLI 根外隐藏目录** | `~/.config/claude-code`、`~/.cache/claude-cli-nodejs`、`~/.local/state/claude`（不动 Windows 应用安装目录 `AnthropicClaude`） | 原生版/Node 版散落状态，换号极易遗漏 | `cli-extra-traces` / `extra-traces` |
| **旧会话与大项目分批** | `~/.claude/projects/<单项目>`、`history.jsonl`、`sessions`、`tasks`、`session-env`、`file-history`、`paste-cache`、`image-cache`、`usage-data` | 旧 `.jsonl` 硬编码了旧 `accountUuid` / `organizationUuid`；**换号后切忌 `--resume`**。若 `projects` 混入非 UUID 会话文件，整根隔离会被自动拦截，必须用 `cli-project-history` 只清已识别会话桶；`plans`/`uploads` 独立归入 `cli-work-materials` 保护 | `cli-history` / `cli-project-history` / `cli-session` / `cli-materials`（仅 `paste-cache`/`image-cache`）/ `cli-reports` |
| **macOS Desktop 隐蔽项** | `~/Library/Preferences/com.anthropic.claudefordesktop.plist`、`ByHost/com.anthropic.claudefordesktop.*.plist`、`Caches/...ShipIt`、`Logs/Claude`、`WebKit/...`、`HTTPStorages/...`、`Saved Application State/...`、Cowork `/Library/LaunchDaemons/com.anthropic.cowork.vmservice.plist` | `ByHost` plist 绑硬件 UUID；ShipIt/WebKit/HTTPStorages 留有旧会话和更新缓存 | `desktop-extras` / `desktop-extras`（Cowork 系统 Daemon 需单独人工卸载） |
| **Windows 新版 Desktop & MSIX** | `%APPDATA%\Claude`、`%LOCALAPPDATA%\Claude`、`%LOCALAPPDATA%\Claude-Data\claude_pzs8sxrjxfjjc`、MSIX `Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude` | 新版安装器常落在 `Local\Claude-Data` 或 MSIX 沙盒 | `desktop-cache` / `desktop-history` / `desktop-extras` / `desktop-persistent` |
| **IDE 扩展隐藏存储** | VS Code / VS Code Insiders / Cursor / Windsurf / Antigravity 的 `User/globalStorage/anthropic.claude-code`（及 WSL `~/.vscode-server/...`） | 卸掉 CLI 和 Desktop 后，IDE 插件独立保存着旧登录和历史索引 | `ide-claude-storage` / `ide-storage` |
| **系统钥匙串 / 凭据管理器** | macOS Keychain 的 `Claude Code-credentials` 与 `Claude Safe Storage`；Windows 凭据管理器中的 Claude / Anthropic 项 | 只读扫描仅报告是否存在（绝不解密读值）；换号彻底重置时由用户本人在系统原生界面确认移除 | 系统原生界面（钥匙串访问 / 凭据管理器） |
| **浏览器深层指纹** | `claude.ai`、`anthropic.com`、`workos.com`、**`stripe.com`（Stripe Link）** 的 Cookie / `IndexedDB` / `Service Worker` / `Cache Storage` | 换号继续用旧 Profile 极易因 Stripe Link 或 IndexedDB 连坐 | **优先直接新建空白独立 Chrome Profile**，详见 [浏览器清理](browser-cleanup.md) |

---

## 二、三档清理决策矩阵（按需选档，默认保留手写资产）

**默认始终保留**：`CLAUDE.md`、`skills`、`agents`、正常开发的 `mcpServers`、项目源码及 `.git` / `.codex` / `.agents`。

| 档位 | 适用场景 | 推荐范围 | 备注 |
| --- | --- | --- | --- |
| **一档：只清缓存（默认）** | 客户端卡顿、界面异常，不换号 | `cli-cache` + `desktop-cache` | 无需额外 `--allow-category`，保留登录与历史 |
| **二档：清历史 + 缓存** | 想清空旧聊天和自动记忆，不换号 | 一档 + `cli-history`（超限改用 `cli-project-history` 分批）+ `cli-session` + `cli-reports` + `cli-logs` + `desktop-history` | 保留登录、配置与 MCP；`cli-materials`（`plans`/`uploads` 可能含唯一工作成果）单列确认，不默认打包 |
| **三档：彻底换号清洗** | 旧号被封 / 切全新环境重新起号 | 二档 + `cli-login` + `cli-traces` + `cli-identity`（含 `mcpServers` 时强制需 `configuration` 二次授权并先导出 MCP）+ `cli-extra-traces` + `desktop-extras` + `ide-claude-storage` + 人工清钥匙串/凭据 + **新建空白 Chrome Profile** + **更换干净出口 IP** | `desktop-persistent`（可能含本地 Desktop/Cowork 工作资料）与 `cli-materials` 单独确认后再动；**同时跑 [环境痕迹与非法工具排查](trace-and-illegal-cleanup.md)**；**新号上线严禁 `--resume` 旧会话** |

> **实操铁律**：
> 1. 动手前先停掉全部 Claude Desktop、终端 CLI、IDE Claude 扩展及后台进程（新版 `scoped_cleanup.py` 会自动检测原生版版本号进程及 `/claude/versions/`，但共享 Node 进程仍需人工确认）。
> 2. 每次隔离前 `cleanup-plan` 会自动校验同卷剩余空间（原数据 + 元数据 + 32 MiB 余量）；macOS 采用 `renamex_np(RENAME_EXCL)` 防止竞态覆盖；每批隔离后执行 `cleanup-reconcile` 对账，恢复前必须先对账且绝不覆盖新生成文件。
> 3. **WSL 独立核算**：Windows 原生清理覆盖不到 WSL 里的 `~/.claude`、`~/.claude.json` 和 `~/.vscode-server`，若用 WSL 需单独在对应发行版内排查。

---

## 三、封号 1 分钟只读倒查（`ban-triage`）

当用户出现封号或高频风控却不知道原因时，先跑一次零联网倒查（可顺手传入用户当前导出的代理配置和 Chrome `Preferences`）：

```text
python3 <Skill>/scripts/claude_setup.py ban-triage \
  --config <当前导出的Mihomo或小火箭配置> \
  --browser-preferences <当前Chrome独立Profile的Preferences路径> \
  --target-alias local \
  --out <包外私有新目录>
```

脚本会直接输出 **6 大维度风险评估**：
1. **本地指纹与隐蔽残留**：是否残留 `~/.claude.json`（旧 `userID` / `oauthAccount`）、`ByHost plist`、钥匙串、IDE 扩展存储、`statsig` / `backups`。
2. **第三方覆盖与非法插件**：是否存在非官方 `ANTHROPIC_BASE_URL`、`apiKeyHelper`、可疑 `hooks` 或异常 `mcpServers`。
3. **分流规则与双 IP 分叉缺口**：自动检查是否开启 TUN、是否显式关闭 `dns.ipv6`、AI 分组是否误含 `DIRECT` 或自动测速、是否漏掉 **Stripe Radar（`m.stripe.network`、`api.stripe.com`、`q.stripe.com`、`r.stripe.com`）**、**Statsig（`api.statsig.com`、`events.statsigapi.net`）**、**Persona KYC（`inquiry.withpersona.com`、`api.withpersona.com`）**。
4. **CLI 出口分裂与遥测**：检测是否“没开 TUN 且没配 `HTTP_PROXY`/`HTTPS_PROXY` 导致终端直连”，以及是否设置 `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` / `DISABLE_TELEMETRY=1`。
5. **浏览器防漏状态**：检查 Chrome DoH 安全 DNS 是否关闭、WebRTC 是否锁死 `disable_non_proxied_udp`。
6. **必须向用户核实的 4 项机外因素**：
   - 出口 IP 是否为万人骑机场/机房段，或沿用了曾封过号的旧 IP；
   - 手机 App / 另一台设备是否挂着不同地区节点或 4G/5G 裸连登了同一个号；
   - 笔记本合盖休眠唤醒或 Clash 重启瞬间是否出现几秒裸连空窗；
   - 是否涉及来路不明成品号、黑卡/一卡多号/Stripe 连刷拒付或同机多号轮换。

---

## 四、关于社区争议做法的独立说明（仅作参考，不绑进强制验收）

- **改系统时区（统一按客户意愿询问）**：配置流程中固定问客户一句「是否将系统时区对齐出口城市」，默认保持原样、不强制、不作为硬性验收门槛；仅客户明确要求对齐时，记录原值与自动选项后再修改（目前没有官方证实仅时区不一致就会封号）。
- **安卓拔实体 SIM 卡**：部分社区用户担心国内运营商基站/MCC 信号与代理出口冲突而选择拔卡纯 Wi-Fi 使用，属保守个人习惯，不影响本包配置验收，拔卡会影响通话与短信验证码，按需自行权衡。

---

## 五、完整环境 7 层自查全景（环境不止有分流）

排查“为什么配了分流还出事”时，按这 7 层逐层打勾：

1. **出口与分流层**：出口 IP 纯净度（ISP/家宽 > 原生 > 机房 > 共享机场）、单节点锁死不自动测速、Claude + Stripe Radar + Statsig + Persona KYC 同节点、禁 UDP、双层关 IPv6；Mihomo 建议开启 `sniffer`（`enable: true` + `override-destination: true`）并为 TLS 节点配置 `client-fingerprint`。
2. **系统网络与冲突软件层**：关闭 macOS/iOS **iCloud 专用代理**与 Wi-Fi **限制 IP 地址跟踪**；排查游戏加速器（UU/雷神）、公司 VPN（EasyConnect/AnyConnect/Tailscale）和杀软 HTTPS 扫描抢虚拟网卡或插证书；关注合盖休眠唤醒与退出代理瞬间的几秒空窗。
3. **终端 / CLI 运行层**：Node.js 默认不读系统 PAC，必须开 TUN 或在 `~/.claude/settings.json` 配 `HTTP_PROXY`/`HTTPS_PROXY` + `NO_PROXY=127.0.0.1,localhost`；开启 `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` 与 `DISABLE_TELEMETRY=1`；清掉非官方 `ANTHROPIC_BASE_URL`；WSL 独立核验。
4. **浏览器隔离层**：使用独立空白 Chrome Profile（选**「不登录谷歌账号继续」**，不同步主账号与杂牌插件，绝不动主浏览器谷歌账号）、关闭安全 DNS（DoH）、拒地理定位、WebRTC 设 `disable_non_proxied_udp`、UDP 不稳时关 QUIC；换号弃用旧 Profile 隔离 `stripe.com`（Stripe Link）与 `IndexedDB`，**新号优先使用干净独立邮箱验证码直登**（不复用被封谷歌账号，也避免 Google OAuth 回调跨区跳变）。
5. **本地身份与隐蔽残留层**：跑 `deep-trace-scan` 清理 `~/.claude.json` 指纹（保护全局与项目级 MCP）、`statsig`/`backups`/`shell-snapshots`、`~/.config/claude-code`、`ByHost plist`、`ShipIt`、Keychain/凭据管理器、IDE 扩展 `globalStorage/anthropic.claude-code`、代理日志与非法反代/破限插件；**换号严禁 `--resume` 旧会话**。
6. **多端一致性与基础时钟层**：电脑网页、Desktop、Claude Code、手机 App 必须共用同一国家/同一固定出口；保持系统自动校时准确。
7. **账号、支付与使用行为层**：一卡一号一干净 IP、拒付连续 2 次立即停手、远离黑卡/不明成品号/拼车号池/第三方 OAuth 反代插件、新号前 1–2 天平稳轻度使用、控制超高并发自动化请求。

