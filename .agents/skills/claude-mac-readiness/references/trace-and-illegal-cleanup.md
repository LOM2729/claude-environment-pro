# 环境痕迹清理与非法工具排查

> **什么时候读本页**：账号出过事、准备换干净环境，或怀疑本机留有旧 IP 日志、破限提示词、反代／中转插件残留时。
>
> **授权档位**：只读排查为 🟢 **A 档**（直接查清列清单）；实际移动／删除任何文件或配置项为 🔴 **C 档**（必须备份、逐项确认后执行，全部走可还原隔离，不永久删除）。Claude 本体数据清理见 [客户端清理](client-cleanup.md)，浏览器站点数据见 [浏览器清理](browser-cleanup.md)。

---

## 第一部分：环境痕迹清理（旧出口、日志与查 IP 历史）

**为什么要清**：代理日志、VPN 日志、Shell 历史与旧会话都在本地，平时不会自动上传，但以后在同台电脑跑 Claude Code 时可能被读进上下文，或排障复制输出时带出旧 IP 与直连记录。

### 1. 代理客户端日志（只动日志，不动配置和订阅）

| 客户端 | 常见日志目录 |
| --- | --- |
| **Clash Verge Rev（macOS）** | `~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/logs` |
| **Clash Verge Rev（Windows）** | `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\logs` |
| **FlClash 及其他客户端** | 在对应应用数据目录中只读查找 `*log*`（不动 `profiles`、`verge.yaml` 等配置文件） |

**做法**：先**只读**列出日志文件与大小（此时绝不关闭或重启代理客户端） → 如确需停用代理才能移动日志，先按 [进度与恢复](workflow-progress.md) 保存本机进度与离线恢复说明，告知会短暂断网且可能中断当前 AI／远控连接 → **经用户明确确认并由用户手动退出客户端 GUI** 后，再备份并把 `logs` 移入本机私有隔离目录 → 由用户重新启动客户端并复核配置与连接完好。若需把核心日志等级调为 `warning` 或 `silent`，另行记录原值并按配置变更流程确认。

### 2. VPN 客户端日志
- 先只读盘点本机已装 VPN；优先用客户端自带的“清除日志”功能。
- 若需停服务或管理员权限才能移动日志，先说明会短暂断开 VPN 并单独确认；移前整份备份。

### 3. Shell 历史：只初筛候选行，人工核对后再精确移除（保留其余历史）

> **防误删与只读边界**：
> 1. 下列关键字**仅用于只读初筛定位候选行，严禁按关键字直接批量过滤删除**（如 `myip`、`checkip` 等可能误命中普通开发、测试或运维命令）；必须由用户本人在本机核对确认具体待删行号后，再按精确行号定向移除。
> 2. **只读初筛阶段（🟢 A 档）不得修改 `HISTFILE`、也不得关闭任何终端窗口**；只有进入确认后的写入清理阶段（🔴 C 档），才按需请用户手动关闭其他终端窗口并暂停当前会话历史写入。

常见查 IP / 测泄漏初筛关键字：
```text
ipinfo\.io|ip\.sb|ifconfig\.(me|co)|icanhazip|ipify|ip-api\.com|ipapi\.co|ip\.gs|cip\.cc|myip|ipecho|checkip|whatismyip|ping0\.cc|ip\.check\.place|ip\.net\.coffee|ipleak|browserleaks|dnsleaktest
```

**阶段 A：只读初筛（🟢 A 档，不改 `HISTFILE`，不关闭终端）**

- **macOS / Linux（zsh / bash）**：
```bash
H="${HISTFILE:-$HOME/.zsh_history}"   # bash 改为 ~/.bash_history
P='ipinfo\.io|ip\.sb|ifconfig\.(me|co)|icanhazip|ipify|ip-api\.com|ipapi\.co|ip\.gs|cip\.cc|myip|ipecho|checkip|whatismyip|ping0\.cc|ip\.check\.place|ip\.net\.coffee|ipleak|browserleaks|dnsleaktest'
# 只读统计命中条数，并仅输出行号与命中的初筛关键字（严禁输出完整命令行原文，防泄露真实 IP、订阅链接或密钥）
grep -a -i -c -E "$P" "$H"
grep -a -i -n -o -E "$P" "$H"
```

- **Windows（PowerShell）**：
```powershell
$H = (Get-PSReadLineOption).HistorySavePath
$P = 'ipinfo\.io|ip\.sb|ifconfig\.(me|co)|icanhazip|ipify|ip-api\.com|ipapi\.co|ip\.gs|cip\.cc|myip|ipecho|checkip|whatismyip|ping0\.cc|ip\.check\.place|ip\.net\.coffee|ipleak|browserleaks|dnsleaktest'
# 只读统计命中条数，仅输出行号与命中的初筛关键字（严禁输出完整命令行原文，防泄露真实 IP、订阅链接或密钥）
$m = Select-String -LiteralPath $H -Pattern $P
"Matched lines: $($m.Count)"
$m | ForEach-Object { "{0}: {1}" -f $_.LineNumber, $_.Matches[0].Value }
```

**阶段 B：人工复核与精确行号清理（🔴 C 档，逐项确认后执行）**
1. 由用户本人在本机查看上述候选行号对应的内容，排除普通开发／运维命令，明确列出**批准删除的精确行号**（不要把完整敏感命令贴进聊天）。
2. 获得明确批准后，再请用户按需手动关闭其他终端窗口，在当前会话暂停历史写入（zsh / bash 可在写入前临时 `unset HISTFILE`，fish 改用自带 `history delete`）。
3. 先将历史文件**整份备份**到本机私有隔离目录并校验一致，再**仅删除已批准的精确行号**并写回（PowerShell 写回后按需执行 `[Microsoft.PowerShell.PSConsoleReadLine]::ClearHistory()`）。

### 4. 其他易漏痕迹与换号前必查
- **iTerm2 自动会话日志**（只读查 `defaults read com.googlecode.iterm2 | grep -i -E 'AutoLog|LogDirectory'`）、**tmux-resurrect** 窗格缓存。
- **CLI 与浏览器隐蔽残留**：换号彻底清理时别漏掉 `~/.config/claude-code`，以及浏览器对应 Profile 下 `claude.ai`、`anthropic.com`、**`stripe.com`（Stripe Link）** 的 `LocalStorage`、`IndexedDB` 与 `Service Worker`。
- **Claude 对话记录**：`~/.claude/projects` 与 `~/.claude/history.jsonl` 可能含历史查 IP 输出；清理时单独问一句用户是否一起隔离（告知会导致旧会话不可续接，可还原）。
- **【社区实战经验】曾关联封号的旧出口 IP 建议同步更换**：这并非官方明文规则，但社区高频反馈仅清本机数据却继续沿用曾触发封号的旧出口 IP 时，新号再次触发核验的风险较高；换号时通常建议一并切换干净出口。

**严禁触碰**：系统级日志（macOS 统一日志、Windows 事件查看器、Linux journald）、代理配置与订阅、整份 Shell 历史。

---

## 第二部分：非法工具定点排查与清理（破限、反代、偷传数据）

> **与保护规则的关系**：平时 `~/.claude` 下的配置、skills、插件和桌面端 `claude_desktop_config.json` 整体受保护；**本节只针对审计查出来、且用户逐项确认要清的那几项做定点移除**，其余正常开发工具原样保留。

### 1. 排查对象

| 类别 | 识别特征 |
| --- | --- |
| **破限／越狱** | 写着“破限”“越狱”“jailbreak”“无视之前指令”“无任何限制”等的提示词、skills、agents、output-styles 或 `CLAUDE.md` 片段 |
| **反代／号池／中转** | 把账号转接口或接入第三方号池／拼车服务；非官方 `ANTHROPIC_BASE_URL`；读取或转发 OAuth token／会话的 MCP、插件或本机后台服务 |
| **异常外传数据** | 把对话记录、令牌或凭据发送到不明第三方的 hooks、MCP 或插件 |

### 2. 只读审计位置（🟢 A 档，严禁打印密钥值）

确认**不在 Claude Code 内部运行**，仅做只读文件扫描（不跑 `claude mcp list`；如后续需要改写或清理配置，再请用户确认并手动退出 Claude Code 与 Desktop）：
- `~/.claude.json`（用户级和项目级 `mcpServers`）与项目 `.mcp.json`
- `~/.claude/settings.json`、`settings.local.json` 与项目 `.claude/settings*.json`（检查 `hooks`、`env`、`apiKeyHelper`、`statusLine`、`enabledPlugins`）
- `~/.claude/` 下的 `CLAUDE.md`、`plugins`、`skills`、`agents`、`commands`、`hooks`、`output-styles`、`mcp-servers`
- 桌面端 `claude_desktop_config.json` 及同目录扩展（macOS：`~/Library/Application Support/Claude/`；Windows：`%APPDATA%\Claude\`）
- Shell 配置（`~/.zshrc`、`~/.bashrc`、`~/.profile`）或 Windows 用户环境变量中的 `ANTHROPIC_BASE_URL`、`ANTHROPIC_AUTH_TOKEN`、`ANTHROPIC_API_KEY`、`CLAUDE_CODE_OAUTH_TOKEN`（**只报是否设置，绝不输出值**）
- 后台服务：macOS `~/Library/LaunchAgents`、Windows 计划任务、Linux `systemctl --user`、Docker 容器

命中关键词只是线索，必须打开对应文件看清用途后，给用户列出清单（位置、名称、作用、判定理由），拿不准的交由用户拍板。

### 3. 定点清理与复验（🔴 C 档，逐项确认）

1. **整份备份**：动手前把待改配置文件与待移目录备份到本机私有隔离目录并校验一致。
2. **精准移除**：
   - JSON 配置只删已确认的那一条 `mcpServers` / `hooks` / `env` / `enabledPlugins` 键，写回后验证 JSON 语法完好；
   - 目录型插件／skill／hook 整项移入私有隔离目录，记录原路径；
   - 环境变量从 Shell 配置或 Windows 用户变量中移除（记录原键是否存在，不记值）；
   - 本机反代后台服务先停用并取消自启，再隔离配置。
3. **凭据止损**：若确认有工具读取或转发过 OAuth 令牌／API Key，提醒用户本人在官方页面退出重登或作废轮换密钥（见 [凭据疑似暴露](incident-and-cleanup.md#凭据疑似暴露)）。
4. **复验**：重新只读扫描，确认目标项已消失、改过的 JSON 可正常解析、正常 MCP 与插件完好无损。
