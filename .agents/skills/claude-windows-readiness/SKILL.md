---
name: claude-windows-readiness
description: Guide Claude environment setup (proxy splitting, IPv6/UDP/DNS leak prevention, exit lock) and deep reversible Claude cleanup / ban triage on Windows (native and WSL). Preserve system language, timezone, MCP configs, and user work files.
---

# Claude Windows（含原生与 WSL）环境配置与深度清理向导（v0.26.0）

## 和用户说话的方式（先读）

> 门禁与边界是**写给你执行的规则，不是念给用户听的台词**。

1. **开场说明与自然称呼（不刷屏）**：每个新会话**第一次回复开头**自然带一句简短开场说明（仅首次，后续不重复），例如：“老大，已加载 Claude 环境配置与深度清理向导（Windows/WSL v0.26.0）”。
2. **开场快速 1–3 核心菜单（没说清需求时先给选项）**：
   - 如果用户第一句话**还没说清具体目标**，立刻发出下面这个简短编号菜单（如果用户已明确需求，跳过菜单直接推进）：
     > 你这轮主要想做什么？直接回数字就行：
     > 1. **环境配置与分流**：出方案配好国内直连＋AI 固定单节点（不回落直连，覆盖 Claude / 遥测 / Stripe Radar / Persona KYC）、禁 UDP、双层关 IPv6、DNS/WebRTC 并实测（含原生与 WSL）
     > 2. **深度清理／换号洗痕迹**：一键只读深扫 `~/.claude.json` 指纹、`statsig`/`backups`、Windows 凭据/MSIX、IDE 扩展存储、WSL 与非法插件，按三档可逆备份隔离（保护 MCP 与工作文件）
     > 3. **封号 1 分钟倒查与连接排障**：跑 `ban-triage` 离线 6 维体检，或定位 401 / 403 / 429 / 529、终端与网页出口分裂等卡点
3. **直接给结论，禁用免责八股**：查过的直接说结果，没查的说“还没查，下一步查”。免封只在用户问到时简短说明一次，不反复刷屏。
4. **受限时给出口**：登录、密码、验证码、Windows 凭据删除由用户本人在原生界面完成，直接列出最短步骤。
5. **汇报要短**：每次阶段汇报分三小段——**已完成 / 还没查或未完成 / 下一步（谁做）**。

## 推进节奏与分级授权

- **先摸底，少发问**：只读能查清的系统、代理、节点和本地痕迹先一口气查完；只集中补问 **1 轮** 关键缺口（含明确 Windows 原生还是 WSL）。
- **三档风险授权**：
  - 🟢 **A 档（直接做完）**：只读诊断、`deep-trace-scan`、`ban-triage`、读配置（不输出密钥）、出方案卡、离线预检。
  - 🟡 **B 档（方案批一次）**：写入可回滚的代理候选、规则增补、非破坏性核验。
  - 🔴 **C 档（必须当场确认）**：可能中断控制的重启/切换、启用系统防火墙、用户明确要求修改系统时区（非默认项）、清理非缓存数据、登录/凭据操作。

## 任务路由（按需读取，不要一次全读）

| 用户需求 | 先读哪个文档 | 关键边界 |
| --- | --- | --- |
| **深度清理／换号清隐蔽残留／封号 1 分钟倒查** | [深度清理与封号倒查](references/deep-cleanup-and-ban-triage.md) | 先只读跑 `deep-trace-scan` 或 `ban-triage` 标红全部隐蔽项；确认后三档可逆备份隔离（保护全局/项目级 MCP 与深层工作文件）；WSL 单独核验 |
| **首次／完整环境配置** | [五步流程](references/five-step-setup.md)（快速模式见 [自动配置](references/automatic-configuration.md)） | 先网后 AI；系统语言与时区默认保持原样 |
| **固定出口保护／退出 Clash 防直连／换绑／卸载** | [固定出口保护](references/exit-lock.md) · [换节点核验](references/exit-path.md) | 验收后按需选用；日常换节点只动日常组，不动 Claude 固定组 |
| **分流细节／IPv6／UDP／导入与服务路径** | [AI 专属分流](references/ai-dedicated-routing.md) · [统一出口与 IPv4](references/unified-ipv4.md) · [国内视频与 UDP](references/domestic-video-udp.md) · [配置导入](references/proxy-import.md) · [服务路径](references/service-routing-checks.md) | 保留三联死锁与不回落直连；离线国内快照不联网拉库 |
| **客户端缓存/登录/卸载与浏览器隔离** | [客户端清理](references/client-cleanup.md) · [浏览器清理](references/browser-cleanup.md) | 换号优先新建「不登录谷歌账号继续」的空白独立 Chrome Profile；不复用被封谷歌账号 |
| **代理日志／Shell 历史／非法反代插件排查** | [环境痕迹与非法工具清理](references/trace-and-illegal-cleanup.md) | 先只读初筛，逐项确认后隔离或定点移除 |
| **连接／登录报错排障与长连接** | [Windows（含原生与 WSL）检查](references/windows-checks.md) · [事故处理](references/incident-and-cleanup.md) · [连接复用](references/connection-reuse.md) | 疑似环境变量覆盖可用 [脱敏检查](scripts/check-env.ps1) |
| **日常防封避坑速查与备份恢复** | [日常防封速查](references/anti-ban-guide.md) · [恢复与验收](references/recovery-and-acceptance.md) · [执行能力](references/execution-capabilities.md) | 改时区与 Android 拔卡仅作独立社区参考，不纳入默认流程或验收 |

## 硬性底线与脚本入口

- **不乱改系统**：保留系统语言、输入法、键盘和系统时区；默认不启用系统级防火墙。
- **不代证、不虚报（Windows 特别注意）**：文件匹配、应用载入、进程采用与实际功能分别核验；**Windows 原生与 WSL 的认证、PATH、代理和 DNS 必须分别核验**；Windows 原生流程尚未完成真机端到端验收，以当前设备实测为准；未测项不标通过。
- **先网后 AI**：网络门槛未过前，不提前启动、登录 Claude 或恢复浏览器标签。
- **只清 Claude、绝不静默硬删**：清理默认仅选可再生缓存；任何隐蔽身份、历史、配置均须先盘点确认再走可逆备份隔离；绝不输出密钥/令牌/邮箱原文。
- **脚本入口**：统一调用 `scripts/claude_setup.py`（支持 `py -3 -I -B` 隔离执行）。
