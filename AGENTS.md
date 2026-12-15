# Claude 环境配置与深度清理工作区入口（v0.26.0）

给 Agent / Codex 的阅读与路由说明（本包**只做清理 + 环境配置与防漏排障**）：

1. **启动顺序**：先读 `START-HERE.md`，再按目标平台加载 `.agents/skills/claude-mac-readiness/SKILL.md` 或 `.agents/skills/claude-windows-readiness/SKILL.md`。按本轮需求加载模块，**不要覆盖用户全局同名 Skill**。
2. **核心任务分流**：
   - **环境配置与分流**：按对应 Skill 下的 `references/five-step-setup.md` 执行（国内直连 + AI 固定单节点不回落 + 禁 UDP + 双层关 IPv6 + DNS/WebRTC 核验）。
   - **深度清理 / 换号洗痕迹**：先只读运行 `deep-trace-scan`，按 `references/deep-cleanup-and-ban-triage.md` 经用户确认后三档可逆备份隔离（绝不静默硬删，强保护全局/项目级 MCP 与深层工作文件）。
   - **封号 1 分钟倒查 / 连接排障**：只读运行 `ban-triage`，结合 `references/deep-cleanup-and-ban-triage.md` 与 `references/incident-and-cleanup.md` 定位根因。
3. **操作边界**：
   - 纯资料查询或审查：只读写文档，不扫描真实设备、不发网络探测、不执行任何清理。
   - 默认保留系统语言、输入法、键盘与系统时区；改时区与 Android 拔卡仅作独立社区参考，不纳入默认流程或验收。
   - 登录、密码、验证码、付款和钥匙串/凭据删除始终由用户本人完成。
