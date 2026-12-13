# Claude 固定出口保护与卸载

**0.22 起启用前必读 [日常换节点与路径核验](exit-path.md)**。先向客户说明并确认本机控制接口的读权限、端口、出口检测和回退方式。新开接口须另获授权并追加 --controller-port，无法验证时不启用。日常使用规则模式，只切 `🌍 日常上网【可切换】` 或约定的日常组。全局、直连或订阅覆盖时会暂停受控流量。旧计划先迁移。

## 交付时先问一次

仅在完整环境配置已验收、指定节点有经核实的固定公网 IPv4、且使用兼容的 Clash/Mihomo 时询问。不要为了询问而检测新站点。只读、排障、复审或只处理离线材料时不触发。已明确拒绝则跳过。

> 环境已配好。要用刚才这个节点开启 Claude 断线保护吗？退出 Clash、出口改变或检查失败时，受保护的 Claude 连接会被拦截；可以让桌面端和 Claude Code 自动退出，未保存的工作可能中断。保护在登录后后台运行，异常和恢复时提醒。以后能换绑或卸载。你选「绑定当前节点」「暂不绑定」还是「先换节点」？

客户已经选定就复用答复。默认不安装。先给一页具体方案，列出脱敏节点、实际程序和 Helper、浏览器范围、检测站与频率、权限、自动退出、通知、常驻、影响和恢复。得到具体授权再执行。客户不同意自动退出时，单独确认网络保护范围，不得偷偷授权进程操作。只提供基础配置也算完成本轮原始需求。

## 覆盖条件

1. **应用出站限制独立于 Clash**。Windows 用现有 Defender 防火墙的持久规则，Mac 用已授权的 Little Snitch 应用过滤器，两者只拒绝指定可执行文件的非回环 IPv4 / IPv6 出站。保留本地代理与本地回调。程序必须通过本机显式代理工作；仅 TUN 可能被这些规则拦住。不要修改系统默认出站动作、全局 hosts、系统 DNS 或封锁共享的 Node、Terminal、IDE、浏览器、Python 和 Clash。禁止用全机断网脚本替代。
2. **网页限专用资料**。只在客户为 Claude 新建并单独批准的 Chrome / Edge 普通资料加载专用扩展。扩展有代理权限，保护域名经专用回环端口，其他非本地网站经已批准的普通 Clash HTTP 端口。两者均无直连候选。因此退出 Clash 后这个专用资料里的其他外网站点也可能不可用。不能装在日常资料。无痕、其他资料、Safari、禁用扩展和策略覆盖不在范围。退出 Clash 可能直接显示浏览器的代理错误页。
3. **固定 IP 与通知**。固定出口必须是客户已确认的实际公网 IPv4，不可用入口 IP、节点名或未知探测值代替。检测与转发共用该静态节点。仅向 https://www.cloudflare.com/cdn-cgi/trace 发送无账号凭据的 HTTPS 检查，对方可见出口 IP。活跃时每轮约 15 秒、闲置约 90 秒、失败后约 10 秒再查，超时 6 秒。新连接前先复查，并发可合并。每约 5 秒本地检查端口。结果异常断开已有隧道。只有阻断期间每约 3 秒检查已授权进程。可选本地通知只在异常、恢复时触发，同类 90 秒内不重复。浏览器可见页约 5 秒检查本机状态。后台仅用普通用户权限，不启动 Claude、不开终端窗口、不自动切换节点。
4. **边界**。IP 采样有时间窗口，不能保证按目的地变出口的节点。断线时防直连依靠独立应用规则与专用资料的代理约束。不是进程扫描的速度保证。旧连接、直接 IP、别的本地中转、全局模式、虚拟机、WSL、远端、插件、Cowork、未覆盖 Helper、应用升级换路径均需另验。没有逐端读回与实测就标未验证，不能说已全面生效。

## 准备独立方案

在客户目标机普通用户私有、稳定、非云同步目录保存工具、计划与备份。Windows 确认 ACL；Mac 保持目录 700。使用原生 Python 3.11 或 3.12 独立环境，安装本包 requirements.txt。授权自动退出时另装 psutil==7.2.2。依赖安装先确认。下文所有参数由配置人员准备，客户只做选择、保存工作和必要的管理员认证。

先完成 [基础配置](five-step-setup.md) 的 domestic-v4 双组审计、活动配置读回、DNS 与网络前置检查，保留原始基础文件。确认能持续加载自定义 listeners，固定单节点，规则模式，不是动态组、链式节点或小火箭。按已批准配置验证 Claude 走本机 HTTP 代理。需要时仅为 Claude Code 配置本机 HTTP_PROXY 和 HTTPS_PROXY，检查 NO_PROXY 不会绕过目标，记录原值。禁止改全局环境变量。程序不支持回环时停止该项，不能放宽防火墙解决。验过签名与来源后用实际主程序、网络 Helper 和原生 CLI 的完整路径。npm 的 cli.js 与其他软件共用 node，不能对它安装程序防火墙。

示例中的 TOOL 是本平台 scripts/claude_setup.py，所有路径按平台安全传参。Windows 模板改用 windows，不传 Mac Helper。Mac 如有多项网络 Helper，逐个重复 --helper。仅选桌面端或 CLI 时去掉另一项。只有明确选择专用资料时才传 --browser-proxy-port，值须是原配置的实际 HTTP 或 mixed 端口。纯网页方案省略程序与 --barrier。只选应用规则、无自动退出时加 --network-only。未授权通知或登录常驻就去掉相应参数。

```text
<PYTHON> -B <TOOL> exit-lock-plan --config <基础文件> --group "🤖 其他 AI【固定】" --expected-ip-file <私有单行IP文件> --desktop <桌面程序> --cli <原生CLI> --cli-port 17899 --barrier --browser-proxy-port <本机HTTP端口> --notify --login-template windows --out <新私有目录>
```

该命令只离线生成。检查 before.private 与原文件一致。locked.yaml 在原方案前置保护标记和域名，可分离日常手选组，并增加本机回环入口和验证信息。默认 17896 为校验服务，17897 为固定节点出站，17898 为可选网页入口；如有冲突用 --gate-port、--uplink-port 和 --web-port 规划空闲端口。保护 claude.ai、claude.com、anthropic.com、clau.de、claudeusercontent.com、claudemcpcontent.com 等及子域，限制为 HTTPS CONNECT 443，拒绝这些目标的 UDP。检查实际合并后未被覆盖。plan.private.json、扩展、IP、备份及节点配置只留在客户机。私下保存 plan_sha256、firewall_sha256、文件路径、实际任务和防火墙组名、扩展资料及安装前的设置。不能以重新计算被改文件的摘要替代原授权。

### 可选 Claude Code 专用入口

传 --cli-port 才使用本项。用下列命令离线合并代理字段。冲突时不得强行覆盖。仅对客户已批准的用户级 settings.json，按 [精确恢复](recovery-and-acceptance.md) 独立审阅、备份、写入、读回。回环端口只接受指定站点，CLI 子进程也可能继承代理，第三方站点可能不可用。保留最初回执供卸载。未确认的项不动。

```text
<PYTHON> -B <TOOL> mac-pin-plan --config <locked.yaml> --lock-plan <plan.private.json> --lock-sha256 <plan_sha256> --code-settings <原用户设置副本> --out <新CLI私有目录>
<PYTHON> -B <TOOL> mac-pin-check --plan <mac-pin.json> --sha256 <CLI计划摘要> --config <实际配置副本> --code-settings <实际用户设置>
```

## 按范围启用

客户先保存工作并退出 Claude，保护当前远控会话。涉及代理切换或重载必须保存进度、提供离线恢复步骤，由客户手动执行。先用新配置副本，绝不覆盖订阅。核对实际选中配置和端口。首次检查完成前不放行。

- **Mac 应用层**。需要客户已有可用的 Little Snitch。按 [规则格式](https://help.obdev.at/littlesnitch5/ref-lsrules-file-format) 生成 ClaudeExitLock.lsrules。核对摘要后在兼容版本本地导入为独立规则组，不发布到网络。按 [规则编辑说明](https://help.obdev.at/littlesnitch7/rules-edit) 核对每个程序的真实路径、规则归属、方向、IPv4/IPv6 和回环例外。保持该组跨配置启用。检查已有更优先允许规则、Helper 实际发起进程与重启后状态。没有兼容过滤器或导入读回不符时，明确此入口尚未实现系统阻断，不私装软件。
- **Windows 应用层**。使用既有且启用的 [Windows 防火墙](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule)，仅管理员确认后在可信目录用已审过的原版脚本执行下面操作。不要从可被他人改写的目录提权运行。不关闭系统保护，不改执行策略。先核对脚本与分发清单，再核对参数。install 安装，status 读回，uninstall 只移除该组。读回失败时核对是否有残留和企业策略冲突。
```text
& <scripts/exit_lock_firewall.ps1> -Action install -Policy <firewall.json> -Sha256 <firewall_sha256> -ConfirmScope
& <scripts/exit_lock_firewall.ps1> -Action status -Policy <firewall.json> -Sha256 <firewall_sha256>
```
- **浏览器**。专用资料加载生成的 browser 目录，核对该扩展实际控制该资料的代理、PAC 强制模式和端口。没有专用端口参数的旧式扩展只提供页面提示，不能当作断线阻断。安装冲突、组织策略覆盖、浏览器禁用扩展均须停止相应验收。不要要求客户关掉日常资料或已有扩展。
- **登录后台**。使用创建模板的同一个 Python 和工具路径，核对用户任务模板的参数。先用前台 exit-lock-run 做受控检查，再结束前台进程，用 exit-lock-service 安装并读回。计划有自动退出目标才附 --allow-close-claude。Mac 只注册当前用户 local.claude.exit-lock，Windows 只注册当前用户 ClaudeExitLock 普通权限任务，已有同名任务停止核对。注册不代表运行成功，须核对监听、进程归属和重登效果。
```text
<PYTHON> -B -E -s <TOOL> exit-lock-run --plan <plan.private.json> --sha256 <plan_sha256> --allow-network --allow-close-claude
<PYTHON> -B -E -s <TOOL> exit-lock-service --action install --plan <plan.private.json> --sha256 <plan_sha256> --confirm --allow-network --allow-close-claude
<PYTHON> -B -E -s <TOOL> exit-lock-service --action status --plan <plan.private.json> --sha256 <plan_sha256>
```

## 验收、换绑、卸载

- **验收**。用隔离样本分别测正常、错误 IP、超时、Clash 退出、保护任务退出和重登。真实断网实验另行授权并准备独立恢复，禁止停当前控制通道。验证 Desktop、CLI、网页无法直连及普通应用仍能正常联网。要查实际连接与拒绝记录，不能仅凭显示错误、窗口消失或规则文件存在判通过。
- **换绑**。先按基础流程为客户明确选定的新节点准备已审计的双组基础文件与已确认 IP。用原参数和新输出目录重新运行 exit-lock-plan，附加 --rebind-from <旧plan.private.json> --previous-sha256 <旧摘要>。保持应用、端口和防火墙范围不变，核对两份规则摘要相同，保留系统防火墙。先保存工作退出 Claude，按下文仅移除旧后台任务。客户切换至新保护配置，替换专用扩展并注册新任务，验收成功后再退役旧方案。失败恢复原保护配置、旧扩展与旧任务。绝不自动信任新 IP。
- **卸载**。先展示归属和影响，客户批准并保存工作、退出 Claude 后执行。以下第一条只卸载后台任务，第二条只适用于 Windows 系统防火墙。前台模式结束本次进程即可。同名冲突、路径迁移或摘要不符时禁止批量删除，按登记清单手动核实对应组件。
```text
<PYTHON> -B -E -s <TOOL> exit-lock-service --action uninstall --plan <plan.private.json> --sha256 <plan_sha256> --confirm
& <scripts/exit_lock_firewall.ps1> -Action uninstall -Policy <firewall.json> -Sha256 <firewall_sha256> -ConfirmScope
```
卸载顺序为先卸载后台任务，移除专用资料的对应扩展并核实代理回到原值，恢复客户选定的原 Clash 配置和本次改过的 Claude 代理设置，最后才移除本次防火墙规则。Mac 只移除登记的 ClaudeExitLock- 开头且完整标识相符的规则组。按 [恢复流程](recovery-and-acceptance.md) 保护后续编辑。清点当前端口、规则、任务、扩展、原网络和必保业务，不删除其他应用、节点、聊天或备份。客户确认不再需要的私有材料移入废纸篓。有残留明确列出，不宣称卸载完成。
