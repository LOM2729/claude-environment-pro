# Mac｜退出 Clash 后自动退出 Claude

**0.22 起启用前必读 [日常换节点与路径核验](exit-path.md)**。先向客户说明并确认本机控制接口的读权限、端口、出口检测和回退方式。新开接口须另获授权并追加 --controller-port，无法验证时不启用。日常使用规则模式，只切 `🌍 日常上网【可切换】` 或约定的日常组。全局、直连或订阅覆盖时会暂停受控流量。旧计划先迁移。

## 什么时候询问

客户的 Clash/Mihomo 基础配置已验收，使用已核实的固定公网 IPv4，且尚未选择时，收尾只问一次。

> 环境配好了。要绑定刚才这个节点吗？退出 Clash 或出口核验失败后，后台会请求关闭绑定的 Claude 桌面端和 Claude Code。恢复前再打开也会再次退出，可能丢掉没保存的工作。网页版可用专用资料拦截。可以选「绑定当前节点」「暂不绑定」或「先换节点」。以后可以换绑或卸载。

不选就不安装。只读排障、离线包审查、动态节点、未验收的配置都不要触发。已确定范围不重复问。客户仅需选定具体入口和授权，路径、候选、摘要、验证和恢复由配置人员处理。

## 先把范围说清

- 默认用本包既有 Python 环境和 macOS 自带的 libproc、用户级 LaunchAgent。此模式不使用 Little Snitch、系统防火墙、启动器、管理员权限或进程监控依赖。不改全局代理、hosts、DNS、系统登录项或其他软件。只在客户单独同意后注册本用户的保护任务。Python 与 YAML 解析依赖按基础包要求核实，缺少时先说明。
- 选择「自动退出」前明确窗口可能闪现，程序可能在检测前发出请求。它是运行后的退出请求，不能保证进程从未启动、从未发包或一定响应。不会强制杀掉未响应的进程，不动终端、编辑器、共享 Node、浏览器、Clash 或不相关的同名程序。客户应先保存工作。不要在会被退出或断网的 Claude 会话里执行部署。
- 绑定的是实际 Clash 图形应用。关窗口但仍在菜单栏运行不算退出。约每秒检查，Clash 进程退出、核心端口关闭或核验失败后阻断受控连接并请求退出。图形应用退出但核心还活着也进入阻断。重新打开先重新核验，不自动打开 Claude、不自动换节点或接受新 IP。服务被停止、程序更新换路径、其他账户、远端和虚拟机另验。
- 客户明确批准检测站 https://www.cloudflare.com/cdn-cgi/trace 后才启用。站点可见所用出口 IP。没有 Clash 图形进程时暂停外检。正常闲置约 90 秒一轮，有受控连接约 15 秒，失败约 10 秒再查。每个受控新连接前核验出口，并发可合并，超时 6 秒。网络变化有采样窗口。仅绑定实际出口，不能用节点名、入口或单次未知结果代替。
- 可选本地提醒只在异常、恢复时触发，同类 90 秒内去重。系统未授权通知时不要承诺弹窗。登录自启、自动退出、检测、CLI 设置和网页扩展分别写入一页具体方案，列明回退方式。未批准的入口不配置。

## 离线准备

先核对 [基础配置](five-step-setup.md) 的双组、原始备份、实际规则模式、固定单节点、DNS 和网络前置条件。客户机使用普通用户的私有稳定目录，不能是同步盘或随时会移走的解压目录。下文 TOOL 为本平台 scripts/claude_setup.py。所有参数按实际环境填入并安全引用，配置、私钥、出口与备份只留客户机。

核对程序来源和签名。--mac-clash 取 Clash 或 Mihomo 客户端 .app/Contents/MacOS 下正在使用的主可执行文件，不选核心或 Helper。--desktop 取 Claude.app/Contents/MacOS/Claude。--cli 只选择原生 claude 或其解析后的版本文件。npm 的 cli.js 不能作为进程目标，不能改成 node。缺少已批准的入口就省略对应参数。客户不授权自动退出时去掉 --desktop、--cli 和 --allow-close-claude，仅保留已批准的网络入口。不要附带 --barrier、--helper 或 --network-only。

```text
<PYTHON> -B <TOOL> exit-lock-plan --config <已验收基础文件> --group "🤖 其他 AI【固定】" --expected-ip-file <已确认出口单行文件> --mac-clash <Clash主程序> --desktop <Claude主程序> --cli <原生CLI> --mac-pin-port 17899 --browser-proxy-port <实际HTTP或mixed端口> --notify --login-template macos --out <新私有目录>
```

模板只指定获批的选项。核对端口冲突。17896 用于回环保护服务，17897 用于固定出站，17898 是网页入口，17899 供可选 CLI 显式代理。可分别用 --gate-port、--uplink-port、--web-port、--mac-pin-port 修改。仅需程序自动退出时省略 --mac-pin-port 与 --browser-proxy-port。输出 before.private、locked.yaml、plan.private.json、可选扩展和任务模板，记录 plan_sha256。原配置不覆盖。只生成不代表已安装。

### 可选：给 Claude Code 固定本机端口

只有选择此项时使用 --mac-pin-port。按 [Claude Code 官方网络说明](https://code.claude.com/docs/en/network-config) 在用户级 settings.json 内准备大小写 HTTP_PROXY、HTTPS_PROXY 和 NO_PROXY，回环除外。此设置可能被 Claude 启动的子工具继承，独立终端与其他应用没有改动。该专用端口仅允许受保护域名的 HTTPS 443，第三方 API、插件、登录辅助站点、Git 等可能不可用。若这些是必保业务，先不启用这项，只选择程序退出。普通桌面版不靠此项约束。

```text
<PYTHON> -B <TOOL> mac-pin-plan --config <locked.yaml> --lock-plan <plan.private.json> --lock-sha256 <plan_sha256> --code-settings <用户设置私有副本> --out <新CLI私有目录>
```

已有代理冲突、其他 API 提供方、非标准 JSON、组织强制设置或启动环境覆盖时先核对，不要清空设置。记录生成的第二个 plan_sha256。逐项核对 code-candidate.json 与 code-before.private，除 env 内六个键外不改用户数据。已有文件使用 [精确恢复工具](recovery-and-acceptance.md) 单独准备计划、确认、备份、写入并保留回执。不存在时可用空 JSON 对象作离线输入，批准后仅新建不存在的对应文件，并记录摘要。应用后在实际用户环境用下列命令比对，退出码 2 表示需要复核。运行中客户端和后台会话另验。

```text
<PYTHON> -B <TOOL> mac-pin-check --plan <mac-pin.json> --sha256 <CLI计划摘要> --config <实际配置读回副本> --code-settings <实际用户设置>
```

### 可选：网页版

仅在客户同意的新建 Claude 专用 Chrome / Edge 普通资料加载生成的 browser 目录，需已传 --browser-proxy-port。核对扩展实际控制该资料，保护域名走强制回环代理且无直连候选。关闭 Clash 时这个专用资料的其他外网站点也可能不可用。不要装进日常资料。隐身、其他浏览器、未加载扩展或受策略覆盖的资料不在范围。浏览器可能直接显示代理错误。

## 客户批准后启用、查状态

需要手动切换配置或可能断连时先交接 [离线恢复说明](workflow-progress.md)。由客户操作可能中断连接的重载。核对实际配置、入口与端口。登录任务与生成模板用同一 Python、同一工具路径、同一用户。没有程序退出授权时不能传 --allow-close-claude，且计划必须没有退出目标。

```text
<PYTHON> -B -E -s <TOOL> exit-lock-service --action install --plan <plan.private.json> --sha256 <plan_sha256> --confirm --allow-network --allow-close-claude
<PYTHON> -B -E -s <TOOL> exit-lock-service --action status --plan <plan.private.json> --sha256 <plan_sha256>
```

任务注册仅表明已登记。分别验证出口正确、异常停用、恢复后再次手动打开、同名其他程序不受影响、重登、网页及 CLI 路径。先在隔离环境演练，不能关掉正在承载远控或维护的客户 Clash。未实测标明未完成。程序指纹或路径变化时重新核对，不能自动扩大范围。

## 换绑或卸载

- 换绑时先用客户确认的新基础配置、新 IP 和新目录，原参数附加 --rebind-from <旧plan.private.json> --previous-sha256 <旧摘要>。保持入口、应用和端口相同。新方案确认后保存工作，先卸载旧任务，客户切换保护副本，替换专用扩展并安装新任务。CLI 端口不变时保留原设置及最初回执，重新核对。验收不通过可恢复原保护配置、扩展和任务。
- 卸载时先列归属，客户批准并保存工作、退出 Claude 后执行下列命令。只移除匹配的用户任务。随后移除专用资料里的本次扩展，核对资料原代理，恢复客户批准的原 Clash 配置。已有 CLI 文件用原回执回滚，后续有编辑时只核对并还原本次写入且未变动的字段。若本次新建文件且未再改动，经同意移至废纸篓。最后核对进程、端口、任务、扩展和原业务。不要删除节点、聊天或其他规则。
```text
<PYTHON> -B -E -s <TOOL> exit-lock-service --action uninstall --plan <plan.private.json> --sha256 <plan_sha256> --confirm
```
