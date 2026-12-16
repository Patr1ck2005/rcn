# 成员安装、连接与 Agent 接续

更新于 2026-12-16。本文是公开预览版成员安装与接入的唯一操作正文；[成员概览](member-guide.md)说明使用边界，[运行环境与适配器](adapters-and-runtimes.md)说明操作员需另行准备的批准与科学执行条件，[任务包指南](member-task-package-guide.zh.md)维护任务准备细节。[alpha.9 自助接单](releases/0.15.0a9.md)适用于已登录的成员。原配对与任务传输验收见 [alpha.6](releases/0.15.0a6.md)。

## 三步开始

1. **GitHub 下载并安装。** 在 [RCN Releases](https://github.com/Patr1ck2005/rcn/releases) 获取同批 `RCN-Member-Setup.exe` 与 SHA-256，核对后双击，以当前 Windows 用户沿默认位置安装。Python、依赖和帮助已包含，无需克隆源码、另装开发环境或先运行 CMD／“准备连接”脚本；此处不选择机器邀请。
2. **填写 HTTPS 入组申请。** 打开客户端“加入课题组”，填写操作员提供的 HTTPS 中心链接、本人姓名、设备名称，选择 Codex、Claude Code、DSH 或“其他 Agent”并填写名称，提交申请。各部署使用自己的中心；**本组入口 https://rcn.my1ab.fyi 已接入正式中心，不是面向其他部署的默认服务**。
3. **私有管理员批准一次，客户端自动接续。** 通过本人联系渠道让管理员核对姓名、设备与配对码；管理员在私有管理入口明确关联已有成员或新建成员，姓名相同不会自动合并。批准后客户端核验并保存个人登录，客户端自动登记该实例独立受限凭据，生成 Agent 配置并执行一次连接自检。自检通过后复制接入说明给本机 Agent。

仅提交任务不要求贡献电脑，也不要求本机安装 COMSOL。机器贡献在安装、登录之后另行选择，见下方“可选：贡献计算与暂停”。

Setup 是无个人秘密的通用软件。本机先生成随机登录秘密并保存于当前 Windows 用户的 DPAPI，申请只上报摘要；浏览器和 Agent 接续说明不含秘密。配对码仅供管理员核对，不能作为查询或登录凭据。文件哈希用于核对完整性，不等于机构代码签名。

## Agent 申请与原编号续接

安装后，本机 Agent 可在未登录时直接使用稳定入口。下面的 `compute.example.org` 必须替换为所属组的 HTTPS 中心；本组成员按操作员确认可选用 `https://rcn.my1ab.fyi`，其可用性仍以本版验收回执为准。

```powershell
$clientRoot = Join-Path $env:LOCALAPPDATA 'ResearchComputeNetwork\member-client'
$rcnAgent = Join-Path $clientRoot 'bin\RCN-Agent.exe'
$centerUrl = 'https://compute.example.org'
& $rcnAgent join --help
& $rcnAgent join --center $centerUrl --name '你的姓名' --device-name '你的电脑名称' --agent codex --label '我的 Codex' --wait 120
```

替换为本人姓名、设备和 Agent；类型支持 `codex`、`claude`、`dsh`、`generic`。返回的 `pairing_id` 是原申请编号，配对码交管理员核对。待批准每 5 秒查询一次；`--wait 120` 最多等 120 秒，只写 `--wait` 默认 300 秒，上限 3600 秒。超时退出码为 3，仅结束本次等待，申请保留。

响应未知、断网、页面关闭或重启后继续原编号：

```powershell
& $rcnAgent join --status --wait 120
# 需要指定历史申请时，替换成原申请返回的 UUID：
& $rcnAgent join --status --pairing-id '<原 pairing_id>' --wait 120
```

不要用新编号、新身份或新 Agent 处理未知结果。待批准申请有效期为 24 小时；拒绝、过期或撤销的申请不能重放恢复，先与管理员核对，再按确认新建申请。退出个人登录会持久暂停自动接续，普通 GET 不会重新登录；明确恢复或 `join --status` 才继续。自检中断会续做，失败后可显式重试，首次成功后复用原报告，不在每轮状态查询重复检查整套安装。

## 操作员配置公开 HTTPS 入口

公开版部署者为自己的组配置入口，使用[无凭据示例](../config/member-ingress.example.json)，将其保存为所选 `RCN_HOME` 下的 `member-ingress.json`。替换 `public_url` 与 `group_name`，核对 HTTPS、认证和路由隔离后再显式将 `enabled` 设为 `true`；示例默认关闭，不授予任何成员或科学执行权限。

反向代理或 Tunnel 应将发往中心的 origin Host 固定为 `rcn-member-ingress.local`，由成员入口中间件限制公开路由并强制个人认证。管理员列表、批准、拒绝及其他管理界面保留在私有入口；管理员通过本人联系渠道核对配对码并决定关联原成员或新建成员。不要把管理入口或 SSH 密钥作为公开入组资料。

`https://compute.example.org` 是通用配置占位；`https://rcn.my1ab.fyi` 是本组单独管理的目标，两者分别配置，不在通用软件内嵌入个人凭据。科学 runtime、适配器和批准指纹仍按[独立执行合同](adapters-and-runtimes.md)配置，本节不修改它们。

## 导入状态与原编号恢复

本节仅供高级恢复与旧受管 SSH 接续；日常新成员使用上方 HTTPS join。旧用户升级保留原身份、Job、结果与明确暂停，先沿原受管入口恢复；切换连接须核对原中心与成员，不按同名合并或删除原状态重建。

确需导入管理员私发的个人连接 ZIP 时，先核对预览中的成员、中心与连接方式，再确认。客户端显示等待确认、校验、保存、完成或失败状态，并保留原 `import_id`。包内可能包含个人凭据、受限密钥和主机校验资料，只私发本人，不放进 Git、截图、公开发行物或 Agent 对话；不要把“已选文件”当作连接完成。

- 连接确认仍在执行时等待原操作，不重复点击或切换另一份身份。
- 响应丢失、页面重开或网络中断后，使用“恢复同一导入”读取原记录；结果未知时先读回，不重新建立另一份导入。
- 原记录明确失败时，按错误码处理后选择“按原编号重试导入”；读回的是中断的校验／保存阶段时，可在确认归属后“继续原导入”。
- 显示“需要恢复本机状态”时，保留原编号、身份和任务目录，运行自检并把脱敏报告交给本机 Agent 或管理员。不要删除状态文件来解除冲突。

连接包属于另一成员、中心信任或本机目录身份不一致时，先核对原资料。已有任务、Agent 根目录和结果不通过更换用户 ID 或机器 ID 迁移。连接成功只证明本人身份与通道已核验，具体任务仍受项目、固定 Profile、科学合同和资源门槛约束。

## 给本机 Agent 的接续

先读取导出的 `AGENT_ACCESS.md`、对应 Agent 的接入说明和 `rcn-agent-access.json`。按 JSON 中的 `command_prefix` 调用；该前缀包含此 Agent 专属 `--state-root`，不要自行换成桌面登录根或另一实例。引用可加入现有 `AGENTS.md`、`CLAUDE.md` 或 Agent 的项目说明，保留原有科学规则。

安装版提供稳定的用户入口 `<客户端状态根>/bin/RCN-Agent.exe`，默认状态根为 `%LOCALAPPDATA%\ResearchComputeNetwork\member-client`。它读取本机 `active-version.json` 并核验所选安装文件，升级后仍沿用该入口。开发／旧版配置可能返回 Python 模块前缀，按实际导出值使用；不要硬编码某个版本目录或别人的用户名。

Agent 的起步顺序：

| 命令（追加在实际 `command_prefix` 后） | 目的与结果 |
| --- | --- |
| `help list --format json` | 列出当前安装版公开帮助；不需要中心连接或个人登录。 |
| `help read member-getting-started --format markdown` | 离线阅读安装、连接与恢复说明。 |
| `help read member-task-package --format markdown` | 离线阅读任务包准备要求。 |
| `context` | 读取当前入口、公开帮助和本机原操作编号，建立接续上下文。 |
| `doctor` | 按需检查本机身份、安装、连接和提交能力，返回脱敏分阶段报告。失败或未登录可返回非零退出码，仍须读取 JSON。 |
| `capabilities` | 在线核对本人允许的 Profile、提交策略和额度；缓存身份不等于在线授权。 |
| `status` | 核对当前登录和中心连接；离线时保留未知状态。 |

下面仅用于定位默认安装的公开帮助；执行当前 Agent 的任务时，仍使用导出前缀中的专属状态根：

```powershell
$clientRoot = Join-Path $env:LOCALAPPDATA 'ResearchComputeNetwork\member-client'
$rcnAgent = Join-Path $clientRoot 'bin\RCN-Agent.exe'
& $rcnAgent help list --format json
& $rcnAgent help read member-getting-started --format markdown
```

`doctor`、`context` 和任务操作不创建第二套控制面或通用远端 shell。公开帮助直接读取安装包，受保护手册仍需中心连接与相应角色。Agent 应保留一次检查的结果，复制／导出时复用它；不要为维持在场反复运行诊断。

配置中的凭据仅供这台电脑的当前 Windows 用户使用。每个 Agent 共享本人的授权与限额，但有独立可撤销凭据。在“停用此 Agent”确认撤销中心凭据，只停用该实例；“移除此 Agent 的本机登录”是另一个操作，不能当作中心撤销。结果未知时刷新原 Agent 状态，不生成另一实例来绕过确认。

## 准备、提交与回收任务

把项目目录和[任务包指南](member-task-package-guide.zh.md)交给本机 Agent。已有编译请求和对应输入时，Agent 可离线打包；只有 MPH 时，先由项目侧补齐扫描、Study、求解和输出合同，不由客户端猜测。

任务包的真实命令入口是安装版解释器中的 `research_compute_network.cli`：

```powershell
$clientRoot = Join-Path $env:LOCALAPPDATA 'ResearchComputeNetwork\member-client'
$active = Get-Content -LiteralPath (Join-Path $clientRoot 'active-version.json') -Raw | ConvertFrom-Json
$memberPython = $active.python_path
if (-not $memberPython) {
    $memberPython = Join-Path (Split-Path -Parent $active.pythonw_path) 'python.exe'
}
& $memberPython -B -m research_compute_network.cli submission-package-build --help
& $memberPython -B -m research_compute_network.cli submission-package-build compiled-request.json --input-root prepared-inputs --output member-task.zip
```

上例的请求和输入必须已由来源项目准备；使用正确绝对路径或在准备目录运行。`prepared-inputs` 是包含 `inputs` 的父目录，具体目录形态及三个输入的当前合同只在[任务包指南](member-task-package-guide.zh.md#项目侧要交付什么)维护。打包不上传、不创建 Job、不启动 COMSOL。`RCN-Agent.exe` 提供的命令以其 `--help` 为准，任务包构建不追加到它的 Agent 子命令后。

成员在“提交任务”选择任务 ZIP，核对归属、项目、计算项和输出要求，再确认原预览。Agent 也可按实际前缀调用：

```text
plan --package <任务ZIP的绝对路径>
submit --operation-id <plan返回的原UUID>
watch --operation-id <同一UUID> --timeout-s 60
collect --operation-id <同一UUID>
```

这些行是追加在 `command_prefix` 后的参数，不是独立可执行文件。Agent 依次运行并读取回执，不能把占位符直接作为真实编号。缺少计算单元或耗时依据时向项目负责人核实；仪表盘 ETA 不代替科学申报。

上传、查询、下载沿同一操作 UUID；`watch` 超时仅表示本轮观察结束。传输开始不等于文件收齐；以原回执的完成状态、逐文件 SHA 与本机结果目录为准。下载中断会保留断点，明确暂停保持暂停；所有文件已在本机时，可在中心暂时离线期间继续本地运输核验。正式科学导入、有效性判断及写入研究数据仍归来源项目。

## 离线帮助、诊断与恢复

“帮助与文档”和“连接自检与恢复”在未登录、离线或本机配置无法读取时仍可进入。点击“重新自检”后按失败阶段和下一步提示处理；“复制诊断给 Agent”或“下载诊断 JSON”复用这次已返回的脱敏报告。保留诊断编号和检查时间，不发送原始登录文件或私钥。

| 现象 | 处理方式 |
| --- | --- |
| 安装文件校验失败、稳定入口提示不可用 | 保留状态与结果，使用管理员核验过的同一 Setup 修复安装；入口仍不可用时可直接阅读本指南。不要编辑发行清单或关闭完整性核验。 |
| 本机端口被其他服务占用 | 按诊断核对占用者及原客户端；不杀所有进程、不另起第二实例或自动换端口。 |
| 中心离线、网络暂不可达 | 读离线帮助和本机记录，保留原导入／任务／下载编号，恢复网络后读回原状态。 |
| SSH 组件缺失或本人的受管连接未就绪 | 自检明确给出可恢复项后，按界面确认范围执行本机安全修复。组件供应可能需要网络、UAC 或重启；取消后保留状态，客户端不自动重启电脑。 |
| 个人登录已撤销 | 联系管理员核对原成员身份，按确认重新申请；旧连接仅按高级恢复入口办理，网络重试不能恢复已撤销凭据。 |
| 用户、连接包归属、中心指纹或状态根冲突 | 核对原 Windows 用户、包归属和原安装位置，交给管理员核对。不要覆盖他人的配置、接受未知主机指纹或递归放宽目录权限。 |
| 没有项目提交权或 Profile 不可用 | 由管理员核对本人策略及实际项目／科学执行合同；登录成功不扩展计算权限。 |

`doctor --repair` 是 Agent 可用的显式恢复选项，仅在已读自检且确认对应本机恢复范围后运行；不是自动执行所有 `next_actions`。它不恢复机器接活、不更改他人进程或科学任务。诊断失败不是删除本机状态的理由。

## 可选：贡献计算与暂停

支持自助登记的中心和新版客户端提供 **贡献计算 → 添加这台电脑**。已入组的成员使用自己的账号登录，在要加入的电脑上核对本人权限和上报范围，勾选同意并点击添加。无需管理员逐台发邀请，登录配对码不能当作机器邀请。每台电脑分别操作。没有个人登录的新设备仍需先通过上文的身份核对。

界面显示机器编号表示中心已登记。断线后用同一客户端和原账号继续，原登记和机器凭据会保留。不要删除本机状态、重建身份或分享机器凭据。已接入的旧电脑保留原身份与暂停状态，原邀请仅用于已有流程。

**升级后找回旧电脑。** 在原电脑用同一个 Windows 用户登录机主账号，连接现用的课题组中心，打开 **贡献计算 → 找回这台电脑**。确认核对机器编号和工作盘标记摘要。中心会核对原机主、本机工作盘和原登记，沿用原编号。旧配置里的中心地址不会覆盖当前登录。若第一次登入新电脑，选 **添加这台电脑**。

中心能确认原连接配置且尚未看到原端口时，页面会显示 **恢复原连接**。勾选同意后点击一次，按 Windows 提示确认。客户端只操作已安装且已启用的原连接任务。刷新可分别查看连接端口、最后心跳和暂停状态。端口存在不能证明已开始计算。原任务停用、有停止标记、机主不匹配或工作盘未挂载时，请按提示核实对应项目，保留原文件和原编号。无需删除登记或再领邀请。

登记后默认暂停。使用支持 alpha.9 的计算中心时，设置线程、内存和允许时间，勾选贡献并选择 **启用自动接单**。本机须已有 COMSOL 6.4 和有效许可。Windows 会要求确认安装专用普通账户和自动启动的计算任务。客户端通过 HTTPS 自动下载并校验中心批准的执行程序，发送机器资源和进度，按原任务接收输入、回传结果。无需单独邀请、手填端口或安装 Python。保持成员客户端运行。每台同时最多接一个任务，至少保留四分之一线程、4 GiB 内存和 10 GiB 磁盘。

原机选 **找回这台电脑**，保留原工作盘与登记。已获中心迁移许可的旧版电脑由机主明确选择恢复贡献后才切换。其他维护和人工暂停仍然有效。显示连接成功时还要有满足资源、时间、项目和许可条件的任务才会派发。点 **暂停接单** 即可保留在算任务并停止接收新任务。

需要专用普通执行账户、受管组件或系统更改时，按界面展示的 Windows 确认执行。新 v2 邀请在本人同意、机器身份、固定 runtime 与通道就绪后自动准入，科学验收独立异步；旧 v1／手工节点保留原门禁与已签署策略。首次入网和科学验收由操作员核对，不能由“安装完成”推定。

可以先只提交任务，日后再贡献。本人暂停、计算时间与资源预算仍由机主控制；重登录、重装或升级不自动解除明确暂停。共享机保留至少四分之一的调度线程预算，不能把它描述为操作系统 CPU 时间隔离。不要为修复个人连接而开启计算贡献或更改正在运行的研究任务。

## 升级、卸载与验收边界

使用同批新 Setup 升级，继续原 Windows 用户和状态根。稳定 Agent 入口跟随经核验的当前版本，保留原身份、Agent 实例、任务记录、结果与明确暂停。升级后先核对原操作状态，不重新规划已受理任务。

通过 Windows 的程序卸载入口卸载。程序先等待相关传输与计算排空；未排空或软件目录身份无法确认时保留安装并提示稍后重试。卸载保留个人身份、任务历史与结果，不等于撤销中心凭据、删除科研数据或完整退网。退出成员关系、撤销某个 Agent、停止机器贡献分别按对应授权处理，历史任务证据保留。

源码测试、安装产物核验、部署和真实成员使用分别记录。**alpha.6 已通过安装版及真实公网 HTTPS 合成闭环验收**，具体范围见[本版变更说明](releases/0.15.0a6.md)。本机安装与升级已实测；陌生 Windows 安装、UAC、主机重启、换网及新成员真实科学试算仍延期，合成测试不代表这些已经通过。安装包中的离线帮助冻结于验收前，其中的 pending 状态以本版发行说明为准；操作命令与恢复方法仍适用。
