<div align="center">

# Jingwei（精卫）

自动化红队渗透平台 · 不配 LLM 也能扫描与验证，配上 LLM 则全链自动规划与深挖 · Docker 分发版

[![Release](https://img.shields.io/github/v/release/Domren/Jingwei?label=release)](https://github.com/Domren/Jingwei/releases)
[![License](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![Docker](https://img.shields.io/badge/ghcr.io-domren%2Fjingwei-2496ED?logo=docker&logoColor=white)](https://github.com/Domren/Jingwei/pkgs/container/jingwei)

> 本项目基于 **Autumn-27/ARTEX** 二次开发（原仓库已下架闭源），保留原始提交历史、版权声明与 AGPL-3.0 许可证；
> 上游开源维护版为 [RuoJi6/ARTEX](https://github.com/RuoJi6/ARTEX)，完整署名见 [NOTICE](NOTICE)。

</div>

---

## Jingwei 2.3.2

当前稳定版本；完整变更记录见下方版本历史。

## 功能一览

| 能力 | 说明 |
| :-- | :-- |
| 自动化漏扫 | 不配 LLM 也能跑：端口探测 + 指纹 + nuclei 模板命中即出发现 |
| POC 模板库 | nuclei 模板搜索、筛选、上传、启停与批量执行，内置 nuclei 3.11.1 |
| 弱口令检测 | 31 个协议、六态结论 + 原始报文，只产出事实，不自动登录 |
| Kerberoasting | LDAP 枚举 SPN → 申请 TGS → 离线破解（明文 / NT hash） |
| 固定渗透基线 | 弱口令与 SQL/XSS 参数枚举必跑，不依赖 nuclei 命中 |
| 深度利用 | exploit / verify / waf-bypass / webshell / resources / intranet 六个子页 |
| WebShell 与内存马 | 加密 v2 协议、大马管理、Java 五类内存马、PHP 半持久化、Shell 工作台 |
| 内网渗透 | 横向、SSH 承载会话、SOCKS5 / 端口转发、凭据与落地物台账 |
| 长跑与判定 | 断点续扫、隧道并发预算；XSS 由 Chromium 真执行，WAF 自适应重试 |
| 侦察与测绘 | 子域名流水线、资产测绘旁路、应用层发现、终端防护识别与补丁基线 |
| 资产检索 | 关键词 + 多维筛选（归属单位 / 价值分级 / 状态码 / 技术栈 / 蜜罐 / 只看有漏洞），CSV / JSON 导出 |
| 开放 API | 8 组 30 个对外接口，站内附 API 文档；会话 token 走 Cookie `jingwei_token` |
| 全链自动化 | planner / worker / main-agent 协作，探索图 + 资产图双图驱动 |
| 可复现证据 | 结构化复现过程 + 原始报文链；Chromium 无头渲染取证截图 |
| 客户交付 | 客户授权清单（范围管控失败关闭）、中英双语交付报告、增量对比与复测 |
| 安全边界 | Guard 统一做范围管控与出站限制；密钥密封入库；会话加固 |
| 完整工作台 | 任务、发现与报告、资产、流量录制、工具执行、LLM 记录；人在环路 |
| Docker 分发 | amd64 / arm64 双架构镜像，Compose 一键部署 |

> 未配置 LLM 时，POC 库、资产、流量、发现/报告查看、系统管理等仍可使用；
> 对话、任务执行与 Agent 自动规划需要先在「系统 → LLM」配置模型。

## 版本历史

### 2.3.2 — 2026-12-31

- **下线 GitHub PoC 检索与 CVE PoC 采集**：移除「深度利用」下的两个页面、接口、定时采集、LLM 工具与
  独立采集进程，保留历史表数据。
- **逻辑漏洞检测第二轮增强**：恢复未授权访问 / 认证绕过探测；新增 API 契约链式探测（Swagger/OpenAPI
  只读接口认证绕过，支持 `swagger-resources` 二级发现）；`logic_probe` 接入 JS 接口提取；
  运行日志出现 SQL 语句时顺线索自动验证 SQL 注入。
- **误报治理**：9 类逻辑探测误报收紧、三类敏感信息必须泄露账号口令或公民信息才报、
  剔除点击劫持/Cookie 属性规则（修复 329 条复核误报）。
- **稳定性与修复**：大型 OpenAPI 契约不再被 1 MiB 响应体上限截断；修复 `host:port:port` 脏资产；
  LLM 连续规划失败改为队列尾部重试（上限 3 次）；逻辑探测并发池可配置（默认 4，1–64）并修复池满空转。

### 2.3.1 — 2026-12-29

- **逻辑漏洞口径收紧**：越权类探测器（未授权访问 / 认证绕过 / IDOR / 垂直越权）停用——判定需高低权
  会话基线，批量任务普遍不提供，原理上无法成立；新增口径白名单，按漏洞性质把 54 个 Kind 分流到
  `logic-` / `exposure-` / `misconfig-` / `injection-` / `credential-` / `input_validation-` / `design-`，
  未登记的一律落 `other-`，不再让配置加固与信息泄露混进「逻辑漏洞」口径。
- **资产搜索、筛选、导出**：新增 `/api/assets/filter`、`/api/assets/filter/facets`、`/api/assets/export`；
  资产页新增筛选栏与导出按钮，IP / 子域名 / 应用 / 服务四个 tab 补「企业」列，去掉「接口」tab。
- **企业一键更新**：`POST /api/companies/{id}/refresh` 串起 ICP 备案查询 + 子域名枚举 + 资产测绘。
- **漏扫列表分页**：原先硬编码 `limit: 100` 只能看到前 100 条（顶层任务 2649 条），改为服务端分页，
  状态筛选补上排队中 / 已暂停 / 已拦截。
- **企业列表性能修复**：`GET /api/companies` 的 N+1 查询（1413 家企业 = 1413 次往返）导致生产实测
  97.7 秒、前端超时后静默显示为空；改为批量取数后 **97.7s → 4.1s**，并让加载失败在页面上可见。
- **API 文档**：顶栏新增入口，收录 8 组 30 个对外稳定接口。
- **设置面板汉化**：顶栏齿轮里的界面偏好设置全部改为中文。

### 2.3.0 — 2026-12-24

- **逻辑漏洞检测全面增强**：39 类逻辑漏洞全自动检出（未授权/越权/认证绕过/上传/凭据链/信息泄露/
  敏感文件/硬编码密钥/API 文档/账号枚举/验证码/默认口令/CORS/XFF/文件读取/签名绕过/身份伪造/
  验证码混淆·客户端 Cookie/静态 Cookie/开放注册/OAuth 回调/未授权 SQL 接口/对象存储/SOAP/
  Actuator/目录浏览/运行日志/源码泄露/暗链/Webshell/改密/未授权写/LFI/未授权创建账号），
  新增会话接线自动取高/低权会话启用 IDOR 与垂直越权；对象存储/改密/签名三个探针修复；
  逻辑基线去重保留查询参数。
- **SQL 注入判定口径放宽**：数据库名**或**表名即判确认（sqlmap 影响评估新增 `--tables` 枚举表名）。

### 2.2.7 — 2026-12-22

- **子域名枚举任务全选删除**：任务列表表头新增全选 checkbox（全选当前页非运行中任务），
  与漏扫、弱口令列表一致；运行中任务禁选并置灰。

### 2.2.6 — 2026-12-22

- **漏扫批量删除**：新增 `POST /api/scans/delete/batch`，漏扫列表页支持多选 + 批量删除。
- **任务删除状态放开**：漏扫 / 子域名 / 弱口令任务的 `queued`（排队）、`paused`（暂停）、
  `blocked`（阻塞）及全部终态均可删除，仅 `running` 需先停止；漏扫单删加行锁防执行器竞态。
- **只删任务、保留数据**：删除只作用于任务表及其结果明细，子域名沉淀进资产、弱口令结果
  沉淀进发现的独立数据保留。

### 2.2.5 — 2026-12-22

- **弱口令内置字典扩充**：按 SecLists 固定提交 `3075205c4515516f99ce22eddb2271a2ff4dd609`
  精选默认凭据，总量由 38 组增至 **64 组**（core 33、vendor 31），字典版本更新为 `2026.12`；
  保留 core → vendor 顺序及账号拒绝止损。
- **弱口令结果可靠性修复**：PostgreSQL 写库前清洗文本 NUL / 非法 UTF-8 与 JSONB NUL 转义，
  避免单条结果导致批次写入失败（SQLSTATE 22021 / 22P05）；真实协议确认状态随认证结果传递，
  每条结果 `attempts` 记录该凭据实际认证次数，不再重复累计端点序号。
- **真实靶场回归**：Ubuntu MariaDB 完整任务终态 `done`、64 条结果全部落库无 NUL 错误；
  隔离 SSH 靶场命中 `tomcat/tomcat` 且结果成功落库（临时账号与端口已清理）。

### 2.2.4 — 2026-12-21

- **动态 LLM 池全自动化**：取消全局「默认 / 激活」配置，池成员 = 有 API Key 且未排除的配置；
  每次调用按实时质量分（真实调用成功率 / 延迟 / 主动探测 / 熔断状态）重新排序，同分轮转；
  后台周期主动探测并落库，探测成功自动解除熔断。新增自动探测、任务自动分配、探测周期、
  质量窗口四个全局设置；关闭自动分配时明确拆除全局 provider，未绑定任务明确报错。
- **仪表盘与总览口径修复**：漏扫统计只聚合顶层工作单元（不再被 prescan 叶子行淹没），
  派生状态区分失败 / 已取消；发现统计改为全表聚合（新增已确认发现及分严重度）；活动流改为
  跨任务最新事件；新增扫描结果全局统计；Token 统计只保留 `llm_usage` 口径并按 profile 分栏。
- **性能**：`llm_usage` 新增覆盖索引；API 响应禁止缓存；前端轮询加超时与防重入；
  任务列表只下发截断后的描述 / 目标。
- **PoC 元数据清洗**：CVE 采集条目以 CVE 编号为主名（占位标题不再入库），标签大小写去重并
  剔除与编号重复的标签；`cve-cve-` 双前缀修正；xray / afrog 转换写入 `classification.cve-id`。
- **finding_assets 主端点修复**：主端点只在本次绑定的资产内查找，不再取全表最小 id；
  附 `tools/primary_backfill.sh` 存量回填脚本。

### 2.2.3 — 2026-12-20

- **CVE PoC 采集器修复**：修复采集队列空转（固定排序反复取同几个 CVE）——改为 30 天
  冷却 + 最久未检查优先，8.9 万目标持续推进；网络失败只记录检查时间、不再误标成
  「没有 PoC」，30 天后自动重试。
- **PoC 指纹关联打通**：`poc_catalog.fingerprint` 现在真正参与模板匹配，自动采集的
  PoC 能被资产指纹选中，不再「写了指纹却永远选不上」。
- **部署可注入 GitHub token**：`GITHUB_TOKEN` / `GH_TOKEN` 补进 compose 与 `.env.example`，
  采集器可用 token 提高搜索限额。

### 2.2.2 — 2026-12-20

- **四类后台任务支持暂停/恢复**：扫描、深度利用、子域名、凭据扫描原先只有「取消」；
  现在可以暂停（`queued`/`running` → `paused`）并随时恢复（`paused` → `queued`），
  暂停的任务不会被认领、重启也原样保留，扫描若有 POC 分片检查点则从检查点续跑。
  另加批量接口 `POST /api/scans/control/batch`，一次停/起上千条。
- **修复收尾覆盖人工操作**：子域名与凭据扫描的任务收尾缺少状态守卫，执行器可能把
  已取消/已暂停的任务写回终态；补上 `status<>'paused'` 守卫。

### 2.2.1 — 2026-12-19

- **蜜罐识别多维判定**：端口数量降为弱信号（得分上限 0.45，单独命中不再定性），
  叠加采样取证与 banner 复核；签名库扩充 HFish / T-Pot / OpenCanary / Conpot 等。
  只开两三个端口的蜜罐（如只开 22 的 Cowrie）不再漏检，端口多的真实网关不再被误判。
- **指纹库补充**：Web 指纹接入 FingerprintHub（技术条目 24,369 → 27,453）；
  新增服务 banner 指纹 3,879 条，识别非 Web 端口的具体产品并落 `asset_fingerprints`。
- **流量录制保留规则**：证据流量与步骤流量永久保留，其余超过 24 小时清理。
- **CVE PoC 转换规则重写**：YAML 形状校验、脚本类来源（curl / 原始 HTTP / requests）、
  弱判据入库后默认停用。

### 2.2.0 — 2026-12-18

- **CVE 情报与 PoC 采集**：NVD 年度 feed + 增量 API；目标口径「高危 + 低利用难度 + 免认证 + 网络可达」；
  按优先级去 GitHub 搜 PoC，自动转换 nuclei / xray / afrog / Markdown 并入库（`source='cve_poc'`）；
  每日定时（默认关闭）。
- **GitHub PoC 检索**：页面 + `GET /api/github-poc` + LLM 工具 `search_github_poc`（不入库、不定时拉取）。
- **国产软件 POC 目录**：`poc_catalog` 表并入 POC 库统一视图（来源/厂商/指纹/置信度），「POC 同步」不会清掉本地 POC。
- **资产测绘**：取消探测/端口/IP 展开上限；蜜罐识别（开放端口 > 1000 或全端口开放即标记并跳过）；
  资产价值分层 high / medium / low / honeypot。
- **POC 漏扫任务化**：`POST /api/pocs/scan` 目标数不设上限（父任务 + 每目标子任务），
  独立 `poc_run` 队列默认 4 并发；命中结果登记并关联资产；资产页新增「POC 漏扫」入口。
- **LLM 任务容量可配**：`tasks_per_llm` / `llm_task_capacity` 设置项，取代写死的「每 LLM 1 个任务」。
- **CVE PoC 归类与指纹**：入库同步写 `poc_catalog`（厂商/产品/漏洞类型/指纹/置信度）；
  新增独立采集进程 `cmd/cvepoc`（只连库、不重启主服务，NVD 按年记账）。
- 新增代码 `gosec` 零告警、`govulncheck` 可调用漏洞 0。

### 2.1.1 — 2026-12-17

- **安全加固 + 依赖升级**：Go 1.26.12、`golang.org/x/net` v0.64.0、`klauspost/compress`
  v1.20.2，`govulncheck` 可调用漏洞 33 → **0**；工作区 `os.Root` 符号链接逃逸防御纵深；
  目录/文件权限收紧到 `0750/0600`；模板上传与 POC 解压补大小上限。
- **mysql/oracle 端口协议核验恒失败**：`probeFor` 的 `expect` 空切片改为 `[]string{""}`，
  首连静默重试用例转绿。
- **日志与前端**：LLM 密钥解封失败日志按 profile 去重；recon 模式强制 `create_findings: true`。
- 新增 `tools/gosec-baseline.sh` 基线扫描脚本。

### 2.1.0 — 2026-12-17

- **资产/端口测绘旁路（`recon`）**：新扫描模式（前端「资产测绘」），只做子域名、端口、
  服务指纹、HTTP(S) 探测、应用系统发现与资产入库关联，不跑目录枚举/弱口令/POC/深度利用；
  测绘不再强制依赖 POC，发现的子域名并入 Discover 统一做端口/HTTP/资产登记。
- **子域名业界流水线**：CT 被动收集 → 字典爆破（SecLists 前 1000 高频词，959 条，go:embed
  内置）→ DNS 解析验证（A/AAAA/CNAME + 泛解析检测）→ 排列组合（dnsgen 思想 Go 原生实现）→
  递归（1 层）→ AXFR（miekg/dns，失败静默）；全部走预算闸门与范围闸。
- **CT 三源容错**：crt.sh 源站 502/429 频发，改为 `crt.sh → Cert Spotter → SSLBoard`
  顺序 fallback，任一成功即纳入；SSLBoard 国内直连、免费、CT 子域名树、30 天缓存，
  独立 8s 短超时。全程直连**不需要开 clash**。真实验证 Cert Spotter 拿到 47 个 github.com
  子域、SSLBoard 拿到 156 个 baidu.com 子域。
- **修复 LLM 单发超时不换链**：`shouldFailover` 原先排除 `DeadlineExceeded`，DSH 网关
  `dial tcp i/o timeout` 既不换链也不熔断，63 个补建任务被误判空跑收尾成 done+0 发现。
  现改为父 ctx 未结束的单发超时一律换链并计入熔断。
- **空跑误判 LLM 故障**：`idleHit` 新增连续失败闸门（`idleLLMFailureFloor=3`），最近 3 轮以上
  倒在 LLM 上的任务不判空跑；暂停/排队任务也不再被重启误判空跑（idle 只对 running 生效）。
- **非标准端口 HTTP(S) 全覆盖**：`probeExtraPorts` 改为只要指纹未明确判成非 HTTP 就对开放端口
  做 HTTP+HTTPS 双探测，`https://IP:1234` 这类系统即使指纹失败也能被发现登记。
- **任务重开 / 插队 API**：`POST /api/tasks/{id}/reopen`（含批量）复活终态任务；
  `POST /api/tasks/{id}/promote` 把未开跑任务挪到 FIFO 队首。
- **进程守护**：`jw_watchdog.sh` 每 60s 检查 watcher 与 ICP 查询进程并自动拉起（实测 kill 后
  2 秒内自愈）。

### 2.0.0 — 2026-12-12

- **流量伪装**：v2 请求改为「业务字段 + 随机诱饵」JSON 结构，token 藏在业务字段里，
  并注入随机 UA / Accept / Referer / `X-Requested-With`。河马 scan + deepscan 仍 0 检出。
- **C2**：已落地 webshell 升级成可编排 agent。复用 v2 通道的 exec 操作，**壳模板零改动**；
  心跳带 jitter，任务队列用 `FOR UPDATE SKIP LOCKED` 防并发取重；重启后 pending 任务不丢。
- **内部突防规则引擎**：产出可审计决策序列（discovery / credential / privilege / lateral /
  persist），每条带理由与依据。横向与持久化需显式授权，未获范围审批的横向动作跳过。
- **外部突防编排**：扫描发现自动接成深度任务。只建任务不绕闸门——RCE 固定 `rce_level=1`，
  注入类默认不产出（需显式 `allow_webshell_inject`）。
- **反弹 shell**：按目标已有工具自动选型，投递后自动起监听器。**监听器配置持久化**，
  平台重启后重新监听，目标端载荷带重试循环自动回连。
- **webshell 注入自动选型**：`shell_type` 留空时按落地扩展名 > 上传入口扩展名 > 目标指纹 >
  默认 php 推断，理由写入任务 summary 可审计。
- **修复**：gzip 破坏 token 解析、编排拿不到 POC 子任务的结果、规则匹配不到 CVE 编号类
  线索、同一线索产出重复任务、深度任务关联语义不一致、C2 重复注册静默忽略配置、
  删除 webshell 留下僵尸内网会话、首页静态导出失败、C2 调度器重启后 panic。

### 1.9.4 — 2026-12-11

- **端口暴露协议级核验**：TCP 握手成功不再等于服务存在。对没有被动 banner、也没有 TLS
  的端口补一次按服务类型的最小协议探测，只有拿到该协议应有的应答字节才记为 `Verified`；
  只 accept 不说话的端口仍留在资产里，但不再生成「服务对外暴露」发现，日志写明跳过原因。
- **ICP 查询判定重写**：「确认无备案」必须有可见空态佐证——接口明确返回空列表且页面渲染
  可见空态，或无接口响应但页面有可见空态；否则一律判「查询失败」，不再把真实有备案的
  单位误判成无备案。空态检测排除 `display:none` 与零尺寸的默认占位。
- **ICP 历史查询导出 CSV**：`GET /api/icp/export`，支持 `result` / `company` / `limit`
  过滤，每个备案域名一行，无备案 / 失败企业也各占一行；UTF-8 BOM 保证 Excel 不乱码，
  前端历史查询页加导出按钮。

### 1.9.3 — 2026-12-10

- **专项扫描改为「父任务 + 子任务」两级结构**：选一批 URL + POC 建一次扫描，只生成**一条父任务**；
  引擎按目标派生的 discover / POC 子任务挂在该父任务下作为执行明细，**不再在列表里刷屏**。
  父任务不进扫描队列，实时聚合子任务进度（百分比 + 「指纹 x/y · POC x/y」阶段），
  子任务执行流水线逻辑保持不变。
- **POC 同步改为在线拉取最新模板库**：同步优先从内置的多个国内 GitHub 加速源（`ghfast.top` /
  `ghproxy.net` / `gh-proxy.com` 等）下载 nuclei-templates 主分支，直连兜底、内置快照最后兜底，
  不再是镜像构建期快照；同时跳过 `profiles/`、`wappalyzer-mapping.yml` 等非模板配置文件，
  同步失败数归零。失败条目会打日志（`[pocsync][failed][parse|insert|read]`）便于排查。
- **工作空间新增全局搜索**：`/api/workspace/search` 递归匹配文件名/文件夹名，前端顶部搜索框
  输入即搜（防抖），结果为完整相对路径，可一键跳到所在目录或打开文件。
- **ICP 查询输入框**：去掉占位符里的示例企业名，只保留「企业全称，一行一个（或用逗号分隔）」。

### 1.9.2 — 2026-12-09

- **修复仪表盘数据显示为全 0**：`/api/overview` 与 `/api/tasks` 整包下发上千条任务全文
  （约 1.9MB / 1.7MB），仪表盘每 5 秒轮询堆积超时、前端静默 catch 停在空数组。
  列表 / 聚合接口不再携带全文，`overview` items 截断到 40、统计卡改用全量 `counts`，
  前端仪表盘复用 `/api/overview` 的 `counts`。
- **修复空跑检测重启后失准**：基准改用 DB 持久化的最后活动时间，空转任务重启后
  约 30 秒即判空跑收尾，不再白等一个 25 分钟窗口。

### 1.9.1 — 2026-12-09

- **并发上限 = 存活 LLM 数 × 2**：存活性按池内可用、能构建 provider、未熔断冷却判定。
  LLM 失效则该配置槽位消失、任务排队或经故障转移切到其他配置；恢复后调度器按 FIFO
  自动补位。全部失效时容量为 0，不再沿用旧上限继续打失败请求。
- **任务状态收敛为六种**：创建 / 排队 / 运行中 / 暂停 / 完成 / 失败。`queued` 正式成为
  `status` 取值；历史 `budget` / `timeout` 迁移为完成 / 失败。
- **状态一致性修复**：排队任务不再伪装成运行中；暂停会真正落 `paused`；重启不再复活
  用户暂停的任务；从暂停恢复不再停在 `paused`；schema 迁移改为先删约束→清洗→重建，
  脏数据不会再把进程卡在重启循环。
- **漏扫两阶段流水线**：拆 `discover` / `poc` 两类任务，指纹完成自动激活 POC；
  取消 100 目标上限改为排队；新增纯 POC 模式。
- **取消任务级预算闸门输入**：空跑收尾是唯一自动收尾条件。

### 1.9.0 — 2026-12-08

- **证据链三档判定**：verified / unverified / refuted，按漏洞类最小证实标准；
  缺 proof 先反查流量候选、找到即绑，确实没有才 unverified。报告正文只含 verified，
  unverified 进附录写明缺口。
- **任务窗口流量缓冲**：出口报文按任务落盘，结束即清、24h 兜底；任务中断后 proof 可补绑。
- **漏洞档案**：findings 补 asset_url / company_id / severity_source / dossier_state 等列，
  新增 finding_assets / finding_analysis / finding_report_archive。
- **reproduction v2 强校验**：rationale 四 why + impact；inferred 必须带理由、js 来源带文件与片段。
- **blob 内容寻址 + 确定性渲染**：报告/截图/模板字节入 blob_objects，引用归零回收；
  同输入导出同字节。核验台可逐条复核参数来源与未绑定候选。
- **启动对账与 tmp 分流**：`[boot]` 核对 blob 行数与盘上字节、missing 写日志；
  运行期临时文件统一收进 `tmp/{work,captcha,buffer}` 并 24h TTL。
- **修复**：report_finding 落库 25P02（资产主端点误查不存在的 address 列）；
  删 finding / 报告 不释放 blob 引用；Bypass 被 Normalize 清空。

### 1.8.4 — 2026-12-08

- **ICP 结果全入口入库**：任务预扫（`icpSeedTargets`）与对话工具 `query_icp` 此前只落资产、
  不写 `icp_queries`，于是「任务里查了几百家企业，ICP 页历史一条没有」。现在四条入口
  （页面 / 对话工具 / 任务预扫 / 批量）统一走 `icpRecord`，留痕新增 `source` 与 `task_id`
  两列，历史表多一列「来源」，能追到谁在哪个任务里查的。
- **滑块截图入库（上限 1 万，覆盖最旧）**：浏览器脚本原先把 PNG 写死到
  `/root/1/jingwei-dev/.temp/caps/`（开发机路径，换机器即失、且不进库）。现在脚本以
  base64 事件回传，服务端写 `captcha_screenshots`（bytea + 宽高/距离/求解方式/元数据）；
  `/api/captcha/slider` 与 `solve_slider_captcha` 工具同样留图。超过 **10,000 张**按 id
  覆盖最旧，批量长跑不会把库撑爆。
- **新增接口**：`GET /api/captcha/shots`（元数据 + 总量 + 上限）、
  `GET /api/captcha/shots/{id}`（PNG 原图）；ICP 页新增「验证码截图」卡片回看最近 12 张。

### 1.8.3 — 2026-12-08

- **指纹库随二进制分发**：`assets/fingerprint/finger.yaml` 通过 `go:embed` 嵌入，
  新增 `assets` 包导出原文；镜像与单二进制自带完整规则库。
- **空库启动自愈**：`db.SeedFingerprintRules` 在 `fingerprint_rules` 为空时导入内置规则
  （200 条一批的单事务多值 INSERT，9,962 条约 3 秒），库内已有数据则只打日志不覆盖；
  实测空库首启 `已导入内置规则 9962 条`，二次启动不重复导入。
- 不再需要在新部署上手跑 `cmd/fingerprint-import`（保留该命令用于用外部规则文件覆盖）。

### 1.8.2 — 2026-12-07

- **指纹驱动漏扫**：S1 指纹识别（ARL/fofa 方言，`body/header/title/status/banner/icon_hash`，
  `&&` / `||` / `!` 与括号，favicon MMH3 + MD5 双哈希，落 `asset_fingerprints`）；
  S2 按 `version_min` / `version_max` 双向过滤 POC；S4 扫描独立 worker
  （`scan_concurrency_limit`，1–32，默认 8），与 LLM 任务槽解耦。
- **交付口径固化**：漏扫默认不收低危（medium 起，要 `info` 须显式指定）；
  SQL 注入必须取到数据库名才算确认，否则判「待复核」。
- **轮次不设上限**：只看空跑与超范围——空跑判据看流量（`tool_usage` 出站计数不涨），
  连续 12 轮或 25 分钟无推进才收尾；测完确认无漏洞同样算结果。
- **ICP 闭环**：`icp_queries` 留痕与回放（成功/失败都记）、结果筛选 + 分页、
  「最新登记时间」与「查询时间（精卫）」双列、按查询时间倒序；ICP 查询与建任务双流水线解耦。
- **各页面筛选**：漏扫状态 + 关键字、资产 `has_finding`、报告列表与选漏洞弹窗筛选。

### 1.8.1 — 2026-12-06

- **全局追踪**：首页新增实时板块，聚合渗透任务、POC 漏扫批次、子域名枚举三类工作单元，
  每 5 秒轮询；含本轮口径的批次进度条、分片进度、按完成速率估算的剩余时间。
- **漏扫并行与授权口径**：批次级并行（`maxParallelScans=8`）；创建 / 执行 / 分片 / 续扫
  四处统一走 `guardScanTargets`，任务目标清单即本次授权范围，客户授权清单不再作为漏扫前置，
  资产禁令仍然生效。
- **核验优先级队列**：`exploit` / `waf_bypass`（LLM 验证/利用）排在 SQL/XSS 基线探测之前，
  critical/high 命中的核验不再压在队尾。
- **报告证据链修复**：模板版漏洞报告补「证据摘录（完整核验过程）」章节，步骤报文截断
  8000→16000 字符；请求报文 / 判定响应报文 / 核验结论依据与发现详情页一致。

### 1.8.0 — 2026-12-05

- **ICP 资产测绘**：内置 `query_icp` 按主办单位查工信部备案，批量串行+频控，结果自动入资产库；
  企业名写进任务目标时预扫自动回退到备案查询拿域名。
- **对话侦察工具链**：`query_icp` / `enumerate_subdomains` / `run_automated_scan` 注入对话 agent，
  服务端保证「只有企业名时先查备案、拼出真实域名再交给模型」的顺序。
- **POC 库同步 nuclei 官方模板**：按 template_id 幂等导入，重复同步不产生副本。
- **WAF / CDN 处置约束**：新增 `waf-cdn` skill 与 worker 红线，同目标同路径最多试 2 次、
  CDN 之后不猜源站；`test_waf_bypass` 30 分钟 2 次硬上限。
- 授权模型调整：子域名枚举创建与执行两套口径统一。

### 1.7.0 — 2026-12-03

- **漏洞报告功能栏**：从「发现」勾选漏洞一键带入报告，选模板保存，导出 Word（DOCX）；
  模板内置随程序打包，支持上传自定义 DOCX 模板，报告列表批量下载（单次最多 20 份）。
- **内网拓扑图重做**：按企业分组的四层网络递进——外部边界 → 暴露面 → 内网 → 核心，
  支持企业筛选、层级折叠与节点统计。
- 报告文件名固定为「时间-企业名-渗透测试报告.docx」，导出为强制结构锚点校验。

### 1.6.8 — 2026-11-29

- **主 Agent 继续约束（P21）**：Stop hook 代码闸门——未测资产清零且无未善终意图才允许对话收尾；
  否则注入 blocking 指令强制续跑（覆盖度+穷尽双闸门，默认开，settings 可关）。
- **报告 POC 请求完整性（P22）**：请求必须是完整 HTTP 报文（请求行+头+空行+体），curl/简略
  请求不再当可重放 POC；响应仍裁剪为响应头+命中片段。写入侧同步拒绝 HTTP 类简略请求。
- 前序独立修复：webshell 家族测试外键、chisel 代理绑定可配、Windows PS EDR 探测口径、前端格式化。

### 1.6.7 — 2026-11-28

- **工作空间空白修复**：`wsRel()` 保留工作空间根为 `.`（此前返回空串，Go 1.24+ 的
  `os.Root.Stat("")` 报 `empty path`，令工作空间列表 404、报告生成链路受影响）；
  新增回归测试 `TestWorkspaceRootListsSuccessfully`。无数据库迁移，原地升级。

### 1.6.6 — 2026-11-20

- **高对抗能力大版本（P1–P20）**：平台侧 8 项（操作审计导出 / 多出口代理池 / 站群资产聚类 /
  请求节奏自适应 / 蜜罐行为识别 / api-recon 自动化 / 批量任务工作流 / 被动线索入口默认关）、
  RCE 3 项（验证阶梯逐级授权 / observed-inferred-failed 置信度 / java-chains 无 sidecar 覆盖）、
  权限维持 3 项（环境适配探测 / TTL 自动回收默认关 / 痕迹矩阵动态更新）、木马隐蔽 4 项
  （载荷族归并 / 双密钥轮换过渡期 / 零自发心跳 / 部署前冲突检测）、Shell 管理 2 项
  （多会话标签化+批量只读 / 失效分类+审计导出+大文件续传）。
  全部在 WSL Ubuntu 靶机完成 20/20 端到端验收，详见 Changelog 与 docs/高对抗能力实机验收报告.md。

### 1.6.5 — 2026-11-18

- **工程与署名治理**：Go 模块路径更正为 `github.com/Domren/jingwei`（原路径指向已不存在
  的仓库，第三方无法 `go get`）；NOTICE / README / DEPLOY 上游链接改为可点验的
  RuoJi6/ARTEX 并注明原仓库已下架闭源；CHANGELOG 历史链接迁移并加注。
  纯工程修正，无功能变更，无数据库迁移。

### 1.6.4 — 2026-11-17

- **Kerberoasting 真实实现**：`scanner/kerberos_real.go` 进程内实现替换预留桩——LDAP
  枚举带 SPN 的服务账户、gokrb5 申请 TGS，支持明文口令与 NT hash 两条预认证路径；
  破解原语 `scanner/krbcrypt` 对齐 RFC 4757；`cmd/jingwei` 启动时接线，credscan /
  topology 及后续调用方直接可用。附带 `cmd/kerberoast-e2e` 端到端验收入口。
- **Windows 通道四处实机缺陷收口**：GBK 输出入库 500（按无效字节占比整串转码，逐段
  切分会切错）、1 MB 多块上传全 400（分块 4096→4095，base64 padding 不再落在流中间）、
  PowerShell 部署被误判失败（CLIXML 结束标记被黏连）、服务撤销永远等不到删除
  （`ServiceController` 没有 `Delete()`，改走 `sc.exe delete`）。
- **归并与留痕回填**：`UpsertEndpoint` 从 URL host 自动回填 `ip`；`report_finding` 对
  「带参数步骤但无参数来源」改硬校验；worker 轮记录补齐 model 与 profile。
- **实机验收**：Windows 四组双会话全 200、Samba AD 上 Kerberoasting 四步全 PASS、
  三 Linux 靶机 100 轮干净复跑（12 findings，36.2 万输入 token/问题）；`go test ./...` 全绿。

### 1.6.3 — 2026-11-13

- **LLM 活性监督补齐 worker 侧**：每次模型调用=一轮（`llm_rounds` 留痕 + 首帧超时 +
  十类错误分类），端点卡死不再等 27 分钟意图墙钟；流式轮级 token 折算修复（此前恒 0）。
- **出站收口与授权**：`http_send` 工具（强制浏览器 UA、记录代理出站、不跟重定向）+
  运行时 .curlrc 兕底；任务创建必选授权粒度（ip_port / by_ip），guard 对未登记端口硬拒绝；
  任务级预算闸门（规划轮数 + 累计输入 token，命中走与超时同一套优雅收尾并落 `stop_reason`）。
- **worker 上下文增量化**：compaction 窗口压到 100K，早裁早省，单次调用输入 token 显著下降。
- **请求重发二进制正文**：带 JWT 的 multipart 文件上传修复（body_base64 无损通道、
  报文解析保留 CRLF）；出站报文不再带自研品牌与工具签名 UA。
- **实机验收**（三 Ubuntu 靶机）：数据质量四判据全过、预算/超时收尾时序实测有效；
  `go test ./...` 22 包全绿。无破坏性迁移，原地升级。

### 1.6.1 — 2026-11-10

- **补账版本**：修复扫描增量对比在空增量时前端白屏（差集列表恒序列化为 `[]`）、对外交付导出被
  丢失的 0 字节证据 blob 拖垮（空正文无损还原、非空缺失仍报错）。
- **WAF 绕过两条欠账收口**：空参数名不再产生 `?=<载荷>` 假注入点（变形标「未发起」，不发包、
  不占预算、不留假痕迹）；重试模式/预算/止损阈值进表单高级选项与 API 收口（硬上限 64）。
- **工程**：`staticcheck` 17 项死代码与 4 项废弃 API 逐项核对清零；发版 checklist 补 tag 形态与
  门禁提交两条。无数据库迁移，原地升级。

### 1.6.0 — 2026-11-09

- **弱口令检测 21→31 个协议，全部有真实服务端用例**：补 MSSQL / SMB / RouterOS / Jenkins / JBoss(WildFly) /
  SVN / SNMP / smtp-ssl 并在真服务上走命中与拒绝双路径；RDP 如实「不可判定」；Oracle / WebLogic / WinRM /
  CobaltStrike 因验不了整条删除。内置字典拆 core/vendor 两档（内容版本 `2026.11`）并按协议重排条目顺序。
- **长跑可靠性**：断点续扫（分片计划钉住、布局不符拒绝续、打断只补剩下）、隔离容器性能基线（带环境指纹拒比）、
  隧道并发预算（超限排队而不是把通道挤死）。
- **判定口径**：XSS 由镜像内 Chromium 真执行判定（反射/执行分记，跑不起来判「待复核」）；WAF 自适应重试
  （基线先探、按拦截形态重排、预算封顶与四种停止原因逐发留痕、绕过强制人工复核）；exec() 语境命令编码助手
  （shell/argv/单串三种语境真实进程等价验证）。
- **侦察与横向**：子域名枚举成任务（泛解析判据 + 解析 IP 直接进端口探测，公开接口默认关）；终端防护识别与
  补丁基线进发现台账并作决策输入；凭据跨主机复用批次台账可整体撤销；维持痕迹矩阵与密钥轮换批量补救。
- **工程**：IPv6 目标（裸地址与 `[ipv6]:port`，一条坏目标不拖垮整批）；界面视觉验证与平台自检进发版必过门；
  CHANGELOG↔README 一致性自动校验；`tools/envaudit` 继续钉住「代码读了但部署配不上」。
- **验证**：四组合全量测试全绿；31 协议真机用例（credscan-lab / six-pack / smtps-lab，SQL Server 2022、
  Samba 4.24、WildFly 25、RouterOS CHR、Jenkins LTS、xrdp、snmpd、svnserve 等真实服务）。

### 1.5.0 — 2026-11-05

- **弱口令检测**（深度利用 → 弱口令检测）：21 协议、六态、原始报文；任务/字典/进度/报告/LLM 工具齐全；
  真机验证台 27 条用例 / 21 个协议全过，真机逼出 12 条线上缺陷并逐条修掉；SNMP 与二档 8 个协议如实标「暂不支持」。
- **客户授权清单与目标策略**：授权清单 + 排除项 + 时间窗；范围外目标在创建与执行两处都被拒（不建任务、不发包）；
  拒绝按任务与成因计数，拦截页可见。
- **客户交付版报告与对外导出**：`format=client-md` 与 `audience=external`，只含已确认项，口令打码或省略报文。
- **增量视图与复测**：两次扫描对比区分「已修复」与「目标不可达」；复测结论追加进漏洞报告并联动状态。
- **内网与通知**：信息收集脚本库（15 条只读脚本、结构化入库）、撤离后台账外残留扫描、落地物到期/复测/残留事件通知。
- **修复**：隧道自动选型、非精卫载荷的措辞、构建换源；统一测试暴露的 14 条缺陷全部修复
  （路由未注册、提交漏文件、数组列读不回、CORS 通配等）。
- **验证**：四组合全量测试全绿；浏览器端到端；平台自身安全回归 20 项全 PASS。

### 1.4.2 — 2026-11-04

- **部署侧修复（无新功能，可原地升级；不需要重建数据库）**：`docker-compose.yml` 用白名单注入环境变量，
  代码里 `os.Getenv` 读的 10 个运行时开关从来没被传进容器，在 `.env` 里写了也不生效：
  `JINGWEI_PIVOT_SERVER`（内网隧道控制端地址）、`JINGWEI_GUARD_ENFORCEMENT`（范围管控强度）、
  `JINGWEI_WEBSHELL_TTL_HOURS` / `JINGWEI_MEMSHELL_TTL_HOURS`（落地物过期）、`JINGWEI_LLM_STREAM`、
  `JINGWEI_LLM_CALL_TIMEOUT`（根 compose 漏配）、`JINGWEI_BTW_MAX_OUTPUT_TOKENS`、
  `JINGWEI_WEBCRACK_BRIDGE` / `JINGWEI_WEBCRACK_PYTHON`、`JINGWEI_CONFIG` / `JINGWEI_SKILL_DIR`。
  其中控制端地址缺失会让隧道自动选型直接返回「未配置」，chisel 与 ssh 两条自动生成
  部署命令的路在按文档部署的实例上整体不可用。
- **端口与 DSN 覆盖对齐**：根 compose 的监听端口此前写死 `9790/9791`，文档让改的
  `JINGWEI_WEB_PORT` / `JINGWEI_PROXY_PORT` 不起作用；`JINGWEI_PG_DSN` 也只能在 Release 那份里覆盖。
  现在两份 compose 行为一致。
- **新增审计测试**：`go test ./tools/envaudit/` 要求源码（非测试文件）里读的每个环境变量，
  要么在两份 compose 与 `.env.example` 里都有落点，要么在豁免表里写明理由——防止这类缺陷复发。
- **文档**：DEPLOY §4 补齐控制端地址与各开关的语义、默认值与安全含义（`JINGWEI_GUARD_ENFORCEMENT`
  放宽等于主动降低越界拦截）；§10.2 新增「拉取失败通常是 dockerd 的代理进程没在监听」的判读方法。

### 1.4.1 — 2026-11-04

- **安全加固（无新功能，可原地升级）**：
  - 会话 cookie 的写操作（`POST`/`PUT`/`PATCH`/`DELETE`）必须同站：优先按 `Sec-Fetch-Site` 判定，
    头缺失时校验 `Origin` 的协议 + 主机 + 有效端口，两者都没有就拒绝；显式 `Authorization` 请求豁免。
  - 目标范围与资产禁令改为**失败关闭**：读平台禁令、任务范围、公司资产展开任一失败即拒绝工具调用，
    不再「记一行日志然后放行」；数据库抖动会表现为工具调用失败并提示稍后重试，这是设计行为。
  - 工作区七个文件接口统一改用 `os.Root` 固定根目录，软链跟不出去，也挡住「检查通过后目录被换成
    软链」的竞态；下载不再按路径二次解析。
- **修复**：自定义 HTTP 工具的代理地址重复拼协议头（`http://http://…`）导致工具请求全挂；
  Skill 覆盖安装先删旧版、新版装失败就两头落空——改为先备份再换，失败回滚，回滚也失败时告知备份路径；
  演示数据模式（`NEXT_PUBLIC_MOCK=1`）下「发现」页按任务/系统分组时崩溃。
- **验证**：新增 4 个测试文件 9 个测试（跨站 cookie、策略失败关闭、软链替换竞态、上传不跟软链、
  skill 回滚、代理地址不重复拼）；全量测试 URI 与 keyword 两种 DSN 写法各一轮无失败；
  演示站发现页四个页签逐个点开确认渲染正常，不只是「不报错」。

### 1.4.0 — 2026-11-03

- **加密 v2 WebShell 协议**：握手派生会话密钥（密钥不出现在流量里）、AEAD 加密、时间戳 + nonce 防重放、
  随机请求载体，支持 PHP / JSP / ASPX 与 Windows `cmd` / `powershell` 壳；载荷多态混淆（填充、注释、
  函数名随机化）与 SHA-256 载荷指纹、部署后自检。
- **大马、内存马与半持久化**：v2 通道上的文件管理（目录列表、分块读写、重命名、删除、改权限）；经 JSP
  父壳注入 Filter / Servlet / Listener / Valve / Agent 五类内存马并可撤销；PHP `auto_prepend_file`
  前置载荷透传原页面、不改站点行为。
- **WebShell 工作台**：一条壳一个对话框——虚拟终端（当前目录、退出码、耗时、stderr 着色、`cd` 续用、
  历史翻阅、超时档位 15/30/60/120/300 秒）、文件管理、系统信息（12 个分区 + PHP 解释器自述）；
  内网 SSH 会话与它共用同一个终端组件。
- **内网**：只有 22 端口、没有 web 服务的主机也能建受管会话；目标上已有的文件可登记成受管壳；
  新增凭据台账页签与隧道台账的 `listen_side`（监听开在目标侧还是控制侧）。
- **密钥与静态数据**：签名根密钥改存数据库单行表，容器重建不再重新铸钥匙（升级既不用重新登录，
  也不用重投 webshell）；内网口令与模型 API 密钥按用途派生密钥密封入库，接口不再回显明文。
- **修复**：等不到回包不再报成「shell 坏了」（九处传输错误不再被压平成字符串）；系统族探测没答时不再
  被猜测永久钉死；同一内网会话改为轮次互斥；系统信息不再被一次根目录遍历拖死整面板；不带 `type` 的
  资产查询不再被兜底成 `root_domain`（内网拓扑图此前对没有根域名的目标永远空白）。
- **文档**：README 截图换成 Jingwei 自己的界面（演示数据 + 1.4.0 实机实例两组，共 20 张）。
- **维持与撤离**：落地物台账增加指纹、TTL 与幂等判定；撤离支持 dry-run 预览、残留扫描、可选自动删壳，
  失败项保持可重试。
- **工程**：测试并行隔离（每包独立 schema + 套件锁）、浏览器端到端脚本随仓库提供于 `tools/e2e/`、
  仓库根 `Dockerfile` 可直接构建。

### 1.3.1 — 2026-11-01

安全修复版本，针对 1.3.0 自测发现的登录面问题：

- 登录与首次初始化必须完成服务端生成的一次性滑块验证码（绑定客户端 IP、3 分钟过期、单次使用、
  容差 ±6px，并按 IP 限制签发频率）。
- 同一 IP 15 分钟内失败 5 次锁定 15 分钟，返回 `429` 与 `Retry-After`；锁定期间即使密码正确也不下发会话。
- 认证接口请求体上限 16 KiB（超出 `413`）、认证读取超时 10 秒；HTTP 服务补 `ReadHeaderTimeout` /
  `ReadTimeout` / `IdleTimeout` / `MaxHeaderBytes`（不设 `WriteTimeout`，避免截断 SSE）。
- 会话改为可撤销的 `HttpOnly` Cookie（`SameSite=Strict`，HTTPS 下带 `Secure`，24 小时）；JWT 增加版本
  声明并与库中值比对，修改密码立即吊销全部旧会话；不再接受 `?token=`，前端不再把令牌写入 localStorage。
- 兼容性：从 1.3.0 升级需重新登录；HTTPS 反向代理需传递 `X-Forwarded-Proto: https`。

### 1.3.0 — 2026-11-01

- **利用闭环**：sqlmap 确认注入后按账户与 DBA 权限评估升级严重级；弱口令确认后自动排队 Webshell 注入，
  同一主机不重复上传。
- **内网横向**：`intranet_recon` 收集网卡、路由、ARP、监听端口；凭据台账记录来源与原始证据，跨主机
  复用前先验证；隧道支持 SOCKS5 与端口转发两阶段生命周期；目标扫描、弱口令、深度利用均可经隧道出站。
- **权限维持**：可撤销落地物台账，每条带部署、验证、撤销命令与执行证据；Linux 标准模块 cron / systemd /
  ssh_key，Windows 标准模块计划任务与注册表启动项。
- **撤离清理**：按台账 id 倒序撤销并逐条验证，随后拆隧道、释放受管回调与监听、关闭会话；失败项保持
  active 供重试，提供撤离预览与撤离报告。
- **通用滑块验证码求解**：纯 Go 图像匹配（轮廓 + 内容匹配，可生成拟人轨迹），提供 API、agent 工具、
  CLI 子命令与 Go 包多种入口；弱口令引擎内嵌纯 HTTP 滑块自动化，识别被拒自动换图重试。
- **修复**：nuclei DAST 与旧式 payload 模板互斥加载导致一半模板被静默跳过；软 404 / 403 路径误登记为
  系统；预扫 POC 误报；Windows 会话命令静默假成功；证据报文丢失 Host 与重定向后的会话 Cookie。

### 1.2.2 — 2026-10-30

文档补丁，功能与 1.2.1 相同：README 增加交流二维码，部署文档、Compose 默认镜像标签与前端包版本同步。

### 1.2.1 — 2026-10-30

发布包清理补丁，功能与 1.2.0 相同：移除工具说明中的真实公网地址示例，改用文档保留地址，
源码包与镜像不再包含该地址。

### 1.2.0 — 2026-10-30

把「扫到什么报什么」推进到「固定流程必跑基础漏洞」：

- **应用层发现与登录页发现**：按内置路径字典、robots/sitemap、页面链接与 SPA 路由识别子路径系统，
  随机路径 soft-404 基线过滤「全路径同响应」，结果作为系统级资产入库。
- **固定渗透基线**：弱口令（镜像内置 WebCrack 引擎跑 admin 字典）与 SQL/XSS 注入点枚举作为必跑步骤，
  不依赖 nuclei 是否命中；参数位置交给内置 sqlmap / dalfox 专项判定，同一位置只付一次工具成本。
- **LLM 任务先探测后渗透**：规划前完成端口、指纹、应用层发现与 POC 初筛；场景链由代码按意图路由注入，
  不靠模型自觉；新增蜜罐评分、每任务固定 UA、审批「一键放行」、会话自动标题。
- **证据与复现**：证据质量校验拦截「见截图」式占位；原始报文取证截图、报告分页、请求重发、
  跨任务凭据库、内网拓扑页。
- 工程标识从 ARTEX 全面切换为 **Jingwei**。

### 1.1.0 — 2026-10-26

- **不依赖 LLM 的自动化漏扫引擎**：端口探测 + 25,136 条 FLUX 指纹 + nuclei 模板并发执行，命中直接生成
  漏洞发现；扫描完成后自动串联复核、深度利用、WAF 绕过与可选 WebShell 注入。
- 注入类判定改由 sqlmap / dalfox 专项验证器自证；时间盲注按响应预算止损，不再误报或挂死。
- **可复现报文**：每条发现绑定完整原始请求/响应，多步 POC 保存整条报文链；非 HTTP 协议（Redis RESP、
  MySQL 握手、SSH banner）按协议本身出十六进制字节；报告支持 DOCX / HTML 导出。
- 反证判定区分确认/误报并回写状态，同一漏洞跨轮次去重；漏洞列表按任务、按系统分组。
- 新增「深度利用」一级栏与六个子页、java-chains 可选 sidecar 与 MCP 链路、内网两阶段能力与
  受管资源台账 / 端口审计。
- **安全边界**：工具调用统一经 Guard 做目标范围、出站控制、不可信内容标记与密钥脱敏；worker 利用结束
  清理痕迹，不在目标遗留测试文件。
- LLM 稳定性：连接池健康重试、单次调用超时、任务停滞检测自动暂停、按模型实时计量。
- 发现 / 任务 / 资产 / 公司四类列表批量删除；测试进程强制使用独立测试库，不再接管生产任务。

### 1.0.0 — 2026-10-22

- **品牌化**为「精卫 Jingwei」：控制台、登录/初始化页、侧栏、报告、通知、后端 Banner 与健康检查服务名；
  新增《使用须知》、首次启动密码初始化与管理员改密流程。
- **POC 模板库**：nuclei YAML 的搜索、筛选、统计、详情、上传、启停、删除与批量执行；内置 nuclei 3.11.1，
  首版导入 13,058 条模板；修复 YAML 转义 NUL 导致写库失败，补齐 `tcp` / `udp` / `workflows` 协议识别。
- **发布方式改为 Docker-only**：GitHub Actions 构建 AMD64 / ARM64 镜像，原生 runner 冒烟测试后推送 GHCR；
  Release 自动附带 `docker-compose.yml`、`DEPLOY.md` 与镜像 digest；新增 `deploy/docker-compose.yml`
  与 `deploy/.env.example`，支持独立卷、健康检查与端口覆盖。

## 截图

> 标注「演示数据」的页面取自内置演示数据集（`NEXT_PUBLIC_MOCK=1`：域名 `acme.com`、地址为 RFC 5737
> 文档保留段）；其余取自 1.4.0 实机实例，目标是本地 Docker 隔离靶机，地址均为内网段。

### 平台与 LLM 协同（演示数据）

| 仪表盘：Token 消耗、活动流、发现概览 | 任务列表：目标进度与漏洞分级 |
| :---: | :---: |
| ![仪表盘](screenshots/dashboard.png) | ![任务](screenshots/tasks.png) |

| 人在环路对话：注入 hint、旁路提问 | LLM 录制：逐轮请求与工具调用回放 |
| :---: | :---: |
| ![对话](screenshots/chat.png) | ![LLM 录制](screenshots/llm.png) |

### 无 LLM 扫描与可复现证据（实机）

| 自动化漏扫：端口探测 + 指纹 + POC 命中 | 发现：按任务与系统分组，可批量整理 |
| :---: | :---: |
| ![自动化漏扫](screenshots/scans.png) | ![发现](screenshots/findings.png) |

| POC 库：内置 1.3 万条 nuclei 模板 | 资产：企业 / IP / 子域 / 服务 / 应用 / 接口分层 |
| :---: | :---: |
| ![POC 库](screenshots/pocs.png) | ![资产](screenshots/assets.png) |

### 流量、拦截与拓扑

| 流量（演示数据）：全局录制代理 | 命令拦截（演示数据）：规则 + 模型兜底 |
| :---: | :---: |
| ![流量](screenshots/traffic.png) | ![拦截规则](screenshots/intercept.png) |

| 内网拓扑（演示数据）：按资产类型分层 | 请求重发（实机）：原始报文重放，时钟块可左右拖拽 |
| :---: | :---: |
| ![内网拓扑](screenshots/topology.png) | ![请求重发](screenshots/repeater.png) |

### 深度利用（实机）

| WebShell 管理：存活检测与加密 v2 协议 | 工作台 · 虚拟终端：当前目录、退出码、耗时 |
| :---: | :---: |
| ![WebShell 管理](screenshots/webshells.png) | ![工作台终端](screenshots/workbench-terminal.png) |

| 工作台 · 文件管理（大马） | 工作台 · 系统信息：一次往返采集 12 个分区 |
| :---: | :---: |
| ![文件管理](screenshots/workbench-files.png) | ![系统信息](screenshots/workbench-info.png) |

| 内网渗透：会话 / 隧道 / 凭据 / 落地物 | 会话终端：与工作台共用同一组件 |
| :---: | :---: |
| ![内网渗透](screenshots/intranet-sessions.png) | ![内网会话终端](screenshots/intranet-terminal.png) |

| 凭据台账：口令只写不读 | 受管资源与端口审计：到期自动回收 |
| :---: | :---: |
| ![凭据台账](screenshots/intranet-credentials.png) | ![受管资源](screenshots/resources.png) |

---

## 快速开始（Docker）

> 自 1.0.0 起仅通过 Docker 镜像分发，不再提供预编译二进制或页面一键换装。
> 完整参数、备份恢复与故障排查见 [DEPLOY.md](DEPLOY.md)。

**环境要求**：Docker Engine 24+、Docker Compose v2，`linux/amd64` 或 `linux/arm64`，
建议 2 核 CPU / 4 GB 内存 / 10 GB 磁盘。

### 方式一：使用仓库内 Compose（推荐）

```bash
git clone --depth 1 --branch v2.2.7 https://github.com/Domren/Jingwei.git
cd Jingwei/deploy
cp .env.example .env
# 编辑 .env：至少修改 POSTGRES_PASSWORD
docker compose pull
docker compose up -d
```

### 方式二：只下载 Release 部署文件

```bash
mkdir jingwei && cd jingwei
curl -fsSLO https://github.com/Domren/Jingwei/releases/download/v2.2.7/docker-compose.yml
curl -fsSLo .env https://raw.githubusercontent.com/Domren/Jingwei/v2.2.7/deploy/.env.example
# 编辑 .env 后启动
docker compose pull
docker compose up -d
```

启动后访问 `http://<服务器IP>:9790`。首次进入会跳转到初始化页，设置管理员密码；
用户名固定为 `Jingwei`。流量录制代理只监听宿主机 `127.0.0.1:9791`。

### 镜像访问

镜像发布在 GitHub Container Registry：

```bash
docker pull ghcr.io/domren/jingwei:2.2.7
```

仓库维护者将 Package 设为公开后可直接拉取。若镜像仍为私有，请使用具备
`read:packages` 权限的 GitHub Token 登录（Token 不要写入 `.env` 或提交到仓库）：

```bash
echo "$GHCR_TOKEN" | docker login ghcr.io -u Domren --password-stdin
```

### 配置

部署目录的 `.env` 由 Docker Compose 自动读取：

| 变量 | 必填 | 说明 |
| --- | :---: | --- |
| `POSTGRES_PASSWORD` | 是 | 数据库密码，建议使用字母数字强随机值 |
| `POSTGRES_USER` / `POSTGRES_DB` | 否 | 默认均为 `jingwei` |
| `JINGWEI_IMAGE` | 否 | 默认 `ghcr.io/domren/jingwei:2.2.7` |
| `JINGWEI_WEB_PORT` | 否 | Web/API 宿主端口，默认 `9790` |
| `JINGWEI_PROXY_PORT` | 否 | 流量代理宿主端口，默认 `9791`，仅绑定 `127.0.0.1` |
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` | 否 | 也可启动后在 UI 配置 |
| `JINGWEI_LLM_PROVIDER` / `JINGWEI_LLM_MODEL` / `JINGWEI_LLM_BASE_URL` / `JINGWEI_LLM_PROXY` | 否 | 自定义 OpenAI 兼容端点或代理 |

密码含 `@`、`:`、`/` 等特殊字符时会被直接拼入 DSN，请改用 URL 编码后的
`JINGWEI_PG_DSN` 覆盖完整连接串，或使用字母数字密码。

### 升级

```bash
# 先备份数据库与 data 卷
docker compose pull
docker compose up -d
```

数据库结构在应用启动时幂等迁移，无需手动执行 SQL。回滚时把 `.env` 中的
`JINGWEI_IMAGE` 改回旧 tag 再 `docker compose up -d`；数据库迁移不会自动回退，
重要升级前请先备份。

### 数据持久化

| 卷 | 内容 |
| --- | --- |
| `jingwei_pgdata` | PostgreSQL 全量数据（任务、配置、POC 模板等） |
| `jingwei_jingwei_data` | `/app/data`：JWT 签名密钥、流量录制等运行数据 |

默认不暴露 PostgreSQL 端口；请勿把 `9791` 代理端口开放到公网。

---

## 反向代理（HTTPS）

前端、API 与 SSE 活动流由同一个后端端口提供。公网部署建议只开放 443，
将 `127.0.0.1:9790` 留在内网。SSE 是长连接，反代必须关闭缓冲：

```nginx
server {
    listen 443 ssl;
    server_name jingwei.example.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:9790;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;

        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

可在「系统配置 → HTTP Basic Auth」再加一层访问验证。健康检查接口为
`GET /api/health`，保持公开且不返回敏感信息。

---

## 从源码构建镜像

发布镜像由 GitHub Actions 在原生 AMD64 / ARM64 runner 上构建并验证，流程见
[`.github/workflows/release.yml`](.github/workflows/release.yml)。本地构建需要
Go 1.26+、Node.js 22+ 与 Docker：

```bash
# 1. 构建前端静态产物
cd web && npm ci && npm run build:static && cd ..

# 2. 嵌入前端并编译 Linux 二进制
rm -rf server/webui/dist && cp -r web/out server/webui/dist
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags embedui -trimpath \
  -ldflags "-s -w -X main.version=2.2.7" -o dist/amd64/jingwei ./cmd/jingwei

# 3. 构建运行镜像
docker build --network=host --build-arg TARGETARCH=amd64 \
  -t jingwei:2.2.7 .
```

本地开发运行后端与前端的方法见 [DEPLOY.md](DEPLOY.md#从源码开发)。

## 技术架构（摘要）

- **后端**：Go 单二进制，内嵌 Next.js 静态前端；PostgreSQL 16 持久化；JWT 鉴权。
- **调度**：planner 负责拆解与排序意图，worker 执行具体动作，main-agent 维护主链路；
  事件驱动、无状态会话，支持多 worker 过程级信息交换。
- **双图**：探索图记录攻击路径与事实，资产图归并域名/IP/端口/站点/端点；
  已测节点高亮，支持覆盖图查看与折叠。
- **工具链**：镜像内置 nmap、curl、nuclei、Playwright Chromium 等常用组件；
  工具与 MCP/Skills 可在系统页扩展。
- **流量**：内置 MITM 代理录制请求/响应，供发现证据与报告引用。

更细的引擎生命周期、意图状态机与多轮规划说明见上游 ARTEX 仓库
（[RuoJi6/ARTEX](https://github.com/RuoJi6/ARTEX)；原 Autumn-27/ARTEX 仓库已下架，此为社区持续维护版）。

## 发布流程

1. 更新版本号与 `CHANGELOG.md`，提交到 `main`。
2. 创建并推送 `vX.Y.Z` 标签。
3. GitHub Actions 自动构建前端与双架构二进制，在原生 runner 上启动容器做健康检查，
   推送 GHCR 镜像，并创建 GitHub Release（附带 `docker-compose.yml`、部署文档与镜像 digest）。

发布只使用仓库内置 `GITHUB_TOKEN`，无需配置 Docker Hub 凭据。

## 交流

扫码关注微信公众号 **网安智界**，在公众号后台私信即可入群交流。

<div align="center">

<img src="screenshots/wechat-qr.jpg" alt="微信公众号 网安智界" width="240" />

</div>

## 许可与免责声明

### 开源协议

本项目采用 **GNU Affero General Public License v3.0（AGPL-3.0）**，完整条款见
[LICENSE](LICENSE)。任何人都可以自由使用、修改和分发本项目，但衍生作品必须同样以
AGPL-3.0 开源；若修改后通过网络向用户提供服务，必须向这些用户公开对应的完整源码。
原始版权、许可与署名信息不得移除，详见 [NOTICE](NOTICE)。

本项目基于 ARTEX 二次开发：

- 上游作者与源头：**Autumn-27/ARTEX**（AGPL-3.0；原仓库已下架闭源）
- 开源维护版：[RuoJi6/ARTEX](https://github.com/RuoJi6/ARTEX)
- Jingwei 新增与修改：Copyright (C) 2026 Jingwei contributors

### 允许使用范围

- 仅可用于**阅读、学习与研究源码**，以及在**本地隔离环境**中进行技术原理验证；
- 适用于个人学习、学术研究、代码审阅等非攻击性用途。

### 禁止事项

- **严禁使用本工具对任何网站、线上服务或联网系统发起扫描、探测、利用或攻击**
  （无论是否获得授权、是否为自有资产）；
- 严禁用于任何实际的渗透测试、攻防对抗或生产环境；
- 严禁用于非法入侵、数据窃取、勒索、拒绝服务或任何破坏性、犯罪性活动；
- 严禁利用本工具从事违反所在国家/地区法律法规的行为。

### 合规责任与免责

使用者须自行遵守所在国家/地区关于网络安全、数据保护与计算机犯罪的全部法律法规
（在中国大陆包括但不限于《网络安全法》《数据安全法》《个人信息保护法》及相关司法解释）。
**因使用本工具产生的一切法律责任与后果，均由使用者自行承担。**

本项目按“现状（AS IS）”提供，不附带任何明示或默示的担保。作者及贡献者不对使用本工具
（无论使用方式是否得当）所导致的任何直接或间接损失、数据丢失、系统损坏或法律纠纷承担责任。
**下载、安装或使用本项目，即表示你已阅读、理解并同意上述全部条款。**

> AI生成
