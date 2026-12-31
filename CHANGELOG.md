# 更新日志

本项目的重要变更记录在此文件中，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [2.3.2] - 2026-12-31

### 移除

- **GitHub PoC 检索与 CVE PoC 采集下线**：移除深度利用下的 GitHub PoC 检索页与 CVE PoC 采集页，
  删除对应接口、定时采集调度、LLM 工具、独立采集进程 `cmd/cvepoc` 及转换/分类/数据访问代码
  （约 4100 行）。历史表 `cve_intel`、`cve_poc_runs` 与已入库的 `poc_catalog` / `poc_templates`
  保留，不自动删除数据。

### 新增

- **逻辑漏洞检测第二轮增强**：恢复未授权访问 / 认证绕过探测器（IDOR 与垂直越权保持停用）；
  新增 API 契约链式探测——解析 Swagger/OpenAPI 契约后只尝试安全只读接口，检测认证绕过与未授权访问，
  支持 `swagger-resources` 二级契约发现、JSON 数据字段判定，并放开非破坏性 POST；
  `logic_probe` 独立任务接入 JS 接口提取（内联、外链、拼接、baseURL + 鉴权参数）。
- **运行日志 SQL 线索自动验证**：运行日志出现 SQL 语句/表名时先标注敏感信息，再顺线索自动测 SQL 注入；
  测不出时只按 low 敏感信息标注。
- **逻辑探测并发池可配置**：`deep_logic_concurrency` / `deep_llm_concurrency` 改为读取系统设置，
  默认 4，范围 1–64。

### 修复

- **逻辑探测误报治理**：错误页、登录页、门户页、静态文档、假压缩包、文档示例、密文 AKIA、
  phpinfo-LFI、静态页验证码 9 类情形收紧判定；运行日志 / Git 仓库 / SOAP WSDL 三类必须泄露
  账号口令或公民信息才报；剔除点击劫持与 Cookie 属性规则（修复 329 条复核误报）。
- **响应体上限截断大契约**：深度利用响应体上限由 1 MiB 提升到 4 MiB，避免大型 OpenAPI/Swagger
  文档（如 1.23 MiB、798 接口）被截断后 JSON 解析失败而漏报。
- **脏资产 host:port:port**：拼 URL 前统一剥离端口，杜绝重复端口的资产。
- **LLM 规划失败不再直接判死**：连续规划失败达到上限后放回队列尾部重试（上限 3 次），
  超过上限才保持 failed。
- **逻辑探测池满空转**：并发池满时改为放回队列并结束本轮认领；任务完成后补 wakeup。

### 变更

- `docker-compose.yml` 为 postgres 与 jingwei 服务固定容器名 `jingwei-postgres` / `jingwei-jingwei`。

## [2.3.1] - 2026-12-29

### 新增

- **资产搜索、筛选、导出**：新增 `GET /api/assets/filter`（关键词 + 归属单位 / 价值分级 / 状态码 /
  服务类型 / 技术栈 / 蜜罐 / 排序 / 只看有漏洞，服务端分页）、`/api/assets/filter/facets`（下拉框可选值与计数）、
  `/api/assets/export`（CSV 带 UTF-8 BOM，或 JSON；31 列含「归属单位」「漏洞数」「关联任务」，单次上限 5 万行）。
  列表与导出共用同一套筛选条件。资产页新增筛选栏与导出按钮。
- **企业「更新」按钮**：新增 `POST /api/companies/{id}/refresh`，一键重跑 ICP 备案查询 + 子域名枚举 +
  资产测绘（`mode=recon`，只做端口与服务探测，不跑 POC）。ICP 走后台执行，接口立刻返回已发起的任务清单。
- **API 文档**：顶栏版本号前新增入口，收录认证、渗透任务、资产、企业、发现、自动化漏扫、ICP 与子域名、
  深度利用共 8 组 30 个对外稳定接口，含参数表、返回示例与 curl。
- **资产页企业列**：IP、子域名、应用、服务四个 tab 新增「企业」列，无归属显示「未归属」。

### 变更

- **越权类探测器停用**：移除 `probeUnauthorized` / `probeAuthBypass` / `probeIDOR` / `probeVertical`
  四类越权探测的编排调用（保留 `probeBrokenAuth`）。原因是原理上无法成立——判定需高低权会话基线，
  而批量任务普遍不提供。函数实现保留未删，需要时可恢复调用。
- **逻辑漏洞口径白名单**：新增 `server/logickind_fix26.go`，按漏洞性质把 54 个 Kind 分流到
  `logic-`（26）/ `exposure-`（17）/ `misconfig-`（4）/ `injection-`（3）/ `credential-`（2）/
  `input_validation-`（1）/ `design-`（1），未登记的一律落 `other-`。落库 templateID、summary 标签、
  报告来源、`scan_task_results.Type` 与编排层统计全部跟随口径。
- **资产页去掉「接口」tab**：不再展示 endpoint 类型。
- **设置面板汉化**：顶栏齿轮里的界面偏好设置全部改为中文。

### 修复

- **漏扫列表只显示前 100 条**：原先硬编码 `limit: 100` 且不传 `offset`，2649 条顶层任务只能看到前 100 条。
  改为服务端分页（20 / 50 / 100 / 200 每页），关键词搜索加 300ms 防抖；状态筛选补上
  `queued` / `paused` / `blocked`（原来 548 条排队与 188 条暂停任务无法筛选）。
- **企业列表 N+1 查询导致超时**：`GET /api/companies` 原实现逐个调 `GetScope`（1413 家企业 = 1413 次
  数据库往返）并全扫 16 万行资产表，生产实测 97.7 秒，前端 12 秒超时后静默显示为空。
  新增 `db/companies_list.go` 的 `ListCompaniesFast()`，范围规则改为一次全表取回按 `company_id` 分组，
  资产数改用相关子查询走索引，实测 **97.7s → 4.1s**。
- **加载失败被静默吞掉**：资产页 `.catch(() => {})` 会让「加载失败」看起来像「数据没了」。
  现在失败时页面顶部明确提示，并保留上一次快照；`api.companies()` 超时放宽到 60s。

## [2.3.0] - 2026-12-24

### 新增

- **逻辑漏洞检测 39 类全覆盖**：在原 20 类基础上补全 19 类深度规则，覆盖未授权访问 / 水平越权 IDOR /
  垂直越权 / 认证绕过 / 未授权上传 / 未授权令牌·任意登录 / 凭据明文泄露 / 泄露凭据登录接管 /
  敏感信息泄露 / 敏感文件暴露 / 硬编码密钥 / API 文档未授权 / 账号枚举 / 验证码缺陷 / 默认口令接管 /
  CORS 配置错误 / XFF 绕过 / 任意文件读取 / 验证码绕过 / 签名校验绕过 / 身份头·Cookie 伪造 /
  验证码类型混淆 / 验证码客户端 Cookie / 401 静态 Cookie / 开放注册 / OAuth 回调劫持 /
  未授权 SQL 接口 / 对象存储匿名列举 / SOAP 接口暴露 / Actuator 端点 / 目录浏览 / 运行日志泄露 /
  源码·连接串泄露 / 暗链 SEO 劫持 / Webshell 后门 / 改密无旧密码 / 未授权写接口 / LFI / 未授权创建账号。
- **会话接线**：新增 `AcquireLogicSessions` 自动登录取高权 / 低权会话，作为 `HighPrivCookie` /
  `LowPrivCookie` 注入，启用水平越权 IDOR 与垂直越权判定。

### 变更

- **SQL 注入判定口径放宽**：数据库名**或**表名即判确认（sqlmap 影响评估新增 `--tables` 枚举表名）。

## [2.2.7] - 2026-12-22

### 新增

- **子域名枚举任务全选删除**：任务列表表头新增全选 checkbox（全选当前页非运行中任务），
  与漏扫、弱口令列表一致；运行中任务禁选并置灰。

## [2.2.6] - 2026-12-22

### 新增

- **漏扫任务批量删除**：新增 `POST /api/scans/delete/batch`，漏扫列表页支持多选 + 批量删除；
  单删与批删同一状态口径。
- **子域名 / 弱口令任务删除状态放开**：`queued`（排队未跑）、`paused`（已暂停）、`blocked`
  （依赖阻塞）及全部终态均可删除；仅 `running` 拒绝（请先停止）。

### 修复

- **漏扫任务删除状态限制**：此前 `DeleteScanTask` 只允许删 `done/failed/canceled`，
  `queued` 排队中的批次删不掉（前端按钮禁用、后端 409 拒绝）。现在排队/暂停/阻塞均可删；
  单删加 `FOR UPDATE` 行锁防止执行器认领竞态，子表（results/assets/shards）靠外键
  `ON DELETE CASCADE` 级联清理。
- **只删任务、保留资产与发现**：删除只作用于任务表及其结果明细，子域名枚举沉淀进
  `assets`、弱口令结果沉淀进 `findings` 的数据独立保留。

### 验证

- 全量编译与 `go vet` 通过；前端 `tsc --noEmit` 与静态构建通过。
- 主库状态口径验证：漏扫 1582 条（含 14 queued）、子域名 72 条、弱口令 3 条均可删，running 0 条。
- 新增 `TestScanDeleteAdmissionByStatus` 覆盖 queued/paused 可删、running 拒删、批量跳过 running。

## [2.2.5] - 2026-12-22

### 新增

- **弱口令内置字典扩充**：按 SecLists 固定提交 `3075205c4515516f99ce22eddb2271a2ff4dd609` 精选默认凭据；总量由 38 组增至 64 组（core 33、vendor 31），版本更新为 `2026.12`。保留 core → vendor 顺序及账号拒绝止损。
- **弱口令真实靶场回归**：增加显式 opt-in 的 MariaDB 写库和 Ubuntu SSH 命中测试；SSH 测试覆盖真实任务创建、认证、结果落库与收尾。

### 修复

- **PostgreSQL NUL 写库错误**：弱口令结果入库前清理文本中的 NUL 与非法 UTF-8，并清理 JSONB 参数中的 NUL，避免单条结果导致批次写入失败。
- **弱口令结果状态与计数不准确**：将真实协议确认状态随认证结果传递；每条结果的 `attempts` 记录该凭据实际认证调用次数，不再重复累计端点序号。

### 验证

- scanner 全量测试、弱口令任务编排 / 字典导入回归通过。
- Ubuntu MariaDB 完整任务终态 `done`，64 条结果全部写入隔离 PostgreSQL 测试库，无 NUL 写库错误。
- Ubuntu 隔离 SSH 靶场命中 `tomcat/tomcat`，结果成功落库；临时账号和端口已清理。
- PostgreSQL NUL 专项回归通过；变更未部署到运行中的本地服务，未修改云端。

## [未发布]

### 修复

- **`TestShellV2EndToEnd` 约五成概率失败**（存量问题，v2.2.3 标签同样复现）：用例桩壳只从
  header / form 读取载体，而随机载体有一半是 `jw_`（token 走 JSON body），随机到即 404。
  改走与壳侧一致的 `ShellRequestTokenFromHTTP`（header / form / JSON body 都认）；连跑 10 次 0 失败。

## [2.2.4] - 2026-12-21

### 新增

- **动态 LLM 池（全自动质量调度）**：
  - 不设全局默认配置：`is_default` 退出池成员与调用顺序判定；池成员 = `api_key` 非空且
    `pool_exclude=false` 的配置（`db.PoolProfiles`）。
  - 每次调用按实时质量分重新排序（`llmpool.Pool.SetScorer`）：质量分 0–1000，由 `llm_usage`
    滚动窗口的真实调用（成功率 55% / 延迟 30% / 样本量 15%）、后台主动探测（成功 +20、
    失败 -180）与熔断状态（连续失败 / 累计熔断扣分，冷却中归零）合成；同分轮转打头。
  - 后台双轨：质量刷新（10s 节拍、5s TTL 复用）与主动探测（默认 120s，以上一轮结束为起点，
    绝不重叠；最小 16 token，不写 `llm_usage`，复用该配置的限流器）。探测成功自动解除熔断；
    探测失败不熔断、只降分，并在 `llm_pool_quality` 留痕（含可读原因）。
  - 新增全局设置：`llm_pool_auto_probe`（默认 true）、`llm_pool_auto_assign`（默认 true）、
    `llm_pool_probe_interval_sec`（15–3600，默认 120）、`llm_pool_quality_window_min`
    （5–1440，默认 60）；判定统一走 `autoAssignEnabled()`。
  - 关闭动态池或自动分配时明确拆除全局 provider（`resetGlobalLLM`），未绑定任务明确报错，
    不再沿用旧配置；设置保存对池相关改动统一走 `reapplyActiveProfile()`。
  - 新增表 `llm_pool_quality`（迁移 `0009_llm_pool_quality.sql`）；`/api/llm/pool` 返回每个配置的
    质量分、真实调用 ok/calls、平均延迟与探测结果；LLM 设置页展示并支持开关 / 周期 / 窗口。
  - 自动标题、旁路问答、Web 搜索、拦截复核、任务角色解析等全局路径统一取 `bestPoolProfile()`。
- **活动流全局接口** `GET /api/exploration/activity/latest`：跨任务最新事件（过滤 `usage`），
  附带任务 id / 名称，走 `activity_pkey` 反向扫描，仪表盘活动流改用它。
- **仪表盘 / 总览全局统计**：`/api/overview` 新增 `findings`（全表 total / pending / confirmed /
  confirmed_* 分严重度 / 各严重度 / distinct_total）、`scan_results`（total / with_finding /
  last_24h / last_24h_with_finding）、`scans.total`；`/api/exploration/findings/stats` 新增
  `confirmed` 与 `confirmed_critical/high/medium/low`。
- **扫描顶层分组聚合** `TopLevelScanGroups()`：一条 SQL 聚合全部顶层工作单元及子任务，
  派生状态区分 `failed` 与 `canceled`；新增 `SubdomainTaskCounts()`。
- **存量回填脚本** `tools/primary_backfill.sh`（dry / apply）：按修复后的口径回填
  `finding_assets.primary`。
- **`llm_usage` 覆盖索引**：`idx_llm_usage_ts`、`idx_llm_usage_profile_cover`、
  `idx_llm_usage_ts_cover`，仪表盘 Token 聚合走 index-only scan。

### 变更

- 仪表盘 Token 统计去掉「旧版 / 新版」数据源开关，只保留 `llm_usage` 口径，按 `profile_name`
  分栏（不依赖 `is_default`）；每日输入改为未命中缓存口径；去掉任务表格，活跃任务直达详情。
- 全部 API 响应加 `Cache-Control: no-store`；前端 `fetch` 加 `cache: "no-store"`，
  轮询接口默认 12s 超时，任务页 8s 超时 + 防重入。
- 任务列表 / 总览的描述与目标截断到 120 字符（原先置空，现在保留可读摘要）。
- 前端任务状态新增 `canceled` 映射。

### 修复

- **漏扫统计被 prescan 叶子行淹没**：总览原先取最新 200 条 `scan_tasks`，全是 prescan 叶子行
  （done），全局漏扫计数永远只有「完成 200」。改为只聚合顶层工作单元（is_group 父任务 +
  非 prescan 普通顶层任务）。
- **扫描分组派生状态忽略 canceled**：`aggregateGroupProgress` / `applyGroupStatus` 增加
  canceled 统计，failed > 0 判 failed，否则 canceled > 0 判 canceled；总览排序把 canceled 归入
  失败档。补 `TestDashboardGroupDerivedStatus`（8 个 case）。
- **确认发现口径错误**：仪表盘「确认发现」原先直接取 `findings` 数组长度；任务详情把全部
  发现当确认发现。改为 `FindingStats` 全表聚合（含归档任务累加），任务详情只数 `confirmed`。
- **`finding_assets` 主端点资产被标成 `related`**：`syncFindingAssetsTx` 找主端点的 SQL 在
  全表取同 host 最小 id，而不是本次绑定的资产；候选集改为 `id = ANY($2::bigint[])`
  （`assetIDs`）。补 `TestRecordFindingSyncsFindingAssetsIsolated`。
- **PoC 元数据脏数据**：
  - 占位标题（`poc` / `exploit` / HTML 片段等）统一以 CVE 编号兜底，可读标题拼成
    `CVE-XXXX · 标题`（`cvePocName`）；
  - 标签大小写不敏感去重并剔除与 `cve_id` 重复的标签（`cvePocCleanTags`、`pocparse.cleanList`）；
  - `cvePocID` 去掉 `cve-cve-` 双前缀；`cvePocPyBody` 字符串字面量上限 2000 → 1000；
  - xray / afrog 转换写入 `classification.cve-id`；导入时 `cve_id` 缺失用目录元数据补齐；
  - `poc_catalog` 元数据回填扩展到 `cve_poc` 并去除厂商 / 指纹首尾空白；
  - POC 页对 CVE 采集以 CVE 编号为主名、原始名作副标题，标签清洗后展示。
- **`TaskListMetricsAll` 最近活动时间**：相关子查询改为 `max(created_at)` 聚合，避免逐任务
  `ORDER BY ... LIMIT 1`。
- **`/api/overview` 错误处理**：漏扫 / 子域名 / 发现统计查询失败时返回 503 与中文提示
  （原先静默返回空列表）。

### 验证

- `go build ./...`、`go vet ./...` 通过；`gofmt` 对本次改动文件干净。
- 新增专项测试：`llmpool/dynamic_test.go`（每次调用重排）、`server/llm_quality_test.go`（质量分、
  空 Key、开关判定、缓存失效、探测调度 / 失败留痕 / 不重叠、关闭自动分配拆除全局 provider）、
  `server/llm_pool_switch_test.go`（设置 API 开关生效）、`db/scans_resume_test.go`
  （分组派生状态）、`db/finding_assets_isolated_test.go`（主端点隔离）、`server/cve_poc_test.go`
  （展示元数据、ID 前缀）、`server/cve_poc_sources_test.go`（Python 字面量请求体）。
- 线上实例实测：总览 / 发现统计 / 活动流 / Token 账本 / 任务 / POC 七项口径与数据库 SQL
  对照一致。
- 未新增 `tools/e2e/` 项。

### 升级

镜像：`ghcr.io/domren/jingwei:2.2.4`。启动时自动执行 `0009_llm_pool_quality` 迁移。
动态池默认关闭（`llm_pool_enabled=false`）；如需自动调度，在「系统 → LLM → 动态 LLM 池」
开启并确认至少两个可用配置。存量 `finding_assets` 主端点可用 `tools/primary_backfill.sh apply` 回填。

## [2.2.3] - 2026-12-20

### 修复

- **CVE PoC 采集器空转**：采集原按固定优先级反复取同一批 `poc_status='none'` 的 CVE，
  处理完又标回 `none`，8.9 万目标里始终只有最前几个被查。新增 `OnlyStale` 过滤
  （30 天冷却 + 最久未检查优先），已检查的下一轮不再入选，队列持续推进。
- **网络失败不再误标「没有 PoC」**：搜索/下载失败（限流、DNS、超时）原来直接写
  `none`，把还没查成的 CVE 永久跳过。新增 `MarkCVEPoCChecked` 只记录检查时间、
  不改状态；配合冷却期 30 天后自动重试。失败重试区分限流（等 70s）与网络抖动（等 2s）。
- **PoC 指纹关联断点**：`poc_catalog.fingerprint` 虽写入但从未参与模板匹配——
  `MatchTemplates` 原来只比 Tags/模板 ID/Name。现在 `TemplateMeta` 携带 fingerprint，
  `ListEnabledPOCMetadata` 关联 `poc_catalog` 带出厂商/指纹/分类/置信度，预扫、完整扫描、
  深度利用三个入口统一传入，自动采集的 PoC 能被资产指纹选中。

### 新增

- **部署可注入 GitHub token**：`GITHUB_TOKEN` / `GH_TOKEN` 补进两份 compose 与
  `.env.example`，采集器不再只能跑 10 次/分钟的匿名限流。

### 验证

- 新增 3 个专项测试（采集队列冷却/网络失败不误标/指纹匹配），db 用真实 PG 跑通；
  `go build ./...`、`go vet`、`go test ./...` 全绿（仅剩 1 个既有无关测试失败）。

## [2.2.2] - 2026-12-20

### 新增

- **四类后台任务支持暂停/恢复**：扫描、深度利用、子域名、凭据扫描原先只有「取消」——
  取消是终态，升级、腾资源、临时让路时想停只能取消，之后要重建任务。现在补齐统一语义：
  - 暂停（`queued`/`running` → `paused`）：先写库再取消执行器 context，执行器的迟到收尾
    不会覆盖暂停态（`Finish*` 只写 `status<>'paused'` 的任务）。
  - 恢复（`paused` → `queued`）：扫描任务若留有 POC 分片检查点则从检查点续跑，否则重跑；
    其余任务回到队列重新认领。
  - 暂停的任务不会被管理器认领，服务重启也原样保留（重启只把 `running` 标失败）。
  - 新增**批量接口** `POST /api/scans/control/batch`，一次停/起上千条扫描，避免逐条调用
    中途失败留半截状态。
  - 管理界面四类任务的列表都加上「暂停 / 恢复」按钮。

### 修复

- **子域名与凭据扫描的收尾写入缺少状态守卫**：执行器在任务被取消/暂停后仍可能把终态写回，
  覆盖人工操作结果。补上 `status<>'paused'` 守卫，与扫描/深度利用对齐。

## [2.2.1] - 2026-12-19

### 新增

- **蜜罐识别改为多维判定**（原先只看开放端口数量）：
  - 端口维度降为**弱信号**并设得分上限 0.45——「只有端口多」永远到不了 `likely_honeypot`，
    真实的大型网关、CDN 节点、云主机不再被误判并跳过探测。
  - 新增**采样取证**：对端口维度可疑的目标读 banner 并发一次普通 `GET /`，拿到的
    header / body 交给签名库评分，与端口维度合并后才定性。
  - 新增 **banner 复核**：资产测绘本来就会给所有非 HTTP 端口读 banner，拿到后再过一遍
    签名库，覆盖「只开两三个端口的蜜罐」（典型如只开 22 的 Cowrie）——这类目标端口维度
    完全正常，原先 100% 漏检。
  - 签名库扩充：HFish、T-Pot、OpenCanary、Conpot、Snare、Elasticpot、Mailoney、GasPot、
    ADBHoney、Heralding、Endlessh，以及 Canarytoken 与显式自述。来源参考
    [UnaPibaGeek/honeypots-detection](https://github.com/UnaPibaGeek/honeypots-detection)（MIT）
    中被动可用的判据；该库依赖主动发畸形包的判据不收录。
  - 判定依据随结果一起返回（`DiscoverResult.HoneypotScores`），日志里写明评分与命中规则，
    便于复核判定是否合理。
- **指纹库补充**：
  - Web 指纹接入 [0x727/FingerprintHub](https://github.com/0x727/FingerprintHub)（MIT），
    合并后技术条目 24,369 → **27,453**，`favicon` MMH3 哈希 735 个。
  - 新增**服务 banner 指纹**（3,879 条规则 / 2,919 个产品），识别非 Web 端口的具体产品
    （原先只有「是什么协议」，没有「是谁家的什么产品」）。只收来源库里 `probe=null` 的
    被动规则；SNMP 等主动探测不收录。正则按 Go RE2 兼容性预筛，加载时编译失败即跳过。
  - banner 按字节映射成 latin-1 再匹配，使 `\xNN` 形式的规则能命中二进制协议应答。
  - 识别出的产品落 `asset_fingerprints`，供指纹驱动选模板使用。
  - 转换器随仓库提供（`tools/fp_convert_web.py`、`tools/fp_convert_service.py`），数据来源
    与许可证见 `scanner/fpdata/NOTICE.md`。

### 变更

- **流量录制保留规则**：命中漏洞的证据流量与任务级步骤流量永久保留，其余超过 24 小时清理
  （设置项 `traffic_retention_hours`，1–8760，启动即跑一次、之后每小时一次）。清理按批
  加锁、批间释放，避免长时间写锁阻塞录制。

### 修复

- **CVE PoC 采集器转换规则**（云端实测 83 个仓库、120 个候选模板，解析失败 120、导入 0）：
  - YAML 先做 nuclei 形状校验（要有 `info.name` 和协议根键），docker-compose / workflow / 配置类
    YAML 不再被当成模板丢给解析器；xray、afrog 走各自转换器。
  - 新增脚本类来源：`.py/.sh/.txt/.rb/.js/.php/.pl` 里的 **curl 命令、原始 HTTP 请求、
    python requests 调用**（含变量回查、`in r.text` / `assert` / `grep` 判据提取）。
  - 只有状态码判据的模板不再丢弃，改为**入库但默认停用**，人工复核后可启用。
  - 仓库名不含 CVE 编号时，只收**路径或内容**提到该 CVE 的文件，避免大杂烩仓库把无关模板
    挂到当前 CVE 名下；同时跳过 `.github/`、`node_modules/`、`requirements.txt` 等噪声。
  - 采集日志补充「跳过：噪声 / 无关 / 非 nuclei」与「默认停用」计数，便于定位零产出原因。

## [2.2.0] - 2026-12-18

### 新增

- **POC 漏扫不再限制目标数**：POC 库「执行 POC」与资产页「POC 漏扫」改为任务模式
  （`POST /api/pocs/scan`）——一个父任务汇总、每个目标一个子任务，目标数不设上限；
  子任务进独立的 `poc_run` 队列，默认 **4** 并发（设置项 `poc_run_concurrency`，1–32），
  一个跑完再放下一个。同步接口 `POST /api/pocs/run` 同步取消 50 目标上限。
- **纯 POC 漏扫结果入库并关联资产**：轻量探测到的 Web 服务登记为资产并关联到任务，
  命中 findings 挂到具体资产；纯 POC 漏扫任务跑到「完成入库」为止，不再自动派生
  深度利用/专项验证（需要时从发现页发起）。
- **资产页新增「POC 漏扫」入口**：多选资产 → 选 POC → 创建任务（Web 资产用 URL，
  仅 IP+端口的服务资产补 `http://ip:port`）。
- 队列分类（迁移 `0008_scan_queue_class.sql`）：`scan`（自动化漏扫/测绘/指纹，默认 8 并发）
  与 `poc_run`（纯 POC 漏扫，默认 4 并发）各自占用名额，互不挤占；`/api/scans`
  不接受请求体指定队列分类。
- **每个 LLM 的任务数可配**：原先写死「每个存活 LLM 供 1 个任务」，改为设置项
  `tasks_per_llm`（全局默认，1–16）与 `llm_task_capacity`（按配置覆盖，如 `{"12":4,"14":4}`），
  总容量 = 各存活配置容量之和。
- **CVE PoC 自动归类与指纹**：PoC 入库时同步写 `poc_catalog`（厂商 / 产品 / 漏洞类型 /
  指纹词 / 置信度），厂商库覆盖 Apache、Microsoft、VMware、Oracle、Cisco、Fortinet 及
  泛微、致远、用友、金蝶、微擎、海康威视等本土软件；无线索时不臆测（置信度 low）。
- **独立采集进程 `cmd/cvepoc`**：只连数据库、不监听端口、不重启主服务，可长期驻留跑
  「NVD 年度 feed → GitHub PoC 采集」；NVD 年度按年记账（`cve_poc_year_done_<year>`），
  失败年份下次自动重试。

- **CVE 情报与 PoC 采集**（`/function/cve-poc`）：NVD 年度 feed 流式导入 + 增量 API；按
  「高危 + 低利用难度 + 免认证 + 网络可达」筛目标；按优先级去 GitHub 搜公开 PoC，自动转换
  nuclei / xray / afrog / Markdown 四种格式并入库（`source='cve_poc'`）；每日定时（默认关闭）。
  新增表 `cve_intel`、`cve_poc_runs`（迁移 `0007_cve_poc.sql`）。
- **GitHub PoC 按需检索**（`/function/github-poc`）：`GET /api/github-poc` 与 LLM 工具
  `search_github_poc`，不入库、不定时拉取；查询词白名单校验防 SSRF。
- **国产软件 POC 目录**：`poc_catalog` 表（厂商/产品/分类/指纹/置信度/来源），并入 POC 库
  统一视图（新增「来源 / 厂商」列，`/api/pocs/stats` 增加 `by_source`）；离线工具
  `tools/cn_poc_import.py`、`tools/validate_cn_poc/`、`tools/import_cn_poc.py`。
- **资产测绘取消上限**：HTTP 探测候选、端口探测预算、IP 展开数改为「0 = 不设上限」，
  CIDR 不再限制 `/24`。
- **蜜罐识别**：单 IP 开放端口数超过阈值（默认 1000）或全端口开放即标记
  `assets.is_honeypot` / `value_tier='honeypot'`，不登记服务资产，后续扫描跳过。
- **资产价值分层**：`assets.value_tier`（high / medium / low / honeypot），迁移
  `0006_asset_value_tier.sql`。

### 安全

- 新增代码通过 `gosec`（新增文件零告警）与 `govulncheck`（可调用漏洞 0）。
- GitHub 仓库名 `owner/repo` 白名单校验、仓库压缩包 40 MB / 8000 条目 / 单文件 256 KB 上限、
  只按文件名读取（防路径穿越）；NVD feed 400 MB、增量响应 64 MB 上限；采集单任务串行 + 限速。

### 修复

- `scanner/scanner_test.go`：CIDR 上限移除后同步更新用例口径。
- **NVD 时间解析只认带时区格式**：`published_at` 全部解析失败，年度分布与优先级加权形同失效；
  已兼容带时区与不带时区两种写法。
- **PoC 采集撞 GitHub 限流即整轮中止**：改为等待后重试，且被限流时**不**把该 CVE 标记为
  「没有 PoC」（否则会被永久跳过）；无 token 时自动降为单关键词 + 更长间隔。
- **年度 feed 用单个总开关记账**：失败年份也被记成已完成，导致早年数据缺失；改为按年记账。
- **无效目标仍会建成子任务**：`ParseTargets` 只跳过无效输入，原实现仍按原清单建任务，
  那些子任务各自失败并白占队列名额；改为只用解析通过的目标建任务，并在响应里返回
  `skipped_targets`。
- `TestScanCreateAllowsTargetOutsideAuthorization` 的期望值更新为「1 父 + 2 子」，
  与父子任务实现一致（此前一直红）。

## [2.1.1] - 2026-12-17

### 安全

- **工具链与依赖升级**：Go 1.26.12（`go.mod` 的 `go`/`toolchain` 同步），
  `golang.org/x/net` v0.58.0 → v0.64.0，`github.com/klauspost/compress` v1.18.6 → v1.20.2。
  `govulncheck` 可调用漏洞由 33 个降为 **0**（含 GO-2026-4970 `os.Root` 符号链接逃逸）。
- **工作区逃逸防御纵深**：`server/workspace.go` 的 `wsResolve()` 在逐段 `Lstat` 拒绝符号链接
  之后，再用 `filepath.EvalSymlinks` 校验最终路径必须仍落在工作区根内。
- **权限收紧**：工作区、流量、归档、技能目录由 `0755/0644` 收紧为 `0750/0600`
  （`selfupdate` 的可执行位保持 `0755`）。
- **上传/解压设界**：报告模板上传补 `http.MaxBytesReader`（64 MiB）；POC 模板解压新增
  条目数 20000 / 单条目 64 MiB / 整包 512 MiB 上限，防解压炸弹。
- **审计留痕**：`repeater` 使用 insecure TLS 时打印审计日志。

### 修复

- **mysql/oracle 端口协议核验恒失败**：`probeFor` 的 `expect` 原本是空切片，匹配循环一次
  都不进，直接落到「应答与协议不符」；改为 `[]string{""}` 后走「只要求有服务端首包」分支，
  首连静默重试用例 `TestVerifyPortService_RetriesSilentFirstConnect` 随之转绿。
- **LLM 密钥解封失败日志刷屏**：按 profile 去重，成功后清除。
- **recon 模式静默不写发现**：前端在 recon 模式下强制 `create_findings: true`。

### 工程

- 新增 `tools/gosec-baseline.sh`：排除已核对为噪声的 `G104,G115,G706,G501,G505`，
  其余规则继续扫描（原始 596 条 → 基线 251 条）。

## [2.1.0] - 2026-12-17

### 修复

- **子域名测绘绕过资产拦截规则（安全）**：recon 发现的子域名在 merge 进目标清单时
  位于 guard 检查之后，被 block 规则禁止的主机仍会被扫描。新增 `filterBlockedTargets`，
  发现型目标并入前逐一过拦截规则，命中的只跳过该目标本身、不拖垮整单。
- **重开任务永久跳过（功能死锁）**：1.9.1 起空跑落 done、墙钟超时落 failed，而
  `admitTaskWhen` 只在 status=timeout 时清引擎门禁——终态复活后 settling/coordStarted
  残留，planner/worker 永久跳过。改为终态/暂停复活一律清全部门禁（含 budgetCoordStarted、
  进度快照），并清库里的 deadline_at / stop_reason；`reviveTask` 改为返回 error 让
  reopen API 如实反馈准入失败。
- **空跑判定 LLM 故障闸门的边界**：永久不换链错误（content_policy/400）会让任务
  因 consec>=3 永远跳过空跑判定、永久占 running 槽——加跳过上限（12 次轮询）到顶后
  强制走正常收尾；跳过期间刷新观察基准，避免网关恢复后第一轮 ok 就触发墙钟误收尾。
- **任务插队精度与边界**：`-1ns` 被 PostgreSQL 微秒精度吞掉导致连续插队退化，
  改 `-1ms`；只接受真正在排队（queued）的任务，paused/created 插队无效的问题修掉；
  不存在任务返回 404 中文提示，修正内存任务用未规范化 id 查找。
- **recon 展示对齐**：资产测绘父任务聚合文案按 mode 区分（recon 显示"测绘 x/y"而非
  "指纹/POC 0/0"）；前端模式网格改 2 列，recon 模式隐藏仅漏扫生效的最低危险等级、
  结果写入发现、Webshell 注入表单项；内嵌前端 `server/webui/dist` 已随二进制重建。
- **crt.sh 多根查询恒空**：crt.sh 重复 `q` 参数为 AND 语义，多根时一次带上会恒返回空、
  长期靠 certspotter 兜底掩盖；改为逐根请求后合并去重，部分根失败时保留成功结果。
- **测绘结论丢覆盖面字段**：recon summary 补齐 wildcard_roots/wildcard_dropped/unresolved/
  public_errors/public_skipped 与 `SubdomainText`，日志与报告不再只看到命中数。
- **停止原因被覆盖**：`MaxNames` 截断仅在无停止原因时置 budget，不再把 canceled 覆写成 budget。
- **版本物料补齐**：DEPLOY.md / deploy compose / .env.example / README 安装与构建命令更新到
  2.1.0，新增 `.github/release-notes/v2.1.0.md`；进度手册统计数字按 `tools/stats.sh` 刷新。
- **低危清理**：移除死变量 ctOK、修正排列 `add()` 无效上限判断、去重 idleRounds 注释、
  重写同义反复的递归用例为真实断言、recon 单测注入解析/AXFR 桩不再打真网、seen 大小写归一、
  过时字典数量与 mode 注释更新、Dockerfile.210 加入 .gitignore。

- **LLM 单发超时不换链导致批量空跑**：`llmpool.shouldFailover` 原先把
  `context.DeadlineExceeded` 明确排除（"单发 HTTP 超时保持原口径"），此前只覆盖了
  `context.Canceled`（stalled）。2026-12-16 晚 DSH 网关 335 次 `dial tcp i/o timeout`
  既没换链也没熔断，池状态始终显示 ok，补建的 63 个任务被判"空跑收尾"成 done+0 发现。
  现改为：父 ctx 未结束的单发超时一律换链并计入熔断（与 transport reset 同性质）。
- **空跑收尾误伤 LLM 故障任务**：`idleHit` 判空跑前新增「LLM 连续失败轮数」闸门
  （`idleLLMFailureFloor=3`），最近连续 3 轮以上倒在 LLM 上的任务不判空跑 done，
  留待换链/恢复，避免把端点故障误报成"目标测完了、没漏洞"。
- **暂停/排队任务被重启误判空跑**：idle 判定只对 running 任务生效（此前已随二进制热修复落库）。

### 新增

- **资产/端口独立测绘模式（旁路）**：扫描模式新增 `recon`（前端"资产测绘"）。
  只做子域名枚举、端口扫描、服务指纹、HTTP(S) 探测、应用系统发现与资产入库/关联，
  不跑目录枚举、弱口令、POC 漏扫与深度利用。测绘不再强制依赖 POC 启动，可单独执行。
  子域名发现的名字会并入后续 Discover，统一做端口/HTTP/应用发现与资产登记关联。
  - 子域名流水线按业界顺序：CT(crt.sh，默认开) → 字典(SecLists 前1000 高频词
    959 条，go:embed 内置) → DNS 解析验证(含泛解析检测) → 排列组合(dnsgen 思想 Go
    原生，词干前后缀/点号拆分/数字变换) → 递归(1 层，小字典) → AXFR(miekg/dns，
    失败静默)。全部走现有预算闸门与范围闸。
- **非标准端口 HTTP(S) 全覆盖**：`probeExtraPorts` 原要求被动指纹成功才探测，
  指纹失败（TLS 握手超时/banner 静默）时 `https://IP:1234` 被漏掉、只登记成 unknown 服务。
  现改为：只要指纹未明确判成非 HTTP 协议，就对开放端口做 HTTP+HTTPS 双探测。
- **任务重开 API**：`POST /api/tasks/{id}/reopen` 与 `/api/tasks/reopen/batch`，
  显式复活 done/failed/paused 任务，不再依赖 goal 编辑的副作用。
- **任务插队 API**：`POST /api/tasks/{id}/promote`，把未开跑任务挪到 FIFO 队首，
  取代 pause/resume 一大批任务的让路方式。
- **进程守护脚本**：`jw_watchdog.sh` 每 60s 检查 watcher 与 ICP 查询进程并自动拉起、写告警日志。
- **并发口径**：`tasksPerLiveLLM` 从 2 改为 1（每 LLM 一个任务，12-16 用户口径，正式落库）。

- **CT 三源容错（2026-12-17）**：crt.sh 源站 nginx 502/429 频发（连首页都挂），单点依赖导致 CT 这一路全废。新增两个备用源并按顺序 fallback，任一成功即纳入：
  - `certspotter`（`api.certspotter.com`）：稳定直连，真实验证拿到 47 个 github.com 子域；
  - `SSLBoard`（`sslboard.com/api/subdomains`，国内直连、免费、CT 子域名树、30 天缓存）：前两源都失败时兜底，独立 8s 短超时防冷门域拖慢，真实验证拿到 156 个 baidu.com 子域。
  recon 默认 `Sources=[crtsh, certspotter, sslboard]`；全程直连，**不需要开 clash**。

## [2.0.0] - 2026-12-12

### 新增

- **流量伪装**：v2 加密通道请求改为「业务字段 + 随机诱饵」JSON 结构，token 藏在业务字段里，
  并注入随机 UA / Accept / Referer / `X-Requested-With`。实测河马 scan + deepscan 均 0 检出。
- **C2**：已落地的 webshell 升级成可编排 agent。复用 v2 加密通道的 exec 操作，
  **壳模板零改动**（免杀不回退）；心跳带 jitter，任务队列用 `FOR UPDATE SKIP LOCKED`
  防并发取重；平台重启后 pending 任务仍在库里。
- **内部突防规则引擎**：对内网会话产出可审计决策序列（discovery / credential / privilege /
  lateral / persist），每条带理由与依据。横向与持久化需显式授权，未获范围审批的横向动作跳过。
- **外部突防编排**：扫描发现自动接成深度任务（rce_verify / webshell_inject / sqli_probe /
  xss_probe / waf_bypass）。只建任务不绕闸门：RCE 任务固定 `rce_level=1`，更高级别仍需
  代码闸门授权；注入类默认不产出，需显式开启 `allow_webshell_inject`。
- **反弹 shell**：按目标已探测工具自动选型（socat / bash / python3 / perl / nc / php），
  投递后自动起监听器。**监听器配置持久化**，平台重启后重新监听；目标端载荷带重试循环，
  平台恢复后自动回连（实测换镜像重建容器后 3 秒内回连）。
- **webshell 注入自动选型**：`shell_type` 留空时按「落地路径扩展名 > 上传入口扩展名 >
  目标指纹 > 默认 php」推断，选型理由写入任务 summary 可审计。

### 修复

- **gzip 破坏 token 解析**：请求头带 `Accept-Encoding: gzip` 触发 nginx 全局 gzip，
  base64url token 响应被压成二进制导致正则扫不到。改发 `identity` 并给解码加 gunzip 兜底。
- **编排拿不到扫描结果**：结果挂在 POC 子任务名下，只按父任务 ID 查一条都拿不到。
  新增按父子任务组查询，编排与扫描结果列表统一口径（原先结果列表返回 0、编排读到 2 条）。
- **规则匹配不到 CVE 编号类线索**：实测 critical 是 `CVE-2026-136716`
  「Exposed Installer Access Bypass」（CVSS 9.8、KEV），模板名与 CVE 编号里没有
  rce / sqli / xss 字样。匹配信号纳入 `raw` 与 `extracted`，新增「安装器暴露」规则
  （要求 install 与 exposure 同时出现）。
- **同一线索产出重复任务**：去重键由「规则 + 目标」改为「任务类型 + 目标」，
  优先级高的规则胜出。
- **深度任务关联语义不一致**：自动编排挂 POC 子任务、外部编排挂父任务，
  「按任务追结果」会漏掉一半数据。统一为挂到真正产生结果的任务。
- **C2 重复注册静默忽略配置**：一个 webshell 只能有一个 agent，原实现遇到已存在的
  直接返回旧记录，传的 name / sleep / jitter 被忽略且无提示。改为 upsert，
  更新明确传入的字段、留空字段保持原样，响应带 `created` 标识。
- **删除 webshell 留下僵尸内网会话**：`webshell_id` 是 SET NULL，删壳后会话变成
  「列表里还在、exec 时才发现没壳」。删壳时在同一事务里把关联会话标记失效，
  并在 metadata 留壳的 URL / 类型快照；批量删壳同样处理。
- **首页静态导出失败**：`redirect()` 在 `output: export` 下渲染成错误页，
  改为客户端跳转并保留无 JS 降级链接。
- **C2 调度器 panic**：全局 db 在容器重启后为 nil，改为显式传参。

### 升级提示

- 新增迁移 `0003_c2_agents_tasks.sql` 与 `0004_reverse_shell_listeners.sql`，升级时自动执行。
- 外部突防编排默认**不产出** webshell 注入任务，需显式传 `allow_webshell_inject: true`——
  保持「平时只当漏扫器 / LLM 渗透平台用」的默认口径。
- 升级前已投递的反弹 shell 载荷不带重试循环，不会自动回连，需要重新投递一次。

## [1.9.4] - 2026-12-11

### 新增

- **端口暴露协议级核验**：新增 `scanner/portverify.go`，对没有被动 banner、也没有 TLS 的
  端口按服务类型发最小协议探测包，只有拿到该协议应有的应答字节才记为 `Verified`；
  TCP 可连但无协议证据的端口保留在资产里，但不再生成「服务对外暴露」发现，
  扫描日志记录跳过原因。规避 CDN / WAF / 透明代理 / 蜜罐无差别 accept 造成的假发现。
- **ICP 历史查询导出 CSV**：新增 `GET /api/icp/export`，每个备案域名一行，无备案 / 失败
  的企业也各占一行；支持 `result` / `company` / `limit` 过滤，UTF-8 BOM 保证 Excel 不乱码，
  前端 ICP 历史查询页加导出按钮。

### 修复

- **ICP 结果判定重写**：「确认无备案」必须有可靠佐证——接口明确返回空列表且页面渲染出
  可见空态，或无接口响应但页面有可见空态；二者都没有一律判「查询失败」，不再把真实
  有备案的单位误判为无备案。空态检测排除 `display:none`、零尺寸的默认占位，并区分
  页面自动查询与会话直查的可信度。

## [1.9.3] - 2026-12-10

### 新增

- **专项扫描「父任务 + 子任务」两级结构**：选一批 URL + POC 创建扫描时只生成一条父任务，
  引擎按目标派生的 discover / POC 子任务通过 `parent_id` 挂在父任务下作为执行明细，
  不再在任务列表里逐条刷屏。父任务不进扫描队列（`is_group`），实时聚合子任务进度
  （完成百分比 + 「指纹 x/y · POC x/y」阶段）；子任务执行流水线逻辑保持不变。
  `scan_tasks` 新增 `parent_id` / `is_group` 字段（迁移 `0002_scan_task_parent`）。
- **工作空间全局搜索**：新增 `GET /api/workspace/search`，递归按文件名/文件夹名匹配；
  前端工作空间顶部搜索框输入即搜（250ms 防抖），结果显示完整相对路径，可跳转所在目录或打开文件。

### 变更

- **POC 同步改为在线拉取最新模板库**：同步优先从内置的多个国内 GitHub 加速源
  （`ghfast.top` / `ghproxy.net` / `gh-proxy.com` 等）下载 nuclei-templates 主分支，
  直连兜底、镜像内置快照最后兜底——不再固定使用构建期快照，能拉到之后新披露的 CVE。
  单源下载限时 5 分钟并校验最小体积，失败自动切换下一个源。
- **同步跳过非模板配置文件**：`profiles/` 目录、`.pre-commit-config.yml`、
  `wappalyzer-mapping.yml` 等没有 `info.name` 的配置不再计入同步失败。
- 同步失败条目会打日志（`[pocsync][failed][parse|insert|read] <文件>: <原因>`）便于排查。

### 修复

- **ICP 查询输入框**：去掉占位符里的示例企业名，只保留「企业全称，一行一个（或用逗号分隔）」。

## [1.9.2] - 2026-12-09

### 修复

- **仪表盘数据显示为全 0**：`/api/overview` 与 `/api/tasks` 整包下发上千条任务全文
  （约 1.9MB / 1.7MB），仪表盘每 5 秒轮询堆积超时、前端静默 catch 停在空数组。
  列表 / 聚合接口不再携带全文，`overview` items 截断到 40、统计卡改用全量 `counts`，
  前端仪表盘复用 `/api/overview` 的 `counts`。
- **空跑检测重启后失准**：「上次推进时刻」存在进程内存、重启清零，空转任务被重新
  续命一个 25 分钟窗口。改为首次建基准用 DB 持久化的最后活动时间，重启后空转任务
  下一轮（约 30 秒）即判空跑收尾。

### 运维

- 前端内嵌产物目录是 `server/webui/dist`，须用 `npm run build:static` 产出后同步；
  `npm run build` 不更新内嵌前端，会导致部署后仍是旧界面。

## [1.9.1] - 2026-12-09

### 新增

- **漏扫两阶段流水线**：扫描拆成「资产发现（`discover`）」与「POC（`poc`）」两类任务，
  `scan_tasks` 新增 `phase` / `depends_on` / `poc_task_id`。指纹阶段跑完自动激活对应
  POC 任务，不再一个任务串到底。新增纯 POC 模式（`poc_direct`），精确 URL 可跳过端口扫描。
- **取消漏扫目标数上限**：去掉 `maxScanTargets=100` 等硬拒绝，改为按并发排队。
- **并发上限改为「一个存活 LLM 供两个任务」**：容量 = 存活 LLM 数 × 2。存活性按
  池内可用 + 能构建 provider + 未熔断冷却计算；LLM 失效则该配置槽位消失、任务排队或
  故障转移到其他配置，恢复后按 FIFO 自动补位。全部失效时容量为 0。
  设置接口新增 `task_concurrency_live`。

### 变更

- **任务状态词表收敛为六种**：创建 / 排队 / 运行中 / 暂停 / 完成 / 失败。`queued` 正式
  成为 `status` 取值；历史 `budget` / `timeout` 迁移为完成 / 失败，不再出现英文原值。
- **取消任务级预算闸门输入**：新建任务移除「规划轮数上限」「输入 token 上限」；
  空跑收尾是唯一自动收尾条件，落 `done`，墙钟超时落 `failed`。

### 修复

- 排队任务状态伪装成运行中（`running` + `queued=true` 矛盾行）。
- 暂停只改布尔不改状态（`running` + `paused=true` 矛盾行）。
- 重启把用户暂停的任务复活成运行中（启动恢复 / 引擎启动 / 状态对账三处漏判 `Paused`）。
- 从暂停恢复后状态停留在 `paused`。
- schema 迁移被历史脏数据卡死导致进程反复重启（改为先删约束→清洗→重建）。
- 超时收尾后排队态未清引擎 settling 闸门，FIFO 放行后 worker 一直跳过。

## [1.9.0] - 2026-12-08

### 新增

- **证据链与判定三档**：任务窗口流量缓冲（`internal/trafficbuf`，按任务落盘、结束即清、
  24h 兜底）；缺 proof 先反查候选（`traffic/candidates` + `buf:` 条目就地提升为证据快照）；
  判定三档 verified/unverified/refuted（`verdict` 包，按漏洞类最小证实标准）。
- **漏洞档案**：findings 补 `asset_url`/`company_id`/`severity_source`/`dossier_state`/
  `dossier_version`/`evidence_verdict`/`evidence_verdict_reason`；新增 `finding_assets`、
  `finding_analysis`、`finding_report_archive`。
- **reproduction v2**：判定那一刻强制 rationale 四 why + impact；`inferred` 参数必须带
  `inferred_reason`，`js` 来源必须带 `js_file`/`snippet`；参数来源三路（报文机械解析 /
  流量反推 / 模型补充）。
- **blob 内容寻址存储**（`blob` 包 + `blob_objects`）：报告、截图、上传模板的字节走 blob，
  DB 只留 hash+size+ref_count；`report_artifacts` 留档导出字节。
- **确定性渲染**：同一输入同一字节（重打包按模板原始 FileHeader 写回 + 排序加 ID 兜底 +
  报告日期固定）；golden test 钉死三态输出。
- **核验台**：发现详情「概览」新增参数来源 / 推断项 / 未绑定候选三栏，候选可就地绑定。
- **启动对账与 tmp 分流**：`[boot]` 核对 findings/evidence/artifacts/blob 行数与盘上字节，
  missing 写日志、空 blobs 拒启；运行期临时文件统一 `tmp/{work,captcha,buffer}` + 24h TTL。

### 修复

- **report_finding 落库 25P02**：`syncFindingAssetsTx` 查 assets 表不存在的 `address` 列，
  触发 42703 → 事务 abort → 后续语句统一报 25P02，漏洞完整验证却登记不进库。
  改用 `ip`/`domain` 列匹配 host。
- **删 finding/报告不释放 blob 引用**：ref_count 虚高、字节永不回收。删前收集 hash、
  删后逐个 Release（截图与报告两路）。
- **Bypass 被清空**：Normalize 先整体替换 Rationale 再读 Bypass，「绕过说明」永远消失。

## [1.8.4] - 2026-12-08

### 修复

- **ICP 查询结果没有全部进库**：`icp_queries` 此前只有 UI 的两个端点写留痕；任务预扫
  （`icpSeedTargets`）与对话工具 `query_icp` 只把域名落成资产，不写留痕。结果是
  「任务里查了几百家企业，ICP 查询页历史一条都没有」。现在四条入口（ui / tool /
  prescan / batch）统一走 `icpRecord`，留痕新增 `source`、`task_id` 两列，失败也记。
  历史表加「来源」列（页面 / 对话工具 / 任务预扫 / 批量），有任务号时一并显示。

- **滑块验证码截图没有进库**：ICP 浏览器脚本把 PNG 写死到开发机路径
  `/root/1/jingwei-dev/.temp/caps/`，容器里根本没有该目录，换台机器也拿不到。
  现在脚本把截图以 base64 事件回传，服务端写 `captcha_screenshots` 表（bytea，记录宽高、
  拖拽距离、求解方式、来源企业/尝试次数）；`POST /api/captcha/slider` 与
  `solve_slider_captcha` 工具同样留图（含求解失败的那张）。
  **容量上限 10,000 张**：写入后按 id 覆盖最旧，实测灌到 10,003 张再写 1 张，
  总量回到 10,000 且最新一张保留。

### 新增

- `GET /api/captcha/shots?limit=&source=`（元数据 + 库内总量 + 上限）、
  `GET /api/captcha/shots/{id}`（PNG 原图，HttpOnly Cookie 同源直出）。
- ICP 页「验证码截图」卡片：回看最近 12 张，显示企业/第几次/拖拽距离/时间，点开看原图。

## [1.8.3] - 2026-12-08

### 修复

- **指纹库不在镜像里 → 指纹驱动漏扫静默失效**：`assets/fingerprint/finger.yaml`（9,962 条，
  Apache-2.0）此前只提交到仓库，镜像只带编译好的二进制，规则进不去；全新部署的空库意味着
  扫描照跑、指纹命中恒为零，而界面上看不出任何异常。现在用 `go:embed` 把规则嵌进二进制
  （新增 `assets` 包导出 `FingerprintYAML`），启动时 `db.SeedFingerprintRules` 检测
  `fingerprint_rules` 为空即导入——200 条一批的单事务多值 INSERT，实测 9,962 条约 3 秒；
  库内已有数据则跳过并保持原样，不会被重启覆盖。二次启动验证不重复导入。

## [1.8.2] - 2026-12-07

### 指纹驱动漏扫（S1/S2/S4）

- **S1 指纹规则库与识别**：把 Hephaestus 的 `finger.yaml`（Apache-2.0，9,962 条）纳入仓库并导入
  `fingerprint_rules`；新增 `asset_fingerprints` 表，落 product / version / family / locations / evidence / state。
  匹配器支持 ARL/fofa 方言的 `body/header/title/status/banner/icon_hash`、`&&` / `||` / `!` / 括号，
  favicon 用 **MMH3(int32) + MD5** 双哈希。扫描前对已发现服务做轻量识别（最多 4 个服务、单请求 4s、
  响应体 256KB），命中写资产指纹并参与模板匹配。
- **S2 按指纹选 POC**：`poc_templates` 增加 `version_min` / `version_max`；指纹版本与模板版本区间
  双向过滤（点分数字比较），自动模式模板上限从 500 提到 1000。实测：一条 `version_min=99.0` 的
  全量模板集合被过滤 `117 → 0`，恢复正常值后照常命中。
- **S4 扫描独立 worker**：扫描执行走 `scanManager` 自己的名额计数，与 LLM 任务槽完全解耦；
  新增设置 `scan_concurrency_limit`（1–32，默认 8，接口可读写），不再被 `task_concurrency_limit` 卡住。

### 交付口径

- **漏扫默认不收低危**：未指定或传 `none` 时按 `medium` 起，只跑 medium/high/critical；要低危必须显式传 `info`。
- **SQL 注入必须有库名才算确认**：sqlmap 证明可注入但元数据查询没取到 `CurrentDB` 时，判「待复核」
  而不是确认漏洞，报告里不得写成「已确认 SQL 注入」。

### 新增

- **ICP 查询页任务列**：每行显示该企业已建任务的实时状态（运行中/已暂停/已完成/失败）、
  `#任务号 · 漏洞数`，可直达任务详情，15 秒轮询刷新。企业名按「输入写法」与「工信部返回
  规范名」双键归一化匹配，避免空格/全角括号差异匹配不上。

### 修复

- **ICP 查询结果不再"查完就散"**：此前该页是纯前端工具，结果只存浏览器内存，刷新即丢，
  而企业/资产早已落库——页面从不读，于是"查到的资产在 ICP 功能里看不到"。新增
  `icp_queries` 留痕表（成功与失败都记）、`GET /api/icp/queries?limit=200` 按企业取最新
  一条回放；页面进页面即铺历史（有备案/无备案/失败三态），点「开始查询」不再冲掉历史行。
- **ICP 查询「确认无备案」被误判成失败**：工信部查询页改版后接口响应形状变化
  （`params.list` 取不到），浏览器既拿不到接口数据、表格也解析不出行，兜底分支一律返回
  「未确认」，导致 300+ 家企业全部报「浏览器查询无结果」。现在响应按
  `list` / `records` / `params.list` / `params.records` / `data.*` 多形状兼容；表格 0 行且
  页面有明确空态文案时判为确认无备案；两者都没有才记失败，并把响应体片段写进日志，
  便于定位下次改版。

## [1.8.1] - 2026-12-06

### 新增

- **全局追踪（首页实时板块）**：仪表盘新增「全局追踪」卡片，聚合渗透任务、POC 漏扫批次、
  子域名枚举三类工作单元（`GET /api/overview`），每 5 秒轮询；含本轮口径的批次进度条、
  分片进度、按完成速率估算的剩余时间、活跃渗透任务行。批量漏扫（84 批）实测驱动。
- **POC 漏扫批次级并行**：调度器从串行改为并行（`maxParallelScans=8`），批量漏扫总时长
  从「批次串行累加」压到约 1/N；批次级并发闸仍走隧道预算口径（直连任务不受限）。
- **深挖核验优先级队列**：`exploit`（LLM 验证/利用）与 `waf_bypass` 任务排在
  `sqli_probe`/`xss_probe` 基线探测之前——critical/high 命中的核验不再压在队尾。

### 变更

- **漏扫授权口径改为「任务即授权」**：POC 漏扫任务的目标清单即本次授权范围，客户授权清单
  不再作为创建/执行前置（批量漏扫上百个外网目标时逐条补授权不现实）；平台资产禁令（block
  规则）仍然生效。创建、执行器主闸、分片守卫、续扫准入四处统一走 `guardScanTargets`，
  口径不分叉；对应测试改为 `TestScanCreateAllowsTargetOutsideAuthorization`。

### 修复

- **模板版漏洞报告缺证据链**：漏洞报告（vuln-reports 模板导出）此前只渲染步骤卡片，发现
  详情页「证据」全文（核验判定过程）整段缺失，fallback 也只取证据首行。现在每个漏洞条目
  在修复建议之前插入「证据摘录」章节（`sanitizeEvidence` 全文，上限 2 万字符），步骤卡片
  报文截断上限 8000→16000 字符。实测：单条发现的报告含详细步骤、完整请求报文、判定响应
  报文、核验结论依据四层证据链。

### 文档

- 进度手册登记 **R22**：各页面实用筛选缺失（漏扫/发现/报告/资产/任务，按严重度/企业/URL/
  核验状态等维度），批量使用后直接影响交付效率；验收样本用本轮 84 批实测数据。

## [1.8.0] - 2026-12-05

### 修复

- **ICP 备案查询滑块脚本**：嵌入的 Node.js 求解脚本含重复代码块，`node` 直接报
  `SyntaxError: Illegal continue`，查询全程静默失败。已删除重复段，并加
  `node --check` 回归测试；同时放宽灰度判定、修正「已通过但暂无备案」的误判、
  把重试从 3 次提到 5 次。
- **ICP 查询缓存竞态**：缓存读取在查询锁之外却无独立锁，并发查询会触发
  `concurrent map read and map write` 崩溃；已改为 RWMutex 并加 `-race` 测试。
- **企业名称提取**：「对XX有限公司」会把「对」字带进企业名，导致备案查不到；
  已剥离常见动词/介词前缀。
- **单个域名解析失败拖垮整批扫描**：`scanner.Resolve` 遇到任一域名解析不出来就整单返回错误，
  3 个目标里混入 1 个坏域名时预扫直接 0 服务、0 POC。改为逐目标容错，失败域名记入
  `Unresolved` 并逐条播报，全部失败才整体报错。
- **预扫静默跳过**：指纹匹配不到模板时 POC 初筛整段跳过且不留扫描记录；无目标、全部目标
  被拦截时也是静默 return。现在三种情况都会说明原因，0 模板也写一条扫描记录。
- **应用层发现无限等待**：`AppDiscover` 在 `wg.Wait()` 上无超时，某个服务探测挂住会让预扫
  永远停住且无日志。改为 ctx 到期即带已完成部分返回，预扫侧另加 90 秒上限。
- **LLM 连续失败不释放并发槽**：planner 只做退避重试，任务永远停在 running，3 个槽位被占满
  后新任务全部卡在准入、连预扫都进不去。连续失败 5 轮即标记 failed 并释放槽位。
- **子域名枚举创建与执行两套授权口径**：创建时放行、执行时又被客户授权清单拦下，任务直接
  failed。现在两侧统一按「活跃任务目标 / 资产库已登记域名」判定。

### 新增

- **POC 库同步 nuclei 官方模板**：「上传 POC」旁新增「同步 nuclei 库」按钮，后台从
  projectdiscovery/nuclei-templates 主分支下载并导入模板，按钮实时显示已处理/总数；
  已存在的模板按 template_id 幂等跳过，重复同步不会产生副本，完成后自动刷新列表。
- **ICP 资产测绘**：内置 `query_icp` 工具按主办单位名称查询工信部备案，支持批量（串行+频控），
  结果自动写入资产库并纳入任务范围；企业名写进任务目标时，预扫也会自动回退到备案查询拿域名。
- **对话侦察工具链**：`query_icp` / `enumerate_subdomains` / `run_automated_scan` 注入对话 agent，
  并加服务端硬约束——消息里只有企业名、没有域名时，先查备案并把真实域名拼进消息再交给模型，
  顺序由代码保证而不是靠提示词劝。
- **WAF / CDN 处置约束**：新增 `waf-cdn` skill 与 worker 红线，明确「同目标同路径最多试 2 次、
  CDN 之后不猜源站」；`test_waf_bypass` 加 30 分钟 2 次的硬上限，超限返回可读原因与转向建议。

### 变更

- **任务并发默认上限 2**：任务并发限制改为默认开启、上限 2。LLM 一次性派生多个任务时，
  前 2 个直接运行，其余按 FIFO 进入排队，有任务结束或暂停后自动补位；此前该项默认关闭，
  批量建任务会把目标、worker 和模型配额同时打满。已显式关闭过该开关的部署保持关闭。
- **首次准入即落 running**：新建任务拿到运行槽后立即写 running 并计入并发，不再停留在
  created；否则批量建任务时，从准入到引擎就绪的空窗会让后续任务误判“还有空位”而超发。
- **授权模型改为「任务即授权」**：子域名枚举不再要求预先录入客户授权清单，只要目标落在活跃
  任务的目标范围内、或已由 ICP 备案写入资产库，即视为已授权；超出该范围才拒绝并列出当前范围。
- **对话流程分支化**：备案查询是唯一强制步骤，子域名枚举与漏洞扫描改为按用户意图选择的
  可选项，不再机械三步连走。
- **worker 提示词修正**：原文「把本意图的所有绕过手段走完再输出结论」会诱导对 WAF 死磕，
  已标注 WAF/CDN 为例外。

## [1.7.0] - 2026-12-03

### 新增

- **漏洞报告功能栏**：新增「漏洞报告」菜单与页面。可把「发现」里勾选的漏洞一键带入报告，
  在报告里勾选要纳入的发现、选模板、保存，导出为 Word（DOCX）。报告按用户提供的
  「Jingwei（精卫）渗透测试报告」模板渲染：封面日期、漏洞总结表（涉及漏洞 / 系统URL /
  威胁等级）与逐条「漏洞描述 / 漏洞验证 / 修复建议」章节，其余版式（页眉、样式、分节）
  保留模板原样。
- **报告模板管理**：内置模板随程序打包并首次使用时入库；支持上传自定义 DOCX 模板、
  在报告间切换、删除自定义模板（内置模板不可删）。
- **漏洞报告批量下载**：报告列表支持勾选多份（单次最多 20 份），服务端逐份渲染后
  打包为一个 ZIP 下载。

### 变更

- **内网拓扑图重做**：从按资产类型分层的力导向图，改为按企业分组的四层网络递进——
  「外部边界 → 暴露面 → 内网 → 核心」。支持企业下拉筛选、层级折叠与各层节点统计；
  连线改为表示从外到内的攻击路径，节点显示类型、端口与服务名，仍可点击跳转资产详情。
- **报告文件名固定格式**：导出文件名统一为「时间-企业名-渗透测试报告.docx」。企业名取报告名称
  （创建时可填企业名或任务名），名称里重复的「渗透测试报告」后缀自动去掉；批量导出重名时
  在企业名后追加序号，仍保持同一格式。
- **报告输出为强制结构**：渲染器只认固定结构锚点（总结表 XX漏洞 / XXX，详情
  2.1 XX漏洞 / 2.2 XX漏洞，小节 2.1.1 漏洞描述 / 2.1.2 漏洞验证 / 2.1.3 修复建议，
  验证步骤占位 POC）。上传模板缺任一锚点直接拒绝；导出时模板不合格、或渲染后仍残留
  锚点，自动改用内置模板重出，保证任何一次导出都是同一套格式。
- **漏洞报告内容按强约束收敛**：
  - 「漏洞描述」只写发现的简要描述（summary），不再带出完整 Markdown 报告与证据全文。
  - 「详细步骤」直接移植发现详情页的复现步骤（请求、响应、预期、证明），不再自行拼接摘要。
    导出样式与发现页一致：每个步骤一张带边框卡片，「请求」「响应」分别放在灰底等宽的报文
    代码块中，保留原始换行与缩进，不再是一段纯文字。
  - 「漏洞详情」标题在漏洞名称后标注当前等级，如 `2.1 某接口未授权访问（中危）`。
  - 步骤里的「请求」「响应」只输出可阅读的 HTTP 报文：状态行、头域、空行与正文逐行保留。
    模型生成的摘要式描述（如 `HTTP/1.1 500 Configuration Error（text/html；…）`）会被识别并
    替换为同接口的原始报文；确实没有原始报文的步骤标注「未采集到可读的原始 HTTP 报文」，
    不再用摘要冒充报文。
  - 「涉及漏洞」只写漏洞名称；「系统URL」写具体接口链接，取自流量快照、参数来源与原始请求行，
    不再写任务名或裸主机。
  - 移除模板中的「截图」段落，导出时也不再附带截图。

### 修复

- **登录滑块开关可注入**：JINGWEI_AUTH_CAPTCHA 补进 docker-compose.yml、deploy/docker-compose.yml
  与 .env.example，使 envaudit 通过；此前在 .env 里写了也不生效。
- **漏洞报告导出复用发现页证据管道**：导出前冻结流量绑定并从证据仓库补齐原始报文，
  使验证步骤与总结表 URL 来自真实抓取数据，而不是空表或任务描述。

### 移除

- **计划任务功能**：删除侧边栏「计划任务」入口、页面、/api/schedules 全套接口、
  日历调度器与 task_schedules 相关表。Agent 触发器调度（interval/finding/goal 等）与
  内网渗透的 cron/schtasks 持久化能力不受影响。


## [1.6.9] - 2026-12-02

本版集中在「让平台说实话、跑得动」：POC 扫描因参数失效长期空跑、发现合并只在分类表生效、
任务状态与意图进度脱节、大批量目标被 32 条上限截断。同时把「任务清单即授权范围」接进
guard——建任务时写明的目标自动成为授权范围，不必再单独维护授权条目；agent 运行期自己
枚举出的目标不进这条授权，仍按原有规则拦截。

### 新增

- **任务声明即授权**：建任务时 seed 把清单里的 host 写成一条授权（`note=auto:task:<id>`），
  并登记 `task_scope(kind=target, source=manual)` 的 `host:port` 授权对；任务删除时同收回收。
  实测 303 个目标的任务建完即跑，worker 不再因「不在授权清单内」被拦。
- **授权目标支持通配子域**：`*.example.com` 覆盖 `a.example.com`、`a.b.example.com`，
  不覆盖根域（根域需单独授权）。录入时校验条目必须是 IP / CIDR / 域名，中文单位名称直接
  拒绝并提示格式。
- **预扫进度可见**：预扫前把任务置 `running`，活动流播报「预扫开始：N 个目标」与
  「预扫完成：N 个 Web 服务 / M 个应用系统 / K 个开放端口」。此前 303 个目标预扫的十分钟里
  页面一直显示 created，看起来像没启动。
- **任务状态回写**：每 30 秒按意图状态对账——有 running/open 意图置 running，全部终态且
  引擎无在途模型调用置 done。修复「31 个意图全部完成、状态仍停在 created」。
- **三层风险分类**：报告开头按 OWASP → CWE → 技术成因聚合，CWE 从类族映射而非文本猜测。
- **CVE 编号列**：finding 关联命中的 nuclei 模板，报告输出「CVE / CVSS / 核查结论 / 依据」，
  明确区分「模板命中」与「仅文本提及」。
- **登录默认不要求滑块**：`JINGWEI_AUTH_CAPTCHA=on` 可恢复；密码校验与 15 分钟内错 5 次
  锁定始终生效。

### 修复

- **nuclei 版本探测参数写错（`-ua` 应为 `-H`）**：所有 POC 批次以 exit status 2 空跑，
  41 个模板「命中 0 个」却报成功；DAST 模板另需 `-dast`。修复后 POC 扫描首次产出真实命中。
- **发现合并只生效于分类表**：`MergeFindingsForDelivery` 有定义和测试、全仓库零调用点，
  报告正文仍逐条渲染同根因的多条上报。接进导出后正文 8 节变 6 节，成员编号保留在摘要开头。
- **分类误判三处**：phpinfo 因名字含 `id` 被判 IDOR；`exposed-service-mysql` 因裸 `sql`
  被归 SQL 注入；英文模板名（`Cross-Site Scripting`）落进未归类词表。上传类判定前移到
  RCE 之前，避免「任意文件上传（→ RCE）」被并入命令注入。
- **目标解析把 URL 路径当域名**：`/uploads/upload.php` 里的 `upload.php` 会被登记成授权
  目标，污染范围与授权对；改为整段锚定并拒绝 `/`、`./`、`../` 片段。
- **POC 加载上限 10000 静默截断**：库内启用模板已达 12859 条，超出部分永远进不了扫描，
  且 total 与返回行数不等；上限提到 50000。
- **`prescanPersist` 空指针**：`t.ScopeGranularity` 在 `t == nil` 时 panic（测试即如此调用）。
- **compaction 空正文直接放弃**：模型偶发返回空就让整块冷节点永久不压缩，长任务更易撞
  上下文上限；改为重试一次。
- **`maxSeedTargets` 32**：大批量清单只登记前 32 个目标，其余既不进 scope 也不预扫；
  上限提到 1024 并保留超出告警。
- **CI Release 缺失二进制发布包**：`release.yml` 的 `binaries` job 只产出裸二进制存进
  artifact，`release` job 从未打包上传 `jingwei-<版本>-linux-<arch>.zip`（`selfupdate.AssetName`
  查找的名字）与 `SHA256SUMS`，导致 v1.6.5–v1.6.8 的一键更新一直找不到包、也过不了完整性
  校验。修复：release job 依赖 binaries，按 `build.sh package_binary` 结构打包 linux/amd64
  与 linux/arm64 两个 zip（含 start.sh / skills / config.example.json / README）并上传。
- **测试隔离**：webshell 族用例与生产数据同族（族键不含目标）导致计数偏移；ask 审批的三条
  用例随「ask 直接放行」一并调整；cred 用例显式清理自动生成的授权。

### 变更

- **ask 判定不再阻塞人工审批**：判定为 ask 的工具直接放行并留审计（`DecisionSource=model`），
  仅保留 deny 与目标范围/敏感信息检查作为硬拦截。RCE 阶梯的跳级审批走独立链路，不受影响。
- **预扫发现自动纳管**：预扫得到的 IP 与服务写入任务 scope。此前只有 Web 服务自动纳管、
  IP 不纳管，导致任务给了 IP 目标却被判范围外。

## [1.6.8] - 2026-11-29

### 新增

- **P22 · 报告 POC 请求报文完整性约束**：报告 PoC 的请求必须是完整 HTTP 报文（请求行含
  HTTP 版本 + 头块 + 头体空行 + 可选请求体），响应仍可裁剪为「响应头 + 命中片段」。
  新增 `report.IsCompleteHTTPRequest` / `RequestForReport`：报告渲染层把 curl 兜底
  （`finding_template.go` 的"复现命令"）移除，curl 与简略请求改为显式标注"未采集到完整
  请求报文"，不再冒充可重放 POC；结构化复现步骤（`buildReproView`）同样校验。
  写入侧 `report_finding` 对明确是 HTTP 的 reproduction steps 拒绝 curl/简略请求，
  给 agent 明确指引用 traffic_refs 由平台从抓包补水；非 HTTP 协议的命令输出不误伤。
  修复 `db.Reproduction.Normalize()` 用 TrimSpace 裁掉头体分界空行的隐患，模板标记
  bump 到 template:7 让已存自动报告重建。实机验证：完整请求原样进报告、curl 反例
  不再出现（0 次）。

- **P21 · 主 Agent 对话的继续约束（stop gate）**：此前主 agent 在对话里答一句总结就自然收尾，
  即便范围内还有未测资产、或意图因预算耗尽/外部故障未善终。现给主 agent 注入代码强制的
  Stop hook（`agent/stopgate.go`）：模型想以纯文本结束时，先查任务覆盖度与未穷尽意图；
  仍有未测面就注入 blocking 指令让 SDK 强制再跑一轮，直到工具证据显示确实探尽。
  放行口径为「覆盖度+穷尽双闸门」——未测资产清零且无未善终意图才放行；补测无新产出、
  达到上限（默认 8）、任务终态、用户手动停止或覆盖度功能关闭时不拦。
  配置 `mainagent_stop_gate_enabled` / `mainagent_stop_gate_max_nudges`（默认开）。
  集成测试验证 hook 返回 blocking 时 provider 实际多跑一轮（SDK 原生 Stop 通道）。

## [1.6.7] - 2026-11-28

### 修复

- **工作空间根路径空白**：`server/workspace.go` 的 `wsRel()` 把工作空间根目录映射为空串，
  Go 1.24+ 的 `os.Root.Stat("")` 报 `empty path`，令 `GET /api/workspace/list` 根路径返回
  404「路径不存在」，前端工作空间面板空白、报告生成链路受影响。修复为保留根为 `.`，
  并加回归测试 `TestWorkspaceRootListsSuccessfully`。该问题自 1.4.1 切换到 os.Root 后存在。

## [1.6.6] - 2026-11-20

### 新增

- **P1 · 操作端反溯源**：设置页新增 `operation_proxy_chain`（操作会话独立代理链，空=直连）、
  `operator_session_isolation`（操作会话与任务执行环境隔离，默认开）、
  `audit_authorization_ref`（授权书引用）。新增 `GET /api/audit/export?format=md`
  一键导出操作审计，回答「测了什么 / 谁批的 / 谁在操作」；导出前把代理口令与
  Authorization 头统一脱敏。不要求真实搭建代理链，代码侧留出配置与隔离口径。
- **P2 · 多出口代理池**：`db/schema.sql` 幂等新增 `egress_endpoints` 与
  `task_egress_bindings`；`scanner/deepuse.go` 的 `DeepClient.WithEgressPool` 在
  `Do()` 前按任务选出出口，健康探测失败/连接失败自动轮换并留痕，跨任务绑定被拒绝；
  原始代理 URL 与口令不进事件、响应与日志。
- **P3 · 站群资产聚类**：`db/assets.go` 新增证书指纹 / 页面结构 hash / 聚类键字段，
  `ClusterAssets` 按 cert > page > favicon > dedupe 族归并同源站点，原始条目可展开，
  一族只算一个独立目标（镜像站不重复打）；`BuildDomainTimeline` 给出域名/IP 变更时间线。
  schema 以 `ADD COLUMN IF NOT EXISTS` 幂等加列。
- **P4 · 请求节奏自适应**：`scanner/pacing.go` 的 `AdaptivePacer` 复用 `BlockRateLimit`
  与挑战分类，区分放行 / 限速 / 挑战页三形态并按目标指数退避、标记切出口；节奏按目标
  隔离，`Wait` 在锁外执行，一个目标降速不拖垮别的任务。
- **P5 · 蜜罐行为识别**：`honeydetect.DetectBehavior` 补静态签名之外的行为判据
  （过度完美：所有 payload 都 success 且无噪声；时间反常：响应恒定极快且抖动趋近于零），
  命中打 `ForceRecheck`；`guard/guard.go` 调用处产出「强制二次验证」提示，只提示不阻断，
  不影响 normal finding 判定。
- **P6 · api-recon 自动化升级**：`skills/api-recon/scripts/js_denoise_extract.py`
  做 JS 去噪、批量端点/参数提取与权限树线索还原，与 1.5.0 目录枚举 / JS-URL 结果按
  归一化路径去重；SKILL.md 补自动化触发说明；`server/orchestration.go` 新增
  `auto_api_recon` host 工具，复用 `skill.LoadDir` 加载器，手动与自动两路产出一致。
- **P7 · 批量任务工作流**：`server/orchestration.go` 新增 `batch_spawn`，同配置一键派生
  N 任务（复用 `spawn_task` 的 seed 绑定流程）；`report/batch_aggregate.go` 提供跨任务
  归并导出，按 1.6.3/R18 口径剥掉任务号后合并同根因，不同类 / 不同主机不误合。
- **P8 · 被动线索入口（可选、默认关）**：`enrich/enrich.go` 新增 CT 日志 / DNS 历史
  被动 jobKind，域名走固定 API、只进 query、不接受任意 URL；`guard/egress.go` 注册
  出网审计（固定 API host + 查询字段名）；跨主机重定向按子域名枚举口径拒绝。
  默认关，只做被动线索不做测绘。
- **P9 · RCE 验证阶梯（代码级闸门）**：新增 `verify_rce` 深度工具与 `rce_verify` 深任务类型，
  按「回连证明 → 无害命令 → 读文件 → 写文件」四级逐级授权。四级可通过 `rce_callback` /
  `rce_harmless` / `rce_read` / `rce_write` 参数**各自独立关闭**（关闭后连跳级审批也不放行）；
  请求级别超过「已达级别+1」即为跳级，必须由操作员经 intercept 的 `HandleAsk`/`Decide`
  人工审批，被拒会落 denied 审批记录（`guard.NewRCEGate`）。阶梯裁决是**代码闸门**，入队前
  与执行侧各复核一次，sidecar 提示词自律不参与裁决；闸门复用现成的 ask 规则与审批闭环，
  不拆 guard/审批/台账/撤离链路。
- **P10 · 执行结果置信度**：`findings.confidence` 新增 `observed`（默认，亲眼观测）/
  `inferred`（如 WAF 改写回显）/ `failed`（执行失败）三级（schema 幂等加列，老数据默认 observed，
  既有 confirmed 判定不变）。`DBFinding`/`RecordFindingInput`/`evidence.Store.Record` 全链路落库；
  `report.BuildFindingReport` 与验证步骤只引用 observed 证据，inferred/failed 的回显不进正式报告
  正文，仅在附录标注置信度。`verdict.Assess` 二值语义保持不变，另加 `AssessConfidence` 旁路口径。
- **P11 · java-chains 无 sidecar 覆盖**：没有 `JAVA_CHAINS_MCP_TOKEN` 时不再笼统记「待复核」，
  改用内置最小探测（`scanner.ProbeJavaChainDependency`）在已有证据上判断依赖特征串存在性，
  **不生成 payload、不访问 sidecar**。结论结构化落入 summary，区分「依赖存在（但链未验证）」、
  「链未验证（无特征串）」与「目标无该链（无 Java 反序列化候选）」，并明确标注「没装 sidecar」，
  复用既有 `JavaDeserializationKeyword` 家族识别。
- **Shell 管理 P19 · 多会话标签化 + 批量只读执行**：`IntranetSession` 新增 `Labels []string`
  （JSONB，幂等迁移 + GIN 索引），会话创建/更新与 `GET /api/intranet/sessions?labels=a,b`
  支持按任务/主机分组查询。批量执行 `POST /api/intranet/sessions/batch-exec` 与
  `POST /api/deep/webshells/batch-exec` 支持按标签选中会话，并对同一条只读命令汇总输出。
  批量命令走默认拒绝白名单守卫：重定向、命令/进程替换、解释器与 `rm`/`sed -i`/
  `find -delete` 等写操作在投递前被拒，绝不因夹带只读命令而放行；写操作仍逐条审批。
- **Shell 管理 P20 · 会话管理三项**：
  1. 失效原因分类：心跳失败按「密钥轮换 / 目标重启 / 被清理 / 网络不通」四类归档，
     health 快照落 `health_failure_reason`，事件文本点名原因并给出补救方向（未知类给手动复核建议）。
  2. 命令历史审计导出：直连 webshell 命令补写 `intranet_session_events`（含操作者），
     新增 `GET /api/intranet/sessions/events/export?format=csv|json&since=&limit=`，
     导出含操作者、时间、主机、命令四要素（CSV 带 BOM，中文表头不乱码）。
  3. 大文件分片续传：读长封顶收敛为 `ClampShellFileReadLength` 单一实现（消除
     scanner 与 HTTP 层 512 KiB / 1 MiB 上限漂移），新增 `PlanShellFileChunks` 规划
     续传起点；1 MiB 文件中断后从已落盘偏移续传，字节级一致。
- **P12 · 维持手段环境适配探测**：部署前先对目标做只读探测（systemd 是否可用、是否运行在容器、
  crontab 是否可写、HOME 是否可写、EDR 是否拦截），按手段判定适用/不适用；探测不到一律判「不适用」。
  不适用时构建层根本不生成部署/撤销/验证命令，`intranetPersist` 也拒绝下发、不登记台账，
  避免操作者以为种下了一个根本不会运行的 foothold。新增 5 类环境夹具单测（systemd 可用、
  容器无 systemd、crontab 只读、EDR 拦截、未知）覆盖判定与「不适用不生成命令」。
- **P13 · TTL 自动回收（默认关）**：新增 settings 开关 `intranet_ttl_auto_revoke_enabled`，默认 false，
  不设置即不自动撤销。打开后到期落地物自动执行撤销并验证：平台验证通过的记
  `ttl_revoke_status=verified`；撤销/验证失败或无可用通道的转人工队列（`failed_manual`，
  沿用 `manual_revoke` 证据口径），撤离报告 `ttl_manual_revoked` 单列展示，
  绝不混进「平台已验证清除」。schema 新增三列幂等迁移。
- **P14 · 痕迹矩阵动态更新**：撤离时在关闭会话之前动态采集 cron / systemd / ssh-key / 近期文件的
  可观测痕迹，与本次已登记手段的静态档案关键词比对；档案外的真实痕迹写进报告
  「档案外痕迹（动态采集发现，静态档案未覆盖）」一节显式列出，不再静默略过。
  「本轮未执行动态采集」与「采集了但未发现差异」在报告中分开表述。
- **木马隐蔽四项能力（P15–P18）**，均只服务已授权测试目标，不改动 guard / 审批 / 台账 / 撤离闭环：
  - **P15 载荷族归并**：`webshells` 新增 `family_id`（同一载荷模板 + 密钥版本的稳定分组 hash，
    `db.WebshellFamilyID` 与库侧触发器 `webshell_family_id()` 同公式，存量行自动回填）。
    新增按族查询（`ListWebshellsByFamily`）与批量轮换/撤离（`UpdateWebshellsSecretByFamily` /
    `DeleteWebshellsByFamily`），并提供 `POST /api/deep/webshell-families/{familyID}/rotate|evacuate`
    两个入口：逐壳仍走「旧密钥认证轮换 / 自删除并复核」的同一套原语，汇总批量落库。
    单壳指纹 `payload_sha256` 与 `family_id` 可同时查询；夹具覆盖同族 N 壳一次轮换、整族迁移到下一代。
  - **P16 密钥轮换原子性（双密钥过渡期）**：`platform_secret` 新增 `jwt_key_prev` + `rotated_at`（幂等迁移）。
    轮换时旧根密钥搬到 `jwt_key_prev` 并盖时间戳；过渡期内（72h）webshell / 内存马 / 凭据 / 模型密钥
    一律「先新根、后旧根」解封，新投用新密钥、存量旧密文仍可解；窗口结束后旧根不再参与解封，
    1.6.0 既有自检口径原样收口（仍用旧根的行重新报「请重新投放载荷 / 重新登记」，走补救流程）。
    wire 层 `openShellToken` 支持新+旧通信密钥依次尝试（时间戳 + nonce 校验逐密钥执行，不因试第二把而放宽），
    `RotateShellKey` 过渡期带上旧密钥确认在途回执。夹具覆盖旧/新密文双向可解、窗口结束旧密钥失效。
  - **P17 心跳隐蔽性**：webshell 通道零自发心跳——后台周期心跳只走 SSH 会话自己的通道，
    webshell 会话不再每分钟被定时探测；其存活 piggyback 到真实业务命令（成功即记一次健康），
    需要时由人工心跳端点按需触发。`shellJitter()` 保留，时间戳 + nonce 防重放在有操作时照旧成立。
    夹具验证空闲窗口零 wire 请求、按需操作恰好一条请求、过期时间戳/重放 token 仍被拒。
  - **P18 部署前冲突检测**：注入前对落地地址发一次 GET 探测（沿用 `JW_FILE_EXISTS` / `JW_FILE_NEW`
    标记口径），明确 404/410 才判为可安全投放；命中已有文件、鉴权墙或服务错误一律不覆盖，
    落一条 `webshell_deploy_conflicts` 待人工记录（`status=manual`），明确报出并转人工核对授权方资产。
    夹具覆盖探测分类各分支与桩服务上的真实探测。

## [1.6.5] - 2026-11-18

### 变更

- **Go 模块路径更正**：`github.com/Autumn-27/jingwei` → `github.com/Domren/jingwei`。
  原路径指向一个不存在的仓库（第三方 `go get` / `go install` 必然失败），且语义上
  误导项目归属。全部 import 已同步替换，`go build ./...` 验证通过。
- **上游署名与链接修正**：ARTEX 原仓库 `Autumn-27/ARTEX` 已下架闭源。`NOTICE` 的
  upstream 链接改为可点验的社区维护版 [RuoJi6/ARTEX](https://github.com/RuoJi6/ARTEX)
  并注明原仓库状态，消除「based on RuoJi6/ARTEX」与「Upstream = Autumn-27/ARTEX」的
  自相矛盾；`README` / `DEPLOY` / `docs/开发手册` 同步补充下架说明；`CHANGELOG` 中
  指向已下架仓库的历史版本对比链接迁移至 RuoJi6/ARTEX 并加注（v0.3.15 之前的 tag
  未被社区版保留，对应链接不可访问）。

> 本次发版仅含工程与署名治理，无功能性代码变更，无数据库迁移，原地升级。

## [1.6.4] - 2026-11-17

### 新增

- **Kerberoasting 从预留桩变为进程内真实实现**：此前 `scanner/kerberos.go` 只有接口与
  stub（`GetTGS`/`DomainSPNs` 一律返回 `ErrKerberosSidecarNotConfigured`），能力名义上
  存在但没有任何调用方能拿到真票据。现在 `scanner/kerberos_real.go` 进程内实现替换桩：
  `DomainSPNs` 走 go-ldap 枚举带 SPN 的账户，`GetTGS` 走 gokrb5 申请服务票据，支持
  **明文口令**与 **NT hash** 两条预认证路径；破解原语落在 `scanner/krbcrypt`（RFC 4757，
  与 gokrb5 实现逐行对齐）。`cmd/jingwei` 启动时 `RegisterKerberoaster` 接线，credscan /
  topology 及后续调用方拿到 `DefaultKerberoaster()` 时直接可用。
  工程细节：NT hash 路径只能构造 RC4 key，须 `forceRC4Only` 钉死 etype 23；手工 keytab
  必须带尾部 32-bit kvno 且覆盖多个 kvno（1..8），否则 AS_REP 回带 kvno 无法精确匹配；
  x/crypto 新版已移除 `rc4` 包，破解端内置教科书实现。
  附带 `cmd/kerberoast-e2e` 端到端验收入口。

### 修复

- **Windows 通道 · 脚本输出入库 500（非 UTF-8 代码页）**：`net localgroup` 一类命令的
  输出含 GBK 字节（0xb9），直插 UTF8 库报 `SQLSTATE 22021`，整条信息收集失败。
  新增 `intranetValidUTF8Text`：按「无效字节占非 ASCII 的比例」分流（>50% 整串按 GBK
  解码，否则逐无效字节换 U+FFFD）。注意 GBK 字节流里存在恰好合法的 UTF-8 组合
  （如「功」尾字节 +「完」首字节拼出 U+00E9），**逐段切分会切错，必须整串转**。
- **Windows 通道 · 大文件上传多块全 400**：主根因是分块常量 4096 不是 3 的倍数——每块
  独立 base64 编码，非 3 倍数长度的块尾必有 `=` padding，多块拼接后首块的 padding 落在
  流中间，`certutil` / `FromBase64String` 一律拒（`0x8007000d`）。单块（含 gzip 后仅 1 块）
  padding 在末尾合法，所以此前的「64KB/256KB 对照全过、1MB 必败」看起来像大小问题。
  修复：分块改 4095（3 的倍数，块 base64 后 5460 字符仍远低于 cmd 8191 命令行上限），
  cmd 与 PS 两个上传分支共用该常量。顺带修掉 `echo <chunk>>>file` 在块尾为数字时被 cmd
  解析引入空格的伴生问题（改 `<nul set /p="chunk">>file` + `cmd /c exit 0` 归零）。
- **Windows 通道 · PowerShell 部署被判「未通过验证」**：`-EncodedCommand` 的 CLIXML
  进度流写在 stderr，`</Objs>` 无换行结尾，把 cmd 结束标记黏成 `</Objs>__JW_EC__0`，
  按行首 `HasPrefix` 解析不到。双保险修复：PS 部署脚本前置
  `$ProgressPreference='SilentlyContinue'`（消进度流）+ 标记匹配改「行首优先、行中
  `Contains` 兜底」并保留 last-marker-wins。
- **Windows 维持 · 服务撤销永远等不到删除**：revoke 脚本里 `$s.Delete()` 抛
  「ServiceController 没有名为 Delete 的方法」——.NET Framework 的 `ServiceController`
  类根本没有 `Delete()`，服务从未被删，轮询 1060 永远等不到（6.6s 放弃）→ 撤销返回失败。
  改为 `sc.exe delete` 并识别 `1072`（标记删除）语义后重试即可通过。
- **endpoint 资产 `ip` 列为空（归并缺口回弹）**：归并层的服务端推导补齐后，
  `UpsertEndpoint` 自身仍不解析 URL host 的 IP 字面量，HTTP 探测路径只带 URL 落库，
  `endpoint` 类资产的 `ip` 空值率回弹 100%（17/17）。现在 `parseURL` 后 host 是 IP
  字面量即自动回填 `ip` 列（域名行为不变，最小变更）。
- **POC 参数来源可全缺（校验静默放行）**：`NormalizeParamSources` 只校验已有条目的格式，
  对「带参数步骤但完全没给来源」静默放行，工具描述管不住模型，实测 12/12 findings
  全缺。`report_finding` 加硬校验：reproduction 非空且 steps 出现带参数请求（query 串或
  带 body；报文分隔按 CRLF 口径识别，`\n\n` 永不匹配原始报文）而 `param_sources` 缺失时
  直接 `Errorf` 要求重调——复用既有原子性机制，不产生半条记录；无参数步骤不受影响。
- **worker 轮留痕缺 model / profile**：`PerCallProvider` 的 `RoundMeta` 只带
  RoundID / TaskID / Worker，`llm_rounds` 的 model 与 profile 两列全空，事后答不出
  「这一轮是哪个端点废的」（实测 94/94 全空）。`CompletionRequest` 本身不带模型名
  （模型绑定在 provider 实例上），改由构造方按当前激活 profile 解析后传入，
  与 planner 同源。

### 验证

- 夹具（新增）：`scanner/kerberos_real_test.go`、`scanner/krbcrypt/krbcrypt_test.go`
  （SPN 枚举 / 双预认证路径 / RFC 4757 破解）；`server/intranet_r3_batchb_test.go`、
  `TestWindowsUploadChunkSizeKeepsConcatenatedBase64Valid`（1 MiB 分块拼接整流解码后
  逐字节比对）、`TestParseIntranetOutputCLIXMLGluedTrailer`（用真机实拍的黏着形态钉住）、
  `TestBuildAdvancedWindowsPersistPlans`（PS 版三件套走 `sc.exe delete`）；
  `TestUpsertEndpointAutoFillsIPFromURLHost`、`TestReportFindingParamSourcesRequired`（三态）、
  `TestPerCallProviderRecordsModelAndProfile`。
- 实机（Windows，本机宿主 OpenSSH 双端口）：四组双会话跑通——信息收集 9 脚本 × 2 会话
  全 200（中文完整还原）；上传 cmd / PS 1 MB raw 均 200 且落盘 1,048,576 字节；下载
  4/4 字节级一致；维持 schtasks 与 startup 部署 → 验证 → 撤销全链 200，撤销幂等。
  PS 版维持模块三件套（计划任务 / 注册表 / 服务）deploy/verify/revoke 6/6 通过。
- 实机（Kerberoasting，Samba AD DC）：LDAP 枚举到带 SPN 的服务账户 → 明文口令路径拿到
  RC4 服务票据（984 B）→ 字典破解命中 → NT hash 造 keytab 路径同命中，四步全 PASS。
- 实机（Linux 三机，干净复跑）：100 轮仅 1 轮 `transport_reset` 自愈，12 findings
  （critical 3 / high 7 / medium 2），单位成本 **36.2 万输入 token/问题**（判据 ≤150 万）。
  三缺口实机复验：worker 轮 15/15 与 32/32 全带 model/profile；`POST /api/assets` 不带 ip
  → 自动回填；新登记 finding 带三条结构化 `param_sources`（可逐条点到来源 URL 与字段）。
- 全量：`go vet ./...` 零告警；`go test ./...` 全通过（含真实 PG 测试库）。

### 升级

- `docker compose pull && docker compose up -d` 即可，无数据库迁移手工步骤
  （`budget` 终态的 CHECK 约束在启动时幂等重建）。
- Kerberoasting 需要能出网访问目标域的 LDAP/KDC；未配置时该能力保持「明确报错」，
  不会退化成「尽力尝试」。

## [1.6.3] - 2026-11-13

### 修复

- **轮级 token 在流式路径恒为 0**：LLM 流式调用的 usage 分片携带（`message_start` 只带
  输入侧、`message_delta` 只带输出侧），首帧观测包装层只喂首帧不折算，导致
  `llm_rounds.input_tokens/output_tokens` 对所有流式轮恒为 0——「这一轮烧了多少」只能靠
  `llm_usage` 的会话累计去猜。现在由观测层统一 Add 折叠，且终态错误**先折 token 再交给
  消费方**（否则失败轮 token 丢失）。夹具：llmrec 四条（正常轮折算 / 错误轮分类 /
  T1 卡死取消 / 非流式留痕）钉住。
- **worker 的 LLM 调用零监督**：活性监督此前只覆盖 planner，worker 一次 run 内几十次
  调用既无轮留痕、不参与首帧超时、无错误分类——端点卡死要等意图墙钟（实测 27 分钟）才
  暴露。新增 `llmrec.PerCallProvider`：一次调用=一轮（轮号 `<task>-w<intent>-<序号>`），
  经 `Worker.SetCallSupervisor` 注入。实机验证：一个意图的 6 次调用全部落轮
  （4 ok + 1 stalled 被 T1 及时斩掉、0 token 浪费 + 1 error），轮级 token ≈4 万/轮正确折算。
- **http_send 代理 CA 按路径读取**：`proxyCACert` 是文件路径而非 PEM 内容，此前当内容
  解析直接报「无法解析」。改为按路径读取，与其它工具口径一致；夹具同步改按路径断言。

### 变更

- **LLM 活性监督与中断恢复**：planner 每轮开一条监督 context——建连后
  `JINGWEI_LLM_FIRST_EVENT_TIMEOUT`（默认 45s，可配）内不见首个流事件就主动 cancel
  并记为 `stalled`，不再等 15 分钟墙钟；每轮无论成败都落 `llm_rounds` 一行
  （status / error_class / attempts / trigger_src / 首帧时刻），错误分十类
  （`transport_reset` / `stalled` / `rate_limited` / `account_invalid` / `unreachable` /
  `upstream_5xx` / `model_not_found` / `empty_response` / `timeout` / `other`），
  不再只靠日志。2026-11-12 补强：失败轮按序退避（不再空转轰击坏端点）、同一轮去重记账
  （`llm_rounds` 行数 = 唯一轮数）、逐发错误随轮汇总（`attempt_classes`）、轮级 token 与
  model/profile 落账、进行中的轮可见、废轮告警首轮即响、L3「连续零进展」判据接上；
  默认首帧超时放宽（实测恢复期首帧到过 43s，45s 阈值压线），`JINGWEI_LLM_FIRST_EVENT_TIMEOUT`
  两侧解析口径统一（纯数字按秒）。触发语义改为 **peek-commit**：失败轮只读不清，触发留在 pending
  等下一次唤醒重新读取（不再丢「worker 完成了但 planner 从没看到」）；成功轮才 commit。
  新增 `GET /api/tasks/{id}/llm-health`（按轮统计 + 按类别分布 + 废轮率告警，
  废轮率超 30% 提示「该中转端不可用」）。
- **发现归属与去重改为服务端确定性推导**：`asset_ids` 由 POC 全部请求的 `host:port`
  集合反查（含链式证据里的第二个主机）；`dedupe_key` 无条件生成，缺参数时退化为
  「类+主机+接口族」；展示与导出按「类+主机+接口族」合并、**取最高严重度**、原始条目
  可展开。顺带修掉按字节截断中文 slug 产生非法 UTF-8、导致整条漏洞写入回滚的问题
  （改按 rune 截断）。
- **blocked 意图必须带原因**：泛型状态写入口不再把 `blocked_reason` 置 NULL，未给原因时
  以 `unknown` 占位（明确给出的原因原样保留，不做归一化——归一化会打破重试准入失败后
  恢复原原因的语义）；启动时幂等回填历史空原因行（首次约 40 行，之后恒 0）；
  `ReopenIntentsByBlockedReason` 恢复有效。
- **任务级预算闸门**：创建任务可设「规划轮数上限」与「累计输入 token 上限」，
  二者任一命中即触发与超时同一套优雅收尾（在跑 worker 写回 → planner 终局判定 →
  落终态）；新增 budget 终态（旧库自动重建 status CHECK 约束）与 tasks.stop_reason
  台账（「为什么停」可读可查）；预算必须按输入 token 计，不能只看轮数——轮数正常时
  钱照样可能烧穿。编排 spawn_task 同步开放 max_rounds / max_input_tokens 参数。
- **worker 上下文增量化**：worker 的 compaction 窗口压到 100K——MicroCompact
  约 54K 起清旧工具结果、AutoCompact 约 71K 起总结旧轮，裁剪远早于模型真实窗口
  （默认 200K）发生；被清/被总结的历史不丢（结果可重读、大输出原文在 cmd-output/
  落盘 head+pointer），换来单次调用输入 token 显著下降。
- **每任务 token 报表口径修复**：planner/worker 的 LLM 调用此前从未显式
  挂任务注册 id，`llm_usage.task_id` 落的是会话解析出的探索 id 字符串，按注册 id 查
  每任务 token 报表会静默返空。现在引擎显式挂注册 id，TokenByModel 按「注册 id OR
  exploration_id」双谓词兼容两代行；谓词不含裸比较（参数会被推断成 int4，探索 id
  一大就编码失败）。
- **出站 HTTP 收口到 http_send 工具**：worker 新增 http_send 工具——UA 强制
  `scanner.BrowserUA()`（调用方给的 User-Agent 被覆盖，不合并）、默认经记录代理出站
  （流量自动留痕可作漏洞证据）、不跟随重定向（重定向目标同样要过范围检查）、响应封顶；
  并把 http_send 纳入 guard 敏感外发检查名单。Bash 自调 curl 的兕底：运行时把 .curlrc
  写进 run 目录并用 CURL_HOME 指向它，curl 默认 UA 同步收口，无需重建镜像。工具描述
  明确告知模型不要用 curl 造 HTTP 请求。
- **任务级授权粒度（创建必选）**：创建任务强制二选一——ip_port（严格按清单
  host:port）/ by_ip（按 IP 授权全部端口）；guard 按所选粒度对 (host, port) 硬约束，
  未登记端口一律拒绝并给出登记对清单；目标清单由 seed 落 task_scope(kind='target')
  供审计（「这个端口为什么在范围内」可回答）；编排 spawn 显式 > 继承父任务 > by_ip；
  存量任务缺省 by_ip 保持原行为。
- **POC 参数来源**：report_finding 的 reproduction 新增 param_sources——POC
  里每个参数登记「来源请求/页面的 URL + 字段位置」（form/json/js/path/query/cookie/
  header），给不出来源的必须显式 inferred=true 标注「无来源（模型推断）」；落库前
  校验（source 枚举外、非推断却无来源的条目直接退回，编造来源等同伪造证据）。
  发现详情与 HTML/DOCX 报告渲染参数来源表（含推断标记）；markdown 导出沿用报告
  正文文本（结构化复现本就不进 markdown，维持现状）。
- **请求重发支持二进制正文**：带 JWT 的 multipart 文件上传此前必失败——
  正文走 JSON 文本通道被 UTF-8 强制转换（复现实测 486→742 bytes），且报文解析把 CRLF
  折成 LF（multipart 边界要求 CRLF）。修复三件：重发载荷新增 body_base64 无损通道
  （解码失败 400，不静默降级）；报文解析保留 CRLF（头部按 \r?\n 切、正文从首个空行
  原样截取）；流量详情对二进制正文附带 req_base64/resp_base64，详情面板新增
  「按原始字节发到重发」交接（base64 → sessionStorage → 重发页解码）。
- **出站报文不再带自研品牌与工具签名**：`User-Agent: Jingwei-CredScan` /
  `Jingwei-DirScan` 两行从 HTTP 凭据探测与目录枚举里移除，改为统一走
  `scanner.BrowserUA()`；默认一串与深度利用同口径的 Chrome UA，可用
  `JINGWEI_OUTBOUND_UA` 覆盖（`none`=整条头都不发，便于需要"原生无头"的场景）。
  nuclei / sqlmap / dalfox 同步注入同一串（不再用各自的工具签名 UA）。
  手工拼 HTTP/1.1 报文的取证副本与真实出站来自同一来源，"显示的发了什么"与
  "实际发了什么"不再分叉。
- **请求重发不再替原始报文编造头部**：报文里没有 `User-Agent` 时，
  Go 客户端此前会补一个 `Go-http-client/1.1`；没有 `Accept-Encoding` 时会补上
  `Accept-Encoding: gzip`。现在两者都按原样发出（空值即不发送该头），只有用户
  显式给的头部才会落到线上。
- **多目标任务的开局覆盖**：任务描述里一行一条目标时，根资产登记与开局预扫（资产发现 + POC
  初筛）现在覆盖清单里的**每一条**。此前只取第一条，其余授权目标开局既不在资产图上也没被探测，
  只能等规划轮逐只补——实机上一个 12 条目标的任务，开局只有 1 条进了预扫。目标按端口规格分组
  探测（80/443 走 Web 端口集，指到奇数端口的只摸那个口），不会把探测量放大成 N×全量端口；
  清单超过 32 条时明确记日志「其余未登记」，不静默丢弃。
- **拦截规则改为逐条生效**：预扫时命中拦截规则的目标只跳过该条并指名原因；过去整轮预扫直接不做，
  一只被拦的目标会连累其余全部目标失去开局侦察。
- **任务开跑时间在库里可见**：未设置超时的任务同样在第一轮规划时写入首次运行时间。此前只有带
  超时的任务会写，库里因此无法回答「这个任务到底开始跑了没有」（列表状态里的「运行中」是接口
  派生的，不落库）。
- **资产查询表达式容忍比较式中的空格**：`status_code >= 0` 与 `status_code>=0` 等价；此前带空格
  会被判成语法错误。语法错误的提示现在会指出是哪一段内容不对，而不是只报内部词法类型名。

### 验证

- 夹具（新增）：`TestClassifyError*` 5 条（五类错误文本归类）；`TestSupervisor*` 4 条
  （stalled 主动 cancel / 正常轮不受影响 / 失败轮落账 / 关闭 L1 不主动 cancel）；
  `TestPeekTriggersDoesNotConsume`、`TestCommitTriggersClearsAfterSuccess`、
  `TestPeekReturnsCopy`、`TestPeekReadsAllKinds`（触发 peek-commit 语义）；
  `TestEngineSupervisionStalled` / `TestEngineSupervisionTransportReset` /
  `TestEngineSupervisionAccountInvalid`（三种故障形态在引擎层各走一遍，反向验证：
  没有监督层时这三类故障只会表现为「进程还在但什么都不出」）；
  `TestEnginePlannerTriggerSurvivesFailure`（失败后触发不丢，等下一轮重读）。
- 夹具（新增）：`TestBrowserUADefaultHasNoBrand`、`TestBrowserUANoneEmitsNoHeader`、
  `TestBrowserUACustomIsVerbatim`、`TestBrowserUARejectsCRLF`、
  `TestDirFetchSendsNoBrandUserAgent`、`TestDirFetchEvidenceMatchesNoUA`、
  `TestCredScanRequestsCarryNoBrand`（以上断言靶机侧收到的头，而非我们打算发什么）；
  `TestRepeaterDoesNotInventUserAgent`、`TestRepeaterRespectsUserSuppliedUA`（请求重发的
  输入输出一致性）。
- 夹具（新增）：`TestParseTargetListCoversEveryTarget`、`TestParseTargetListCapsAndDedupes`、
  `TestGroupTargetsByPortSpec`、`TestMergeDiscoverResultsDedupes`、`TestSeedRegistersEveryTarget`、
  `TestStampFirstRunPersistsWithoutTimeout`、`TestStampFirstRunStillComputesDeadline`、
  `TestAssetDSLAllowsSpacesAroundOperator`、`TestAssetDSLErrorNamesOffendingWord`。
- 夹具（新增，2026-11-12 第 1–3 序）：`llmrec/r21_patches_test.go`（`unreachable` /
  `upstream_5xx` / `model_not_found` 分类不再落 `other`、纯数字超时按秒解析、T1 默认放宽）、
  `server/r21_alarm_backoff_test.go`（首轮即告警、退避间隔递增、零进展判据不误报）、
  `db/finding_traffic_dedupe_test.go` 与 `report/finding_merge_test.go`（资产并集反查、
  合并取最高严重度）、`db/intent_blocked_test.go`（泛型写入必带原因、回填幂等、
  回填后「blocked 且原因为空」= 0）；每条均做反向验证（退掉改动即复现原缺陷）。
  包级验证：`db` 全量通过（含真实 PG）；`llmrec` + `report` 共 89 条 PASS；`server` 剩 5 条
  与本次改动无关的既有红灯（详见进度手册 §5.2.1/§5.2.2）。
- 夹具（新增，2026-11-12 第 4 序）：`db/llm_usage_test.go`（TokenByModel 双谓词含历史
  口径行，反向验证=旧口径漏行即缺陷本身）、`db/llm_rounds_test.go`（TaskBudgetUsage
  两代口径行都计入）、`db/tasks_budget_test.go`（预算字段落库回读 + budget 终态判定）、
  `agent/r19_settle_test.go`（预算收尾词 / 超时词回归护栏 / compaction 窗口上限含未配置
  回落漏网点）、`server/r19_budget_test.go`（settleCause 映射 / TaskClock.Settle 口径 /
  协调器守卫）。验证现状：`go build`、`go vet ./db ./agent ./server` 全绿；`go test ./agent`
  与 `./llmrec` 全量 PASS；`go test ./server` 失败清单 = 既有 5 条红灯（无新增）；
  新增夹具单跑全 PASS；前端 `tsc --noEmit` 通过。
- 夹具（新增，2026-11-12 第 5 序）：`agent/http_send_test.go`（调用方 UA 强制覆盖 +
  httptest 端到端断言服务端看到的 UA）、`server/r20_granularity_test.go`（授权对判定，
  含 :35888 越权形态反向验证）、`db/tasks_granularity_test.go`（粒度校验/回读/缺省兕底）。
  验证现状：build/vet 全绿；db/agent 全量 PASS；server 全量失败 = 既有 5 条红灯（无新增）；
  tsc 通过。实机复跑的出站 UA 断言（含模型自调 curl 路径）与 ip_port 越权端口拒绝断言未跑。
- 夹具（新增，2026-11-12 第 6 序）：`server/repeater_multipart_test.go`——文本通道损坏
  定性（486→742 bytes，钉住根因）+ base64 通道验收（出站字节与直接发送逐字节
  归零，direct=486/via=486；反向验证 = 退掉 body_base64 解码分支，正文变空、比对
  立即失败）。
- 夹具（新增，2026-11-12 第 7 序）：`db/finding_param_sources_test.go`（来源校验：
  source 枚举外/非推断无来源/name 缺失拒绝；推断条目清空 url；大小写归一）+
  `report/param_sources_test.go`（HTML/DOCX 渲染参数来源表含推断标记；反向验证：
  无 param_sources 不渲染该段）。
- 实机（2026-11-13，三 Ubuntu 靶机，90 分钟任务到点 `timeout` 终态收尾）：数据质量四判据
  全过——`dedupe_key` 空 0、`asset_ids` 空 0、`llm_rounds` 行数 13 = 唯一轮数、blocked 无
  原因 0；预算收尾时序实测有效（在跑意图写回 → 终局判定 → 落 `stop_reason`）。每问题输入
  token 累计 363 万超出 150 万判据，根因是端点故障代价（planner 首帧卡死 10 分钟、stalled 3 轮
  重发全量上下文、容器中途两次重建），非产品缺陷——修复后单轮 worker 均值 ≈4 万输入 token，
  干净一轮估算 ≈50 万可达标；修复生效后的意图（#437）6 次调用全部留痕、stalled 轮 0 token
  浪费。全部 `go test ./...` 22 包（含真实 PG 测试库）通过。

## [1.6.1] - 2026-11-10

### 修复

- **增量 diff 空列表序列化（1.6.0 回归）**：`computeScanDiff` 的 `new` / `gone` /
  `severity_changed` 在没有对应条目时返回 `nil`，序列化成 JSON `null`；前端直接读
  `diff.new.length` 与 `.map`，空增量场景会抛 `TypeError` 把增量面板打白。现在三个列表初始化为
  非 nil 空切片，恒序列化为 `[]`。**夹具用例**：`TestScanDiffEmptyListsMarshalAsArrays` 断言
  三类字段 JSON 均为 `[]`。
- **对外交付导出：空正文证据 blob 缺失容错**：GET 类请求的请求体长度为 0，其 blob 哈希恒为
  空串的 SHA256。源 blob 因历史清理或容器重建丢失时，`copySnapshots` 一律报错，拖垮整份导出。
  现在对「长度 0 + 空正文哈希」的条目直接还原一个 0 字节文件（内容可由哈希无损校验），非空正文
  缺失仍然报错以保证证据完整性。**夹具用例**：`TestCopySnapshotsRecoversMissingEmptyBody` 覆盖
  空正文还原成功、非空缺失仍报错、补齐后整体成功三条路径。
- **WAF 绕过变形：空参数名语义**：参数名为空时，此前基线不带载荷、其余变形却无条件拼出
  `path?=<载荷>`——载荷挂在空参数名下，多数解析器不当注入点，「绕过成功」可能是假信号。现在基线只保留
  原路径照常发送，其余变形一律标记 unsupported（「参数名为空：载荷无处安放」）**不发起请求、不占预算**，
  记录里也不留 `?=` 这种看似发过的请求；全部变形无法安放载荷时停止原因记为 `no_attack_variant`。
  界面 verdict 增加「未发起」档位。**夹具用例**：空参数名三档口径（基线可发且不带载荷 / 变形全 unsupported
  且无查询串与请求体 / 运行器只发基线并记 `no_attack_variant`）已钉进 `scanner/deepuse_test.go`。
- **WAF 绕过参数入口**：重试模式（自适应 / 全量）、请求预算、连续被拦止损、连续错误止损此前只能
  用默认值。现在任务参数支持 `bypass_mode` / `max_attempts` / `max_consecutive_blocked` /
  `max_consecutive_errors`（服务端收口：预算硬上限 64、乱值回落自适应），「新建绕过测试」表单增加
  「高级选项」折叠区（带默认值与说明，全量模式下连拦止损置灰），任务详情汇总区显示实际生效模式。
  全量模式语义：保持变形构造顺序、不做特征重排、不做连续被拦止损，命中即停与连续错误止损仍然生效。
  **夹具用例**：全量模式全部被拦时必须发到预算耗尽且不做重排；clamp 模式回落口径。

### 变更

- **两项工程合并，未验证、不作功能承诺**：内网上传/下载/撤销/验证与 7 条信息收集脚本按会话
  shell 分流（PowerShell 会话不再收到 cmd.exe 语法脚本；缺 Windows 真机确认，操作人手动下发
  cmd 命令仍被守卫明确拦截）；域信任关系（trusts/trusted_by/contains）与 SPN 采集的底层骨架
  合入（缺 AD 靶域，未开放任何域环境结论）。
- 发版 checklist（开发手册 §9）增加两条：打 tag 前先 `git cat-file -t v<上一版>` 核对附注形态；
  四组合门必须跑在发版提交上。
- **静态检查清零（内部）**：`staticcheck` 报出的 17 项死代码与 4 项废弃 API 全部处置——逐项对照规划台账
  与更新日志，确认无一属于「计划内待接线」，均为重构后遗留，
  直接删除：未接线的提示常量 `findingTrafficGuidance`（其口径已被更严格的 report_finding 硬性要求取代）、
  `isBlank` / `bytesIndexByte` / `recordWrite` / `readDatagram` / `mix` / `authErrorStatus` /
  `scheduleRequestFromTask` / `admitPausedTask` / `releaseTask`、AC 自动机的两个构建期空字段、
  `memshellValuePattern`（与 `validMemshellValue` 重复），以及测试里的 4 处未用字段与辅助函数。
  废弃 API：`repeater` 不再给 `Transport.Dial` / `DialTLS` 赋 nil（仓库内无任何地方设置它们，
  保留 `DialTLSContext = nil`），任务归档用 `tar.TypeReg` 取代 `tar.TypeRegA`；`x/crypto/md4` 按
  [MS-NLMP] 的 NTOWFv1 必须保留，加 `//lint:ignore SA1019` 说明用途。另外清掉 4 处死赋值与 1 处空分支、
  1 处空临界区。校验：`go build` / `go vet` / `gofmt` 干净，`staticcheck` 0 条，`go test ./...` 全绿。

## [1.6.0] - 2026-11-09

### 新增

- **断点续扫**：漏扫的 POC 阶段按「模板段 × 目标组」分片执行，每片的结果与进度当场落库；被超时、手动停止
  或服务重启打断的任务在列表上多出一个「续扫」——已完成的分片直接跳过、不再发一个包，只补剩下的，
  跑完照常做自动深挖与 SQL/XSS 专项基线。续扫计划钉住模板 ID、内容摘要、目标顺序与分片参数：
  **中途有人改过 POC 库或改过目标，布局对不上就拒绝续扫**（把旧进度配新模板报出来的覆盖面是假的），
  页面会指向「重跑」。每一片执行前重新问一遍资产禁令与客户授权清单；结果与发现数按库内实际行数重算，
  被打断的分片整片重跑也不会重复计数。深挖与专项基线只在全部分片跑完后做一次，做这一步时中断的任务
  不可续扫（重放会把同一批漏洞再深挖一遍）。
  **端到端核验**（2026-11-06，独立实例 + 独立库 + 只指向本机一次性夹具）：4,679 条 POC × 2 个目标切成
  12 片，三轮超时/续扫跑完——跳过的片没有再发包、库内结果行 3 = 去重后 3、终态分片 12/12；
  另跑一轮「跑到第 6 片时 `docker stop`」：重启后的恢复文案说明可续扫、第 6 片仍记为未完成，续扫跳过前 5 片、
  并把**上一个进程那轮**扫出的命中从台账恢复出来排上深挖。
- **扫描性能基线（重建）**：旧基线没有核对 nuclei 的退出状态与实际请求量（默认请求聚类下模板数≠请求数，
  夹具路径又与模板对不上），其耗时结论已全部撤销。新基准跑在**一次性隔离容器**里（无外网、限
  CPU/内存/PID、只读挂载、禁止临时拉取镜像、环境变量整片清空，不碰运行中的实例），每格断言
  「nuclei 退出码=0」「夹具收到的请求集合恰好＝模板数×目标数」「JSONL 里的模板/命中地址不重不漏」，
  并固定带 `-disable-clustering`。基线为 200/1000/3000 模板 × 1/4 目标 × 并发 10/20/50 共 18 格、
  每格 3 次采样取中位；基线文件带环境指纹（nuclei 版本、镜像 ID、cgroup 限额、CPU 型号、夹具与参数哈希），
  指纹不一致时拒绝比对，只让 `--update-baseline` 重建。整跑一遍回归模式：最坏偏差 +13%，判定通过。
  数字与读法（含「并发在这个量级上不是瓶颈、限速才是」与整库外推）见 `tools/e2e/README.md`。
- **经隧道/代理的扫描并发预算**：一条隧道是**单通道转发**，它的吞吐由那条 channel 决定，不由发起端
  调多并发决定。此前经代理的漏扫会同时把 200 并发端口探测、nuclei 25 并发/50 限速、以及并行深挖里的
  sqlmap/dalfox 灌进同一条通道，先垮的是通道本身——现象是探测报「连不上」、POC 大面积不命中、专项验证
  判「无法判定」，报告于是把一个被自己挤死的通道上的结果当成「这一片没问题」。现在按端点给一轮运行定
  两个可调口径：**单次请求并发**（默认 4，nuclei 的 `-concurrency`/`-rate-limit` 按它收敛，端口探测并发
  按它 ×4 推导，默认 16）与**同一条通道同时允许的重任务数**（默认 1）。漏扫与它自己派生的深挖任务
  **共用同一张占用表**（自动深挖就是漏扫自己排下去的，两边各数各的等于没有预算）。**超出预算的任务留在
  队列里等，不判失败**：任务列表写明等待原因（端点、当前占用、预算值、去哪里调高），调高上限后立刻催
  一轮认领、不等下一个计时周期。端点标识把「同一条通道的不同写法」认成一个（socks5 省略端口按 1080，
  **代理凭据绝不进标识、提示文案与接口响应**）。未登记成隧道的代理端点默认同样按预算对待，可关；
  整个开关关掉即回到上一版行为。日志区分「平台登记的隧道」与「代理端点」两种身份，前者只认台账里
  状态为部署中/已验证的记录。**端到端核验**（2026-11-06，独立实例 + 真实 SOCKS5 代理 + 本机一次性夹具）：
  任务设定 25/50 实跑收敛为 4/40、探测 16，扫描在跑时派生的深挖任务停在队列并写明「隧道/代理 … 上已有
  1 个任务在跑（预算 1），排队等待」，扫描结束后正常认领；这一轮核验先抓到一处措辞缺陷——手写
  `socks5://ip:port` 被说成「平台登记的隧道」（见缺陷台账）。
- **exec() 语境的命令编码助手**：`Runtime.exec(String)` / `ProcessBuilder(String)` / 内存马的命令口
  那类执行**没有 shell**——Java 按空白把整串切成 argv，于是 `cat /etc/passwd | grep root` 变成
  「给 cat 传四个参数」，管道成了一个不存在的文件名；进程起来了、退出码也可能仍是 0、输出却是错的，
  而「执行成功」会被当成事实写进报告。WebShell 工作台的终端多了一个「exec() 语境形式」：对当前输入
  给出这条命令**是否需要 shell**（并点名构件：管道、重定向、变量展开、命令替换、通配——**带空格的参数
  不算**，那只是引号，任何 exec 都表达得了）、argv 语境（`ProcessBuilder(列表)` / `proc_open(数组)`）
  应当逐个传的参数、单串语境能整张贴进去的形式（参数之间换成 `${IFS}`，参数内部的空白换成不带空白的
  `$'\x20'`），以及「原样贴过去会被切成什么」的对照。表达不了的结构**明确拒绝并说明原因**而不是硬拼：
  循环 / 条件 / 子 shell / here-doc / 命令前赋值 / 后台执行会改变语义，**重定向**则造不出解析期的词边界
  （实测硬拼会让 stdout 被整条重定向走、或把整条命令当成文件名——两种都静默）；用到 `$'\x20'` 时形式
  落在 bash 上并标注「目标要有 bash」，因为 POSIX sh（dash）会把这串当字面量输出却仍返回 0。
  Windows 侧只给 `cmd.exe /c` 的 argv 形式，不猜 CreateProcess 与 cmd 各自再切一次的规则。
  **端到端核验**：同一命令在 shell / argv / 单串三种语境下各跑一遍真实进程并比对输出（`/bin/sh` 与
  `/bin/bash` 都跑），另钉一条反面证据——含管道的命令按空白切碎后输出**必须**与 shell 语境不同；
  重定向与各类拒绝分支各有断言。换算接口 `POST /api/deep/exec-form` 是纯静态分析，不发包、不接触目标。
- **签名密钥轮换后的自检与补救**：换过平台签名根密钥之后，落库密封的 webshell 密钥、内存马密钥、
  内网凭据口令与模型 API 密钥全部解不开，而**每条记录看起来都还正常**——「检测」只问 shell 答不答话，
  答话就算活，真正用的时候才在解封那一步失败，读起来完全像目标出了问题。以前这件事只在启动日志里
  按类别报个条数，剩下靠人一条条试。现在「系统 → 设置 → 签名密钥自检与补救」给出按条列出的自检
  （哪一类、几条、哪些 id、平台能不能自己做完），以及一条能执行、也能演练的补救流程：
  **webshell 由平台重发密钥并重出新载荷**，台账同时改成「等待重新投放」并把新载荷（文件名、指纹、
  源码）交回——平台不假装文件已经投放好，覆盖目标上的原文件仍由人做一次。内存马**只标注不假做**：
  只换库里的密钥等于台账在声称一件目标上不存在的事（JVM 里的注入物仍只认旧密钥），所以它写明经哪条
  父壳重新注入、以及旧注入物无法用新密钥撤销、会作为账外残留列出。凭据与模型密钥同理：平台读不出
  旧口令，就只列出「去哪儿重填」，绝不猜测、也不会把密文当成口令拿去登录。补救结果写一条运维事件
  （`secret_rotation`，与其他运维事件一样不受漏洞过滤条件裁剪）；载荷源码只出现在响应里，不进日志与事件。
  **端到端核验**（2026-11-06，隔离实例 + 独立库 + 本机 `php -S` 上的真加密 v2 壳）：投放后执行 `id -u` 得 0 →
  轮换根密钥并重启 → 自检报出 3 条（壳 / 凭据 / 模型密钥，各带 id），此时执行命令回的是
  「webshell 密钥解封失败（JWT 密钥可能已更换，请重新投放载荷）」而不是目标故障 → 演练不改任何字节、
  不交出新载荷源码 → 执行后 webshell 记为「平台已做完」（密钥 v2、载荷交回），另两类保持「待人工」→
  **把交回来的新载荷覆盖原文件后再执行 `id -u`，退出码 0**；补救后自检只剩那 2 条人工项。
  界面侧 6 项全过、无脚本错误。
- **撤离报告自带「维持痕迹矩阵」**：每种维持手段（cron / systemd / 用户级 systemd / at / shell 启动文件 /
  SSH 授权公钥 / Windows 计划任务 / 注册表自启动 / 服务 / WMI 订阅 / 启动目录 / PHP `.user.ini` 与
  `.htaccess` 半持久化 / 内存马 / 隧道 / 人工登记）都在平台侧登记一份档案：**部署后留下什么痕迹、
  用什么方式证明清除、撤销之后仍然剩下什么**。撤离报告按「手段 → 本次落地点 → 痕迹 → 验证方式 → 结论」
  自动成表，界面可直接复制这一节的 Markdown 贴进交付报告。
  三条口径写死在报告里，不留给经验：**结论「已验证清除」只意味着验证命令的输出里不再出现那个痕迹**，
  撤销命令退出码为 0 不算证据；没有独立验证命令的落地物只能写「无法复核」，同一手段多条时结论取最差的
  那一条（一条已清除不能盖掉另一条失败）；「撤销后仍然存在的痕迹」不是没清干净——认证日志、
  cron/服务/任务计划程序的事件日志、WMI 存储库、注册表 hive 时间戳、访问日志与 mtime 这些要么没权限改、
  要么改了就是新的破坏，必须原样列出来。账外残留单独一节，并写明「平台没有部署它们，
  也就无法声称已经清除」；本轮没有登记维持手段时这一节直接说「没有执行残留扫描」，不把没做过的事写成
  「没发现」。新增 kind 却没登记痕迹档案会让用例失败，报告里也显式标出「没有痕迹档案」而不是留白。
  **核验**：档案覆盖用例（17 种 kind 逐一要求痕迹/验证/残留三栏齐全）、渲染用例（五列表格不被撑断、
  单元格竖线转义、未扫描与已扫描分开表述）、端到端用例（在桩通道上真部署 cron 与授权公钥、真撤销，
  矩阵把有验证命令的那条写成「已验证清除」、抽掉验证命令的那条写成「无法复核」，并核对桩 crontab 里
  信使行确实消失；dry-run 里不出现「已验证清除」）。
- **界面视觉验证与平台自检进入发版流水线（CI 产物 + 必过项）**：界面改动过去只靠人看图——
  「构建通过」与「点开是白屏」之间没有任何一层自动化能区分（路由参数少了、客户端组件拿不到 props、
  mock 数据形状对不上，`next build` 全都照过）。现在发版流水线自己会看：
  - 新增 `ui-visual` 作业：构建 **mock 静态导出**（无后端、无靶机、不发一个包），起本地静态服务，
    用真 Chromium 逐页打开**导出的每一个页面**，记下未捕获异常与 `console.error`、正文长度，
    并给每个页面留一张截图；产物是 `ui-visual-<tag>`（截图 + 页面台账表格），**有问题的页面让发版失败**
    （`release` 作业依赖它）。判据三条：脚本报错、正文短到没有可读内容、渲染出 Next 的错误块
    （这种页面正文很长，只按字数判会被放过去）。外壳之外的页面（`/404/`）没有 `<main>`，
    退到量整页并在表格里标出来——那是测量口径的问题，不该被登记成「需要豁免的空页面」。
  - `docker` 作业里在**推镜像之前**对刚构建出的那个镜像跑一遍平台自身安全回归（`tools/e2e/selfcheck.sh`，
    只读探测），报告作为 `selfcheck-<arch>-<tag>` 上传；自检不过的镜像不推。
    两道检查的产物都在 `if: always()` 下上传——失败时那份截图与报告正是要看的东西。
  - 巡检脚本钉住 Playwright 版本，避免上游换版把发版卡住。
  **核验**（本机 mock 构建 + 真 Chromium）：42 个页面全部渲染、0 个脚本报错、42 张截图，退出码 0；
  反向引信用一份人造导出跑同一条命令（一页抛异常、一页正文 3 字），两条判据各自命中、退出码 1。
  这一层证明的是「页面能渲染、控制台不报错」，不证明业务数据正确：真数据与真交互的界面核验仍是
  `tools/e2e/verify-*.js` 那一套（要实例与靶机），人看图这一步不因此免除。

- **子域名枚举（深度利用 → 子域名枚举）**：根域名的资产面通常比授权清单上写的几个 IP 大得多，而手工
  列子域名要人拿字典、跑解析、再把这些名字搬回端口探测——搬运这一步最容易漏。现在一条任务做完这三件事：
  **字典爆破 + 可选第三方公开接口 + A/AAAA/CNAME 解析**，确认存在的名字自动写成 `subdomain` 资产（并按
  记录类型各成一行，与资产模型的唯一键一致），A/AAAA 顺带登记 IP 资产，勾选后**解析出的 IP 直接进入端口探测**，
  拓扑图与资产台账当场就有东西，不需要手工搬运。
  三条判据决定这份结果能不能信：**泛解析检测**（先拿随机名字问一次，答得出来就把与基线一致的命中剔除并
  单独计数——不检测时一次爆破能造出几千条假子域名）；**未判定不等于不存在**（解析超时与 SERVFAIL 单独计数
  并留样本名字，绝不写成「这个子域名不存在」）；**预算**（字典 × 根域名很容易上十万，到点就停并写明停在哪一段，
  不悄悄截断）。IPv6 全程保留：`ParseTargets` 只认 IPv4，所以送去探测时直接构造目标而不是回文本解析，
  否则一个 AAAA 记录就会让整批 IP 探测不到，报告于是把「没探」写成「没有开放端口」。
  **公开接口默认关闭**：查 crt.sh 会把**客户的根域名发给第三方**，这条外发授权清单管不住，必须显式勾选，
  界面与报告都会写明发出去了什么；接口地址固定不可填（能填 URL 的枚举接口就是 SSRF 跳板），跨主机重定向一律拒绝。
  范围闸问两次：根域名不在授权清单里整单拒绝（一次查询都不发）；解析出的 IP 不在授权范围内时**只跳过端口探测、
  保留名字**，并把原因写进任务日志与摘要——探测会真发包，跳过它永远是更安全的那一边。
  结果两处都记：任务台账（哪来的、什么记录、有没有进资产）与共享资产图；一键导出报告 Markdown。
  **核验**（2026-11-06，本机一次性实例 + 一次性库 + 本机 hosts 与本机监听，全程不出网、不打任何真实客户域名）：
  真链路跑通——4 条命中（含一条 AAAA-only 的 v6 名字）、6 行资产（A/CNAME/AAAA 各自成行）、
  2 个 IP 探测、1 个开放端口与 1 个 Web 服务写回 IP 资产；范围外的根域名建任务即 400 并点名授权清单；
  报告 Markdown 五段齐全。泛解析与「未判定」另用**本机起的真 DNS 服务器**（`miekg/dns`，只监听回环）验证：
  只有 A 泛解析时留下与基线不一致的 AAAA 真记录、剔除 2 条；A 与 AAAA 都泛解析时一条发现都不留。
  crt.sh 用线上抓到的真实响应形态做了固定样本用例（字段名与 `name_value` 多行写法只有真数据能证明），
  实网另跑两次：一次超时、一次 502，两种失败都只记「公开接口失败 1 次，那部分覆盖面缺失」，其余来源照跑。
  已知边界：泛解析检测走的是本机配置的解析器，缓存型解析器与权威 NS 的答复可能不同；要精确到权威 NS
  需要可配置 DNS 服务器，这一版没做。
- **终端防护识别与补丁基线（内网信息收集）**：横向之前最该先回答的两个问题是「这台机器上跑着什么
  杀软/EDR」与「高信号通告的补丁在不在」。信息收集脚本库新增三条只读脚本：Windows「终端防护进程与服务」
  （`tasklist` + `sc query`）、Linux「终端防护进程」（`ps`）、Windows「补丁（PowerShell）」（`Get-HotFix`）；
  原有 `systeminfo` 与 `wmic qfe` 的输出也改走补丁基线解析。识别按**进程名/服务名精确匹配**一张人工整理的
  签名表（Defender / Defender for Endpoint / 火绒 / 360 / 天擎 / CrowdStrike / SentinelOne 等约 20 家），
  每条命中带着依据的原始行；**认不出的可疑名字进「待人工确认」一栏，不猜产品名**。命中写成发现台账里的
  `endpoint_security` 条目（严重度 low——这是环境事实，不是缺陷），重跑按稳定键更新不堆积；
  补丁基线只放四条高信号通告（MS17-010 / BlueKeep / Zerlogon / PrintNightmare），每条列的是**该通告在
  各版本上出现过的 KB 号集合**而不是「哪个系统该装哪个 KB」——累计更新会取代早期编号，打满补丁的机器
  也可能一个基线号都不出现，所以「未命中」的结论是**待确认**（medium），不是「存在漏洞」。
  三种情况刻意不下结论：读不到进程/服务列表（命令失败、权限不足、只有表头）不等于没有防护；
  补丁列表不完整不做缺失判断；只有未登记名字不进台账。**平台不提供任何规避终端防护的做法**——
  报告模板对这两类条目的修复建议分别是「验证监控覆盖」与「先按 WSUS/SCCM/DISM 核实再装补丁」。
  识别结果同时作为决策输入：会话里已识别的防护会随后续 `intranet_exec` 命令结果一起交回给 agent，
  不必先猜再去查。
- **弱口令检测补齐 8 个协议、砍掉 4 个验不了的**：此前登记为「暂不支持」的 12 项里，
  8 项实现了适配器并进了真机验证：MSSQL（TDS PreLogin / Login7 + LOGINACK 确认，口令按
  [MS-TDS] 混淆；TLS/SSPI 未实现）、SMB（SMB2 NEGOTIATE + SESSION_SETUP 的 NTLMSSP 三消息，
  **NTLMv2 应答由本模块真算**：MD4 → HMAC-MD5 + TargetInfo）、RouterOS（API 句子协议）、
  **SVN（真 CRAM-MD5）**、**SNMP（v1/v2c community，走 UDP）**、Jenkins（crumb → 表单 →
  `whoAmI` 三跳）、JBoss/WildFly 管理台（`/management` 的 HTTP Digest）、RDP（X.224 +
  Negotiation，只判安全层）。判定口径不变：只有服务端亲口「接受」才算命中；`community` 错时
  SNMP 按 RFC 3412 静默丢弃，结论是 inconclusive 并写明「静默丢弃，已与端口不通区分」——
  **不写成 deny**。传输层为此加了 UDP 支持与 UDP 版证据渲染（标签 `(UDP)`、复现命令改用
  `SOCK_DGRAM` + `sendto`，照 TCP 版写 `create_connection` 的复现命令必然连不上）。
  其余 4 项（Oracle / WebLogic 控制台 / WinRM / CobaltStrike）没有可复现的真服务：
  Oracle 与 WebLogic 的镜像要 Oracle 账号（WebLogic 约 12GB）、WinRM 要 Windows 靶机、
  CS 是商业私协议，只有进程内桩能跑。**这 4 条连同协议名、适配器、桩、字典条目一起删除**，
  协议目录从 35 个降到 31 个——只靠桩的「支持」不算支持，留着选项反而会让一次 inconclusive
  被读成「环境不通」。当初的原型代码可查 `8de3869` 之前的提交。
  **真机验证（8 条双路径 + 1 条如实 inconclusive）**：MSSQL（SQL Server 2022 Linux）、
  SMB（Samba 4.24）、Jenkins（LTS）、JBoss（WildFly 25）、RouterOS（7.16.2 CHR）、SNMP、SVN
  都跑通了命中与拒绝两条路径；RDP（xrdp 0.10）落 `inconclusive`——xrdp 只允许 TLS，协商阶段
  就拒绝标准安全层，口令一个字节没发出去，写 deny 等于伪造结论。这批真机共修掉 7 个缺陷，
  其中 Jenkins 原先会**任何口令都判命中**（`whoAmI` 对匿名会话也回 `authenticated:true`），
  进程内桩一直是绿的。31 个协议里唯一没有真机用例的是 `smtp-ssl`（465），台账里记未验。
- **浏览器真实验证 XSS**：镜像里的 Chromium 原先只用于取证截图，现在用来判定 payload
  是否**真的执行**——逐条在无头浏览器里打开被测点，执行信号只认对话框弹出、写入标记变量、
  或页面脚本错误里带标记三种。**反射与执行分开记**：反射以服务端原始 HTML 判定（用渲染后的
  DOM 会把 `<textarea>` 里的标签转义掉，看起来像「没反射」）。执行不起来（浏览器缺失/超时）
  时结论落「待复核」，不当成「没执行」。误报因此可量化：反射但未执行的点不再算命中。
- **凭据跨主机复用落批次台账、可整体撤销**：操作员主动发起的「用这条凭据试那台主机」
  每次落一个批次：总数/有效/无效/跳过/错误五类计数，逐次尝试的地址、状态、耗时与证据，以及
  **本批新建的凭据 id**。撤销只删本批新建的凭据并标记撤销时间，重复撤销幂等，既有凭据与
  历史尝试记录都保留——「撤销」不等于「抹掉做过的事」。内网页凭据行多了「记录」入口。
- **内存马自动选型 + PHP 环境探测**：注入前先探目标容器/Servlet API/可用内存马类型，
  操作员不填 type 时按 filter→servlet→listener→valve 自动落定并写回台账，非 Tomcat 回退 agent；
  一个可用类型都探不到时明确报「拒绝盲选」而不是随便挑。PHP 壳落地后走加密通道探一次运行时
  （版本、`disable_functions`、`open_basedir`），据此判定执行/文件能力并给出可用性结论；探测
  失败只记 `probe_error`，不判投放失败。显式指定 type 的能力保留（自动是默认，不是唯一）。
- **按 JDK 版本选 JNDI/本地链路线**：按 `java.version` 给出四条路线与
  警告（6u211/7u201/8u191 起关远程类加载、16+ 转本地链并提示 `--add-opens`），并按路线稳定
  重排链预设、**不丢弃**任何预设。**无低版本 JDK 靶机，未做真机验证**，这一条不当作「已跑通」。
- **IPv6 目标支持**：目标解析接受裸 IPv6 与 `[IPv6]:port`，`host:port` 拨号形态正确
  （不会拼出 `[[::1]]:port`）；**一条坏目标不再拖垮整批**——原来一个 IPv6 地址会让整批端口探测
  静默不发生，现在只跳过它自己并写明原因；IPv6 CIDR 明确不支持但点名报错。
- **WAF/防护感知的自适应重试**：此前 POC 被拦截后要么把 15 种变形无条件全发（没有预算、
  不会止损，等于对着拦截设备刷请求），要么就此放弃。现在 baseline 恒为第一发，没被拦就当场停手；
  被拦下才按拦截形态决定其余变形的先后——限速/验证码类优先改请求头、厂商特征类优先编码类、
  路径/参数规则类优先路径类，组内保持确定顺序，可复现、不随机。尝试预算显式（默认 8 发、硬上限 64，
  参数填多大都不会无限），命中即停、预算耗尽、连续被拦、连续出错四种停止原因逐发记录；详情页能看到
  基线是否被拦、拦截形态、第几发、停止原因与最终结论——同一条 POC 在有/无 WAF 目标上的差异由此
  成为可核对的数字。绕过结论本身**不**当作「漏洞成立」：verdict 新增 waf_bypass 复核清单
  （拦截页/验证码页假命中、对照重放、WAF 静默改写、保留证据），一律强制人工复核。
  核验：三形态夹具（无 WAF 放行 / 模拟 WAF 全拦 / 仅 baseline 拦）8 例测试，预算封顶与参数
  clamp 各有断言。

### 变更

- **弱口令字典扩充 + 协议定向的条目顺序**：内置字典补上各协议最常见的出厂弱口令（MSSQL 的
  `sa`、JBoss/Jenkins 控制台、svnserve、RouterOS）与纯口令条目（`public`/`private`/`community`，
  SNMP 的凭据就是 community）。更要紧的是顺序：SNMP 只有口令字段有意义，按原顺序要空转四十多条
  （每条静默丢弃、等满应答窗口）才轮到 `public`，预算吃紧时最先被牺牲的正是本该先试的那几条。
  现在按协议做稳定分区把这几个提到最前，**只重排不增删**——少一条就等于报告里声称测过一组
  其实没测的口令。
- **内置字典改为分档维护并带内容版本**：拆成「通用（core）」与「厂商/设备（vendor）」两档，
  尝试顺序固定为 core 全量 → vendor 全量（与 1.6.0 的实际顺序一致，分档不改变先试出什么）；
  版本号 `2026.11` 随内容变动，`GET /api/credscan/protocols` 返回 `builtin_dict`（版本、各档条数、
  顺序说明），界面在选择器下方写明「内置字典 2026.11 · 共 N 组（通用 x / 厂商 y）」。维护口径
  （加条目的门槛、复核节奏、改完怎么验）落在 `docs/开发手册.md` 附录A——此前只有一句
  「内置精简档」，没人说得清下一次该加什么、加到哪一档。
- 数据库自动迁移新增 `subdomain_tasks` / `subdomain_results` 两张表（启动时 `IF NOT EXISTS` 建好，无需手工步骤）；
  新增接口 `POST/GET /api/subdomain/tasks`、`GET /api/subdomain/tasks/{id}`、`.../results`、`.../report`、
  `POST .../{id}/cancel`、`POST .../batch-delete`、`GET /api/subdomain/options`。
- 数据库自动迁移给 `waf_bypass_results` 加 `attempt` / `stop_reason` / `block_feature` / `final_verdict` /
  `baseline_blocked` 五列（启动时 `ADD COLUMN IF NOT EXISTS`，无需手工步骤），逐发留痕 D3 的自适应重试。
- **一次漏扫的 POC 阶段不再是一次 nuclei 调用**：任务日志里会逐片报「分片 n/m 完成」，`summary` 多了
  `shards` 计数，列表上「分片 x/n」是这一轮的覆盖面。整轮耗时里多出每片一次 nuclei 启动的成本
  （按 D4 基线折算，一次全量扫描的 25 段约多 5–8 秒），换来的是中断后只补剩下的。
- 数据库自动迁移新增 `scan_tasks.plan` / `scan_tasks.resume_requested` 两列与 `scan_task_shards` 表
  （启动时 `IF NOT EXISTS` 建好，无需手工步骤）；`POST /api/scans/{id}/resume` 为续扫入口。
- 「重跑」的语义收紧了一处：重排前先锁住任务行确认可重排，并把上一轮的计划与分片进度一并清空——
  以前它会先删产出再判状态，正在跑的执行器可能往已被清空的任务里写。
- **走隧道/代理的任务默认并发下调**：单次运行 25/50 → 4/40，端口探测 200 → 16。这一改动会让「经隧道的
  全量扫描」明显变慢，换来的是覆盖面建立在一个没被自己挤死的通道上；不要这一层就去「系统 → 设置 →
  隧道并发预算」关掉开关（或在任务里把并发填得更低，预算只收敛、不放大）。
- 经隧道任务的认领改为「按 id 认领 + 跳过忙不过来的隧道」：队首那条通道满了不等于整条队列停摆，
  后面的直连任务照常开工。原来「抢到就跑」的认领口径已删除，两条队列共用一套规则。
- `JINGWEI_WEBCRACK_PYTHON` 不再按空白切分：以前路径里带空格会被直接拒（「请改用引号安全的路径」），
  现在走与命令行切分同一套规则，`"/opt/my tools/python3" -E -s` 这类写法能用，参数列表照原样传给 exec。

### 修复

- **PowerShell 会话不再「假成功」地投递 cmd.exe 脚本**：上传/下载/权限维持/落地物这三组
  脚本仍是 cmd.exe 语法（`if exist` / `certutil` / `schtasks` / `reg` / `sc`）。塞进 PowerShell
  包装后目标只会解析失败，而进程内靶机会因为「包装标记对上了」而判成功——两种结果都比点名拒绝糟。
  现在投递前先判定：命中强 cmd-only 构造就明确报失败并写清原因（同时进服务端日志，因为下游会把
  结论改写成「无法读取文件大小」这类无从复核的文案），Windows 维持模块在 PowerShell 会话下不生成、
  不投递、不落库。守卫只列强 cmd-only 构造，PowerShell 原生命令与运算符输入照常可用（有两条反向
  用例防止把终端写废）。**未做 Windows 真机验证**，脚本移植另行排期。
- **`JW_PLAYWRIGHT_MODULE` 补进部署配置**：浏览器验证 XSS 会读它，但 `.env.example` 与两份
  compose 都没登记——发版前的环境变量审计当场抓住（「代码读了但部署配不上」的同型缺陷）。三处已补，
  默认留空即用镜像内已装好的 playwright。
- **补完客户授权清单不必再等 30 秒**：授权清单在读侧缓存 30 秒，而**「一条授权都没有」这个结果也一起被缓存**。
  弱口令检测在发出任何认证包之前会自己再问一遍范围，问的就是那份缓存——服务刚起来时清单是空的，操作员补上
  第一条授权之后的半分钟内，执行器仍按「没有授权就按老语义放行」对着范围外主机发包；认证包发出去收不回，
  账号可能直接被锁成锁定状态。现在创建口与执行口都现场读清单（低频的准入检查不值得为缓存冒误放的险），
  授权的建/删还会当场让进程级缓存作废——agent 工具与资产禁令那几路共用它，同样不该等 30 秒才看见改动。
  **这条是统一测试自己撞出来的**：回归用例在四种口径里只有一种失败（单跑、整包跑都全绿），
  失败那次的 5 秒耗时就是它真的在连目标；用例里现在先预热缓存再补授权，把这条路钉死，
  并把测试目标换成 TEST-NET 地址——断言失效不该顺手变成一次越界攻击。
- 测试库的隔离补上另一半（开发者向）：`server` 包里经 `NewManager()` 建服务的用例此前从环境变量自己解析
  DSN，落在与 `db`/`agent` 共享的表上，还夹着几条无条件的 `DELETE FROM authorizations`；现在整个包的
  两条构造路径都钉在同一个 schema 上，`db` 的授权夹具也各占一个 schema。DSN 改写支持重写已有的
  `search_path`（原来二次改写直接报错），并行/串行 × URI/keyword 四种口径下 `server` 包全绿。
- **隐式 TLS 的四个适配器没有把通道状态写进结果（smtp-ssl / pop3-ssl / imap-ssl / ldaps）**：
  结果里 `tls` 恒为 false，于是证据说明写着「以上字节是明文」，复现命令也给成裸 socket——
  照那条命令连 465/995/993/636 是连不上的，报告读者会把它当成「目标没开 TLS」。这四条
  此前只有进程内桩，桩不检查这个字段；补上 `smtp-ssl` 的真机用例（aiosmtpd 隐式 TLS）当场
  撞出来。现在 `Try` 在握手成功后写 `res.TLS = a.tls`。
- **补上 `smtp-ssl` 的真机用例**（`tools/e2e/credscan-lab/smtps-lab.sh` + `smtps-lab.py`）：
  31 个协议里唯一没有 lab 用例的一个。服务端是 aiosmtpd 的隐式 TLS（自带 AUTH PLAIN），
  命中与拒绝两条路径都跑通（`235` / `535 5.7.8`），并断言 `tls=true`——只验 outcome 不验通道，
  上面那条缺陷就会被漏过去。起服务与写清单一条命令，`up` / `test` / `down` 三段。
- **失败落地的落地物有了人工处置路径**：会话已死、目标不可达、撤销命令发不出去时，
  台账此前只剩「一直挂着 active」一个选择，撤离报告于是永远报「未撤销」。现在可以记录
  「人工确认已清理」：`POST /api/intranet/artifacts/{id}/manual-revoke`，强制写清在目标上做了
  什么（至少 8 字），状态置 revoked、原部署证据保留，另在 `metadata.manual_revoke` 落
  by/at/note。**撤离报告把它单列在 `manual_revoked` 一节，不计入「平台已验证清除」的条数**，
  summary 与界面都写明「未经平台验证」——把人的一句话写成平台结论，比不写更糟。
- **目标策略拒绝的分布可以一眼看完**：`GET /api/intercept/guard/denials` 增加
  `causes`，按成因给出总数、影响任务数、近 24h 次数与一句处置建议，并区分「可重试（读库抖动）」
  与「策略拒绝（重试不会放行）」。此前只有 per-(task, category)，回答不了「要不要给这一类加
  短暂重试」——那需要真实任务量跑一段时间才看得准，数据侧的准备这一版先做完。
- **CHANGELOG 与 README 的版本一致性有了自动校验**：新增 `tools/docaudit`，解析
  `## [x.y.z] - 日期` 与 README 的标题版本、版本历史、下载命令/镜像标签/ldflags 里七类
  硬编码，检查版本存在性、日期一致、顺序递减、条目非空、硬编码与标题同版本、以及「未发布」
  标记与 README 的发布状态是否自洽。`go test ./...` 会跑仓库真实文件——发版时漏改一半会在
  测试里红，而不是等用户拉到 tag 发现文档对不上。

### 验证

- 全量测试四口径（并行/串行 × URI/keyword DSN，`tools/four-test.sh`，含「按提交检出编译」的
  HEAD 自洽检查）**全绿**；`gofmt` / `go vet` / `npx tsc --noEmit` / `tools/docaudit` 干净。
- 弱口令检测真机验证台：**31 个协议全部有真实服务端用例**——一档 14 协议的双路径基线（1.5.0 台账）之外，
  本批补验 MSSQL（SQL Server 2022 Linux）、SMB（Samba 4.24）、Jenkins（LTS）、JBoss（WildFly 25）、
  RouterOS（7.16.2 CHR）、SVN（真 svnserve，CRAM-MD5）、SNMP（真 snmpd，UDP 静默丢弃如实落不可判定）、
  smtp-ssl（aiosmtpd 隐式 TLS，断言 `tls=true`）；RDP（xrdp 0.10）如实落不可判定（协商阶段即拒标准
  安全层，口令未发出）。Oracle / WebLogic / WinRM / CobaltStrike 因拿不到可复现真服务整条删除，
  「只靠进程内桩的支持」不算支持。
- 扫描：性能基线在隔离容器重建 18 格 × 3 采样（带环境指纹，不符拒比）；断点续扫实测 3 轮超时/打断
  跑完 12 片、只补剩下；经隧道并发预算实网 SOCKS5 核验（nuclei 收敛到 4/40，排队任务释放后认领）。
- XSS 浏览器执行验证：镜像内真 Chromium 三形态 e2e（原样回显执行 / HTML 转义不判反射 / textarea
  仅反射），执行不起来落「待复核」而不是「没执行」。
- WAF 自适应重试：三形态夹具（无 WAF 放行 / 全拦 / 仅基线被拦）8 例，预算封顶与参数 clamp 各有断言；
  绕过结论强制人工复核。
- 内网与维持：终端防护识别与补丁基线（scanner 10 例 + server 6 例 + 报告模板分支）；凭据复用批次台账
  真 PG 用例（撤销只删本批新建、重放幂等）；密钥轮换补救在隔离实例全链演练；痕迹矩阵端到端真部署真撤销。
- 子域名枚举：本机一次性实例 + 本机 hosts/监听（不出网、不打真实客户域名）；泛解析与未判定用本机真 DNS
  （仅回环）验证；crt.sh 用线上响应形态固定样本，实网失败只记「覆盖面缺失」。
- 界面：mock 演示站逐页巡检 0 脚本错误，且已钉为发版流水线必过项（`ui-visual`）；平台自身安全回归
  （`tools/e2e/selfcheck.sh`）按发版流程执行，报告归档。

### 升级

- 数据库自动迁移新增表 `subdomain_tasks` / `subdomain_results` / `scan_task_shards` /
  `intranet_credential_reuses` / `intranet_credential_reuse_attempts`，并给 `scan_tasks`
  （`plan` / `resume_requested`）、`scan_task_shards`（`chunk` / `target`）、`waf_bypass_results`
  （`attempt` / `stop_reason` / `block_feature` / `final_verdict` / `baseline_blocked`）、`webshells`
  （`php_env`）、`java_memshells`（`java_version`）加列；全部 `IF NOT EXISTS` 幂等，**无破坏性变更，
  可原地升级**。
- **走隧道/代理的任务默认并发下调**（单次运行 25/50 → 4/40、端口探测 200 → 16），超预算的任务排队
  而不是失败——「经隧道的全量扫描变慢」是预期行为，不要这层去「系统 → 设置 → 隧道并发预算」关闭。
- 部署侧补登 `JW_PLAYWRIGHT_MODULE` 等运行变量到两份 compose 与 `.env.example`；旧部署请对齐新 compose，
  否则浏览器验证 XSS 会因找不到模块落「待复核」。
- 内置弱口令字典拆 core/vendor 两档（内容版本 `2026.11`）并按协议重排条目顺序；被删的 4 个协议在目录里
  报「暂不支持（附原因）」，历史结果行原样保留。

## [1.5.0] - 2026-11-05（弱口令检测 · 客户授权清单 · 客户交付版报告）

本版是功能大版本：新增「深度利用 → 弱口令检测」（21 个协议、六态结论、原始报文证据、内部/对外两份报告），
把「客户授权清单」做成 guard 的一等输入，新增客户交付版报告与两次扫描的增量视图，补齐内网信息收集脚本库、
撤离后台账外残留扫描与运维事件通知。1.4.3 那一批清账项（隧道真机修复、PowerShell 会话、目标策略计数）
因一直未单独发版，一并计入本版。

### 新增

- **弱口令检测（深度利用 → 弱口令检测）**：只测出并记下「某资产的某协议存在某组可用凭据」这条事实，
  **不自动登录、不复用、不触发任何动作**。端口按三级优先决定（输入带端口 → 端口探测/指纹判过的
  `host:port` → 协议默认端口表），且**默认端口表只回答「去测哪个端口」，绝不回答「那个端口是什么协议」**：
  按默认表挑出来的端口必须先握手确认，认不出来就一条字典都不发。结论分六态
  `命中 / 明确拒绝 / 连不上 / 账号锁定 / 不可判定 / 不支持`——「没实现＝没测过」，落「不支持」而不是「拒绝」。
  运行边界为报告可信度服务：并发、限速、墙钟预算、同端点连续传输层失败即放弃、观察到锁定提示立刻停手；
  **每种收尾都逐行留记录**，少一行等于在报告里宣称「这个端口测过了」。命中与拒绝都带原始请求/响应字节。
  任务落 `cred_tasks` / `cred_results`，结果分批写库、写失败回缓冲重试，最终失败即判任务失败；
  重启后中断任务标记失败，不留永假的「运行中」。页面支持任务创建/进度/日志/六态筛选/原始报文弹窗与
  内部版、对外版报告导出；命中自动落三条事实（资产服务行、`weak-credential` 发现、凭据库 `untested` 记录）。
  LLM 侧提供 `credscan_start` / `credscan_status`，没有「自动复用」工具。**防锁定**：同一账号连续 5 次被明确
  拒绝即停试该账号（余下记「不可判定」并写明原因），其他账号照常——刻意不把「主动停手」写成「账号锁定」。
- **一档 21 个协议**：Redis（含未开认证）、PostgreSQL（scram-sha-256 / md5 / trust）、MySQL
  （caching_sha2 快通道与完整认证、native、认证切换）、MongoDB（scram-sha-256 / scram-sha-1）、SSH、Socks5
  （无认证与 username 子协商）、FTP、Telnet、Web Basic、WebDAV、Tomcat 管理台、Elasticsearch、Memcached、
  Zookeeper、POP3 / IMAP / SMTP（各带隐式 TLS 变体）、LDAP / LDAPS、VNC。HTTP 家族带凭据成功后**再做一次
  无凭据对照**（资源本来不设防时只记拒绝）；403 记不可判定。全部为手写协议实现（不分包驱动：驱动给不了逐字节
  证据，也分不开「明确拒绝 / 传输失败 / 没测出来」）。内置字典 25 组、第一条是空凭据（无认证服务只有它能命中）；
  可导入「用户:口令」字典档（上限 5000 组），任务日志与报告都记档名。
- **目标解析支持显式端口**：`ip:port`、`domain:port` 与带端口 URL 均可解析，端口写错明确报错而不退化成猜主机名。
- **两次扫描的增量视图**：漏扫详情「对比」任一已完成扫描，按「模板 + 命中地址 + 主机」对齐，列出新增/消失/
  等级变化；消失项区分「已修复（本轮该主机仍可达但未复现）」与「目标不可达（不能算已修复）」。
- **复测结论进入交付物**：复测完成把「修复验证」追加到漏洞报告（每轮一段），判「仍可复现」时若旧状态是
  已修复/已处理则自动重开为已确认。
- **对外交付版导出与客户交付版报告**：发现导出新增 `audience=external`（只保留已确认/已修复/已处理/风险接受，
  排除条数回显）；新增 `format=client-md` 客户交付版——中英双语标签、授权与范围声明、按受影响资产分组的明细
  与修复建议汇总、CVSS v3.1、原始报文附录，构造函数自身再过滤一次未确认项。
- **目录枚举与 JS/URL 提取**：全量漏扫对前 5 个 Web 服务做一轮有预算的目录枚举（软 404 基线、状态码过滤、
  同长同码去重且结果确定、扩展名组合，每条带请求与响应字节）；应用层发现提取页面与 JS 中的 URL/接口，
  数字/UUID/模板插值归一后去重，全量模式跟进一层页面。
- **客户授权清单一等公民**：IP/CIDR/域名与排除项、起止日期、启用开关。存在任何有效授权时，目标必须落在
  授权内且不命中排除项，拒绝原因点名有效授权与到期时间；无有效授权时保持历史行为；清单读取失败按拒绝。
  **本版起这道闸也管界面直接建的漏扫与弱口令任务**（创建即拒、执行器再查一次）。
- **目标策略拒绝按任务与成因计数**：`guard_denials` + `GET /api/intercept/guard/denials`，拦截页展示近 7 天
  分组统计；六类成因分开，warn 模式同样计数。
- **内网信息收集脚本库**：15 条只读脚本（Linux 8 / Windows 7），stdout 与结构化提取结果一起落库，
  会话行「信息收集」一键执行，按会话 OS 过滤。
- **撤离后台账外残留扫描**：关闭会话前检查计划任务、systemd、authorized_keys 与近期落地文件，
  用落地物路径与精卫标记做排除词，其余按类别列出并提示「可能是原有配置，也可能是残留」；跳过必写原因。
- **运维事件接入通知**：落地物到期前 24 小时提醒（幂等）、复测结论、撤离残留各一条系统事件；
  系统事件不参与漏洞过滤条件，启用的渠道一律接收。
- **SSH 承载会话认得 PowerShell**：按 sh / cmd / PowerShell 依次探测并把解释器记进会话台账；
  配套 PowerShell 命令包装、环境探测与信息收集脚本；nologin/ForceCommand/连接早断/无回显四类各有指名原因，
  凭据仍记有效但会话关闭。**已知限制**：上传/下载与维持脚本仍是 cmd 形态，PowerShell 会话上会明确失败。

### 变更

- **镜像里的 `@playwright/*` 不再装 `@latest`**：由三个构建参数钉住（`PLAYWRIGHT_MCP_VERSION` /
  `PLAYWRIGHT_CLI_VERSION` / `PLAYWRIGHT_VERSION`），同一提交重建得到同一套浏览器工具。
- **跨源访问默认关闭**：管理 API 不再对任意来源回 `Access-Control-Allow-Origin: *`；仅本机 `next dev`
  联调需要时设 `JINGWEI_DEV_CORS=1`（只对回环来源放行并允许带凭据），生产不要开。
- **确定性任务纳入目标策略**：漏扫与弱口令任务在创建与执行两处都受资产禁令与客户授权清单约束
  （此前只对 agent 工具与内网执行生效）。部署方若配置了授权清单，界面建任务同样会被拦。

### 修复

- **隧道自动选型**：chisel 的 `--fingerprint auto` 在 1.13.0 不合法、客户端无限重试——改为默认不传，
  需要时配 `JINGWEI_PIVOT_CHISEL_FINGERPRINT`；`ssh -D` / `ssh -L` 方向反了（目的地由控制端发起，穿不到只有目标
  可达的段），改判为 `ssh -R` 并把 `listen_side` 改为 pivot；chisel 与 ssh 共用 `JINGWEI_PIVOT_SERVER` 一个端口的问题
  拆出 `JINGWEI_PIVOT_SSH_PORT`；新增 `JINGWEI_PIVOT_SSH_USER`；port_forward 明确拒绝自动生成并指向 socat；
  `intranet_tunnel` 工具说明里监听侧与方向的错误一并改正。
- **「目标回显不是精卫载荷」不再被说成密钥问题**：先判断回显是否可能是协议报文，不是就直说并指向
  `webshell_register` 的正确用法；真信封解不开时仍报协议错误——两种成因不共用一句话。
- **镜像构建可在无代理网络下完成**：新增 `NPM_REGISTRY` 构建参数（留空行为不变）。
- **统一测试暴露的 14 条缺陷**：F3/F4 接口从未注册路由、提交漏文件（两次）、`LIMIT` 占位符漏参、数组列
  读不回 `[]string`、测试进程泄漏投递循环、`TMPDIR` 写爆 tmpfs、php 测试端口抢占、过期夹具、扫描超时文案
  谎报「保留 0 条」、SSH 公钥采集把「没有公钥」记成失败、客户报告兜底文案与空报文块、确定性任务绕开
  guard、SPA 登录页候选判定偏宽、CORS 通配。

### 验证

- `go test ./...` **并行/串行 × URI/keyword DSN 四种口径全绿**（`tools/four-test.sh`，含先按提交检出编译）。
- 弱口令检测真机验证台 **27 条用例 / 21 个协议**，每个走命中与拒绝两条路径；另有「8 个适配器按在 HTTP 端口上
  无一确认成功」「空凭据不判命中」两条守卫。真机逼出 12 条线上缺陷并逐条修掉。
- 目录枚举 / JS-URL 提取在真实 PHP 站与纯前端站各跑一轮基线（候选 452 → 有效 10 / 1）。
- 浏览器端到端（发版工件）：弱口令检测全流程、客户授权清单增删、客户交付版导出、信息收集脚本执行、
  扫描对比、对外导出，全部无 JS 错误；mock 演示站 42 页逐页巡检 0 脚本错误。
- 平台自身安全回归（`tools/e2e/selfcheck.sh`）：20 项全 PASS，报告归档在 `docs/reports/`。

### 升级

- 数据库结构新增 `cred_tasks` / `cred_results` / `cred_dicts` / `intranet_script_runs` / `authorizations`
  与若干列，启动时自动创建，**无破坏性变更**，可原地升级。
- 若在部署里配置了客户授权清单，升级后界面建的扫描与弱口令任务也会被它约束；不需要该能力时保持清单为空即维持
  历史行为。
- 新增可选开关 `JINGWEI_DEV_CORS`（默认关，仅本机开发用），已进两份 compose 与 `.env.example`。

## [1.4.2] - 2026-11-04（部署侧修复：环境变量注入面与端口覆盖）

### 新增

- **部署期可注入的运行时开关补齐**：`JINGWEI_PIVOT_SERVER`（内网隧道的控制端地址）、
  `JINGWEI_GUARD_ENFORCEMENT`、`JINGWEI_WEBSHELL_TTL_HOURS` / `JINGWEI_MEMSHELL_TTL_HOURS`、
  `JINGWEI_LLM_STREAM`、`JINGWEI_BTW_MAX_OUTPUT_TOKENS`、`JINGWEI_WEBCRACK_BRIDGE` /
  `JINGWEI_WEBCRACK_PYTHON`、`JINGWEI_CONFIG` / `JINGWEI_SKILL_DIR` 现在都能从 `.env` 进容器。
  此前 compose 是白名单式注入，这些变量代码在读、部署却配不上——其中
  `JINGWEI_PIVOT_SERVER` 缺失会让 chisel / `ssh -D` / `ssh -L` 的隧道自动选型在真实实例上整体不可用
  （`plan` 只会返回「未配置」），而它连 `.env.example` 都没进过。
- **`tools/envaudit` 审计测试**：源码（非测试文件）里读的每一个环境变量，必须在两份 compose 与
  `.env.example` 里都有落点，或在豁免表里写明理由；漏掉任何一个就测试失败。这道锁是为了让
  「配置了也没用」这类缺陷不再复发。

### 修复

- 根目录 `docker-compose.yml` 的监听端口此前写死为 `9790/9791`，DEPLOY §10.3 让操作员改
  `JINGWEI_WEB_PORT` / `JINGWEI_PROXY_PORT` 其实不起作用；现在与 `deploy/docker-compose.yml` 一致。
- 根 compose 支持 `JINGWEI_PG_DSN` 覆盖（口令含需转义字符或数据库不在本 compose 里时的逃生口），
  与 deploy compose 对齐。

### 文档

- DEPLOY §4 补充控制端地址与运行时开关的语义和默认值；§10.2 补充「拉取镜像失败往往是 dockerd 的
  代理进程没在监听」的判读方法，并说明它只影响拉取、不影响本地构建与运行。

## [1.4.1] - 2026-11-04（安全加固：cookie 同站门、策略失败关闭、工作区固定根）

本版没有新功能，是 1.4.0 之后的一批安全与健壮性修复。功能面与 1.4.0 完全一致，可直接原地升级。

### 安全

- **会话 cookie 只允许同站的变更请求**：`requireAuth` 之前对所有写操作只看「有没有有效会话」，
  不区分这个 cookie 是不是被别的站点借来发的——本地部署时 `127.0.0.1:9790` 上没有 CSRF 防护，
  任意恶意网页都能让浏览器替操作员改配置、删数据、投放载荷。现在带会话 cookie 的
  `POST`/`PUT`/`PATCH`/`DELETE` 必须先过同站判定：优先看 `Sec-Fetch-Site`（`same-origin`/`same-site` 放行，
  `cross-site` 直接拒），头缺失时才比 `Origin` 的 scheme + host + 有效端口（含 http↔80、https↔443 的
  默认端口等价）；**两个头都没有就拒绝**，不做「看起来无害就放过」。显式带 `Authorization` 的请求
  不属于浏览器的附带凭据，保持豁免，CLI 与脚本不受影响。
- **目标范围与资产禁令改为失败关闭**：`guardTargetPolicy` 原先在数据库读失败时打一行日志然后**放行**
  （理由是「瞬时抖动不该让所有工具调用失败」），代价是抖动期间平台资产禁令和任务授权范围同时消失，
  agent 可以打到范围外的主机而只留下一条日志。现在读全局资产禁令、任务禁令、任务测试范围、
  公司资产展开任一失败，都返回 `ScopeOut` 并给出中文原因（「无法读取任务授权范围，请稍后重试」）；
  策略数据源整个不可用（`pg == nil`）同样拒绝。**行为变化要预期**：数据库抖动现在会让工具调用直接失败，
  而不是悄悄放开范围——对红队工具这是正确的取向。
- **工作区文件操作固定到根目录内**：原来靠「先 `filepath.Clean` 拼绝对路径、再 `os.Stat` 检查前缀」
  挡越界，两个问题都在：软链本身合法但跟进去就出了根；检查和真正读写之间目录被换成软链（TOCTOU）
  也挡不住。现在七个接口（list / read / write / mkdir / delete / download / upload）统一改用
  `os.OpenRoot` 拿到的 `*os.Root` 做全部 I/O——约束由内核按目录 fd 强制，路径换了也不出这个根；
  `wsResolve` 额外逐级 `Lstat` 拒绝已存在的软链；`download` 从按路径二次解析的 `http.ServeFile`
  换成 `http.ServeContent`（直接喂 root 内打开的文件）。工作区没有重命名接口，无遗漏面。

### 修复

- **自定义 HTTP 工具的代理地址被重复拼协议头**：录制代理地址本身带 `http://` 时，代码又补一次前缀，
  拼出 `http://http://127.0.0.1:8788`，工具请求全部走不通。现在只在没有 scheme 时才补。
- **Skill 覆盖安装失败会把旧版一起丢掉**：`overwrite` 分支先 `os.RemoveAll(旧目录)` 再装新目录，
  新目录安装失败时旧版已经没了——用户既没有新版也回不去旧版。改成先把旧目录 `rename` 成
  `.backup-*`，装成功才清理备份；装失败就 `rename` 回来；连回滚也失败时**把备份目录路径报给用户**，
  而不是留一句「安装失败」。
- **演示数据模式下「发现」页崩溃**：mock 数据集没有实现 `/exploration/findings/systems` 与 `/ids`，
  页面按任务/系统分组时读到 `undefined.length` 直接抛运行时错误。现在补齐两个端点，并按后端的
  「主系统」选择口径归属（`service` > `endpoint` > `app` > `subdomain` > `ip` > `root_domain`，
  带 host:port 与路径后缀），分页参数非法时退回默认值。

### 验证

- 新增 4 个测试文件、9 个测试：`auth_csrf_test.go`（跨站 cookie 写被拒 / bearer 豁免）、
  `guard_policy_failclosed_test.go`（读失败与无库都返回 `ScopeOut`）、
  `workspace_root_test.go` 与 `workspace_test.go`（软链替换竞态、上传不跟软链、越界拒绝）、
  `skill_upload_test.go` 补覆盖安装失败保旧版、`customtool_test.go` 补代理地址不重复拼。
  全部通过；`gofmt` 与 `go vet ./server/...` 干净。
- 全量测试两种 DSN 写法各一轮：`go test ./...`（URI）与 `go test ./db/... ./server/... ./agent/...`
  （keyword/value）均无失败。
- mock 发现页做了视觉核对（不只是「不报错」）：起 `NEXT_PUBLIC_MOCK=1` 的站点，四个页签逐个点开并
  展开任务分组，无脚本报错、无错误浮层，分组正常显示 3 个任务 / 9 个系统与各级严重度计数。
- 确认 CSRF 门不会挡现有前端：全站没有 `<form method=post>`，也没有 `sendBeacon`，写操作一律走
  同源 `fetch`（浏览器必带 `Origin`）。CORS 侧仍是「只有 loopback 同源才允许带凭据」，
  `Access-Control-Allow-Origin: *` 不构成跨源读取敏感数据的路径。

### 升级

- 原地升级即可：`docker compose pull && docker compose up -d`。数据库结构无变更，
  不需要重新登录，也不需要重投 webshell。
- 若你的部署依赖「用 cookie 但从别的源发写请求」（例如自己写的浏览器插件跨源调用），
  这类调用在本版会被 `403 跨站 cookie 请求不允许执行变更操作` 拒绝；改用显式 `Authorization` 即可。
- 若数据库不稳定，现在会看到工具调用被拒绝并提示「请稍后重试」，这是设计行为，不是回归。

## [1.4.0] - 2026-11-03（WebShell 与内网能力强化）

### 新增

- **加密 v2 WebShell 协议**：握手派生会话密钥（密钥不出现在流量中）、AEAD 加密、时间戳 + nonce
  防重放、随机请求载体头、失败静默；支持 PHP / JSP / ASPX 与 Windows `cmd`/`powershell` 壳。
- **载荷多态与自检**：同一密钥可生成不同外观载荷（填充、注释、函数名随机化）、载荷 SHA-256 指纹、
  部署后自检；`GET /api/deep/webshells/{id}/payload` 导出与库中记录一致。
- **平台签名密钥入库**：签名根密钥（`/app/jwt.key`）改存数据库单行表 `platform_secret`，启动时「库优先 → 旧文件迁移入库
  后删除 → 都没有才生成并写库」。它同时是三样东西的根：会话 JWT 的 HS256 签名、webshell/内存马/半持久化密钥密封的派生
  （`HMAC(jwt.key, 用途)`）、HTTP Basic 认证门 cookie 的派生。读取口刻意收窄成 `platformSecretStore` 两个方法，只在
  `server.New` 调用一次；它不是一条 `settings`——`settings` 被到处按 key 读取并经 `GET /api/settings` 白名单回显给浏览器，
  而这把钥匙绝不能出现在任何 API、报告或工具出口里。写入用 `INSERT … ON CONFLICT (id) DO NOTHING` 再读回，判定落在主键
  约束上，两个实例同时首启因此会收敛到同一把而不是各自铸一把。
- **内网凭据口令与模型 API 密钥同样密封入库**：密封内核从 webshell 一处抽成 `db/seal.go`，按用途派生
  （`jingwei/webshell-secret/v1`、`jingwei/intranet-credential/v1`、`jingwei/llm-api-key/v1`，一处泄露解不开另一处），
  并把它装进数据库层唯一的读写口：`UpsertIntranetCredential` 写入前密封、`scanIntranetCredential` 读出时解回，
  `SaveProfile` 密封 `api_key`（`api_key_hint` 仍取明文末四位，界面照旧认得出是哪个 key），
  `ActiveProfile`/`ProfileByID`/`PoolProfiles`/`ProfileAPIKeys` 解回明文。选择在库里收口而不是在每个调用点解封，
  是因为漏掉一个点的表现是拿密文去拨 SSH 或去发 `Authorization` 头——看着像口令错了或 key 失效，排查方向完全错。
  凭据口令用**确定性**密封（nonce 由明文派生）：`intranet_credentials` 上有 `UNIQUE (host, username, password)`，
  随机 nonce 会让每次重登记都变成新的一行，台账重复报同一个凭据，绑在旧 `credential_id` 上的 SSH 会话也就指向
  错误的行。解封失败不降级成「没有口令」：凭据行标记 `SealBroken`、列表照常返回（一行读不出不能让整张表空白），
  而拨号与复用直接拒绝并写明「平台签名密钥已更换，请重新登记该凭据」；模型 key 解不开则清空该 profile 的 key，
  让上层报「这个配置没有可用密钥」而不是带着一串密文去请求。存量明文由一次性启动迁移收敛（`secret_seal_v1` 标记，
  只有整轮零失败才写标记，否则下次继续）。
- **大马（文件管理）**：在 v2 通道上以单个操作字节实现目录列表、分块读/写、重命名、删除、
  mkdir、chmod；分块 256 KiB、单次读取上限 512 KiB、列表上限 3000 条。载荷内部自我保护，
  拒绝改写/删除自身与密钥缓存文件、拒绝删除 `/`。后端 `GET .../files`、`GET|POST .../file`、
  `POST .../files/action`（仅 v2、必须有地址、受资产拦截规则约束、拒绝 NUL 路径、请求体上限 2 MiB），
  前端「文件管理（大马）」面板支持浏览、上传、下载、在线编辑、重命名、权限与递归删除。
- **Java 内存马**：经 JSP 父壳注入 Filter / Servlet / Listener / Valve / Agent 五类内存马，
  支持类型探测、存活检查、命令执行与验证式移除；`java_memshells` 数据表与受管资源台账联动。
- **PHP 半持久化**：`auto_prepend_file` 前置载荷（透传原页面、不改变站点行为），部署/撤销/验证
  命令与台账记录，撤离时逆序清理。
- **会话与传输**：WebShell 心跳与失效告警、分块上传下载、压缩传输。
- **SSH 承载的内网会话**：内网里大量主机只有 22 端口、没有 web 服务，webshell 永远落不下去，凭据复用换来的
  立足点就停在一条凭据记录上——不能执行、收集不到信息，也进不了维持与撤离台账。会话现在支持
  `transport=ssh`（`intranet_open_session` 与内网页「承载方式」）：口令取自凭据台账的 `credential_id`，
  每次执行都重新读取该行，凭据删掉会话立即拒绝再跑；命令仍走与 webshell 同一套 `__JW_CWD__`/`__JW_EC__`
  标记协议，cwd 续用、OS 探测缓存、执行事件与探测记录全部一致。登录身份（`host` + `ssh_port`）与实际接入
  地址（`dial_host`/`dial_port`）分开登记，经隧道映射的 SSH 因此不会把平台自己写成目标资产。登录通了却
  跑不出标记协议的会话直接置为 closed 并写明「目标上的 shell 不是预期的那种」，不留 active 让后面每条命令
  都撞同一句错；SSH 会话不参与 webshell 故障转移（400 拒收）。
- **把目标上已有的文件登记成受管壳**：`webshell_register` 覆盖 `inject_webshell` 之外的投放途径——worker
  自己写的文件、其他漏洞链的落地物、目标上本来就存在的壳。过去这些文件不进任何台账，撤离枚举不到。工具会
  封存密钥、绑定任务、写资源台账，默认加密 v2 并立即做一次存活验证；若目标上的文件不是精卫生成的载荷
  （v2 验证必然失败），可带 `session_id` + `deploy_path` 先经该会话把正确载荷写到对应路径再登记，载荷与
  密钥不经过对话上下文。
- **内网凭据台账可视化**：内网页新增「凭据台账」页签——弱口令命中、横向复用与手工登记的账号都列在同一张表里，
  可按 待验证/已验证/已失效 过滤，逐条看来源、依据与最近使用时间，并可一键「复用验证」（只拿这一组账号口令打
  登记过的登录页，不走字典）。过去这张表只有 `intranet_credentials` 工具看得到，人工想核对「这台只开 22 的主机
  到底登记过哪些账号」只能进数据库查。新增「登记凭据」对话框把字典之外拿到的口令入账（泄露页面读出的、会话里
  cat 配置文件得到的、情报给的）。新建 SSH 会话的「凭据 ID」手填框换成凭据选择器，选中即自动带上主机、账号与
  SSH 端口——之前要人先查 ID 再手敲，填错只会得到「凭据不存在」。
- **权限维持**：扩展标准维持模块，落地物台账增加指纹、TTL 与幂等判定。
- **撤离清理**：dry-run 预览、残留扫描、可选自动删除 WebShell，失败项保持可重试。
- **WebShell 工作台**：一条壳一个对话框，三个页签——虚拟终端、文件管理（大马）、系统信息。虚拟终端照内网会话
  那套 `__JW_CWD__`/`__JW_EC__` 标记协议做逐条回传：当前目录、退出码、耗时、stderr 原样着色，`cd` 与「粘贴目录
  跳转」都续用到下一轮，↑/↓ 翻历史，超时档位可选 15/30/60/120/300 秒，滚动区在切去别的页签时不清空
  （只有终端页签常驻挂载）。系统信息一次往返采集 12 个分区（主机、身份、时间、网络、CPU、内存、磁盘、当前
  目录、提权线索、可用工具、Web 服务与进程、端口），PHP v2 壳额外附带解释器自述。列表页与对话框的入口按钮
  都带 title 说明它们走的是同一条命令通道。
- **内网会话终端与 webshell 终端合成一个组件**：内网会话（SSH 承载、或绑定 webshell 的那两种）原来自己写了一套
  终端——只有命令、输出、时间，没有目录、退出码、耗时，超时和「目标没回话」在界面上长得一样。现在它和工作台用
  同一个 `ShellTerminal`：服务端把 `intranetExecOutcome` 改成 `shellExecResult` 的别名（`output/cwd/exit_code` 之外
  多出 `os_kind/duration_ms/timed_out/marker_ok`，对老的读取方是纯增量），`intranetRun` 改为把会话传输包成
  `shellSender` 后交给 `shellExec`，两种承载方式因此共用同一套 `__JW_CWD__`/`__JW_EC__` 语义与同一个超时判定。
  目录仍然由服务端在会话行上记账，所以同一个目标的 webshell 终端与内网终端不会各拿一份状态互相打架；一条不返回
  的命令也不再推进 `last_seen`，否则失效会话扫描会把挂住的目标当成健康的。对话框另开「执行记录」页签装台账
  事件（含 worker 在别处跑的命令）——事件里没有退出码与结束标记，所以不并进终端滚动缓冲，切过去时重新读一次。
  `intranet_exec` 工具出口也补上 `timed_out`/`marker_ok`，worker 不再把「这条命令不返回」误读成「这个 shell 坏了」。
- **请求重发页的时钟块**：报文上方一个带边框的整块，显示当前公历时间到秒（`2026年11月03日 14:49:26`），每秒走字。
  默认居中，按住可以左右拖到不挡字的地方，拖不出正文区边缘；位置只记一个「相对中心的偏移像素」，写进浏览器
  localStorage，刷新与下次进来都保持。没有按钮、没有箭头、没有档位——挪这件事交给拖拽本身。时钟走的是浏览器
  本地时间，且只在客户端渲染：静态导出的首屏没有服务端时刻，也就不会比对不上。

### 变更

- **隧道台账新增 `listen_side`**：监听端口开在哪一侧要写清楚——socat、`ssh -D`/`-L`、带 `R:` 的 chisel 开在
  目标（`target`），`chisel client` 不带 `R:` 时监听开在控制端（`pivot`）。`verify` 与拆除复核都按这一侧做：
  过去在控制端复核一条目标侧的 socat（或反过来）会把好隧道判成失败，也会让隧道明明拆掉了、台账却仍在
  `deployed`。`plan` 自动选型时改写该字段，手写 `deploy_command` 时由操作员用 `listen_side` 纠正；部署成功后
  返回的 `access` 也按侧给出真正能连的入口。未配置 `JINGWEI_PIVOT_SERVER` 时，plan 直接说明需要手动提供
  `deploy_command`，不再生成一条拨不通的控制端命令。
- WebShell 密钥在数据库中密封存储（`server/shell_secret.go`），接口不再回显明文密钥。
- 删除测试代码中硬编码的数据库口令，测试统一使用隔离库与环境变量。

### 修复

- **探测失败会把目标永久钉在 POSIX**：系统族探测不到（chroot、受限 shell、目标当时没答）时 `shellOSKindOf` 回退
  POSIX，这本身是对的——总得选一个 wrapper；错的是 `execWebshellCommand` 把这个回退值当事实写进 `webshells.os_kind`。
  一旦写入，后续每一轮都读缓存、不再重探，一台只是当时没答的 Windows 壳就永久按 POSIX 语法执行，界面上也没有任何
  地方可以纠正。现在 `shellExec` 只在探测真的答了时才报告系统族（未证实时 `os_kind` 留空，`UpdateWebshellTerminal`
  的空值语义就是「不动这一列」），终端的系统族徽章换成可选择的下拉：自动探测 / POSIX sh / Windows cmd。人工指定是
  决定而不是猜测，会照常写进台账；内网会话同样接受该字段并写进会话 metadata（唯一的系统族来源，避免上传、下载、
  维持、撤离各步各用一套判断）。
- **同一内网会话上的命令会互相踩目录**：会话的当前目录记在会话行上，两个标签页（或一个标签页与后台心跳）
  同时执行时读到同一个旧值、并发跑完、后写的赢——终端下一轮从谁都没要过的目录继续，操作员在错误的位置读输出。
  现在一个会话一轮：`intranetRun` 拿会话级互斥锁，`intranetHeartbeatCheck` 用 `TryLock`，拿不到就报
  「上一条命令仍在执行，本次心跳未探测，也未记为失败」——一次五分钟的大文件传输不该把健康会话熬成「丢失」。
- **「未确认」看起来像卡住的 bug**：一条超时的命令会把壳标成 `unknown`，而平台刻意不定时重连目标（按计划打客户
  主机是操作员的决定，不是后台默认），于是徽章可以长期停在未确认却不说明原因。现在四种状态都带悬浮说明，未确认
  那条写明「上一次等待超时或检测没通过……点『检测』确认」。
- **测试包之间互相删数据**：`go test ./...` 并行时 `db`/`server`/`agent` 共用同一张表空间，一个包的清理会抹掉
  另一个包正在断言的行（实测 `TestActivityPageSessions` 偶发失败，串行却永远通过）。这几个包的测试改用
  `db.OpenTestSchema` 各占一个 schema——连接串钉 `search_path`，`schema.sql` 里不带限定的建表因此落进各自的
  schema，每个包得到一份独立且完整播种的库。seal 测试的 schema 在套件结束时删除，不再留残渣。
- **测试隔离只在一种 DSN 写法下成立**：`OpenTestSchema` 把 `options=-csearch_path=…` 直接拼在连接串末尾。
  keyword/value 写法（配置文件生成的那种）这样是对的，但 URI 写法（`JINGWEI_PG_DSN=postgres://…?sslmode=disable`，
  文档里给的就是这一种）的参数属于 query string，拼上去的裸空格被读成第二个 `sslmode` 值，于是走隔离 schema 的
  测试整批死在「failed to configure TLS (sslmode is invalid)」。更要命的是各包 TestMain 把「打不开隔离句柄」当成
  「没配数据库」照常跑下去，只是不再持有套件锁——`NewManager` 那批仍写共享表的测试于是和 db 包并发，实测报出
  7 起 `deadlock detected (SQLSTATE 40P01)`。现在 `withSearchPath` 按 DSN 形态分别处理（URI 写进 query 参数并
  合并调用方已有的 `options`，keyword 写法保持追加，已带 `options` 的 keyword 写法直接拒绝而不是写出两个同名参数），
  TestMain 打不开隔离 schema 或拿不到锁时退出并说明原因，不再无声地降级到共享表；`db/test_schema_test.go` 钉住
  两种形态。上一轮「并行全量通过」的结论是在 keyword 写法下得到的，换 URI 写法就暴露了这条，记录在此。
- **重复保存同一份原始报文，去重看的是秒表**：快照 id 是内容指纹，而指纹把 `captured_at` 也算在内，
  `SaveRawExchanges` 又用 `time.Now().Unix()` 去填它——同一个 finding 把同样两条报文存两遍，只要两次调用跨了秒边界
  就落成 4 条快照而不是 2 条。`evidence` 里那条「want 2 deduplicated bindings」在负载下偶发失败就是这么来的（串行、
  第一轮并行都过，第二轮并行才炸，所以它看起来像 flake 而不是 bug）。现在 `RawExchange` 带 `CapturedAt`，为 0 才取
  「现在」：调用方知道报文是何时抓的就照实写，重试因此真的幂等；测试固定同一个瞬间。没有改指纹口径——快照 id 已经
  写进库也写进导出包，动它要同时处理历史 id 与 `InstallSnapshots` 的完整性复核，代价和这条 flake 不成比例。
- **夹具清理读数组的方式一直失败，只是被日志吞了**：`purgeEvidenceFixture` 用 `array_agg(…)::text[]` 读快照 id 再
  `Scan` 进 `*[]string`，database/sql 不接受驱动的 string 落到 `*[]string`（实测报 `unsupported Scan`），而这个
  helper 把错误记成 `t.Logf` 而非致命，于是清理静默半失效，全靠同一句 DELETE 里的 `created_at` 兜底才没留下可见残渣。
  改成按行读 id，不再依赖数组编解码。
- **仓库里的 Dockerfile 在开发机上构建不起来**：`# syntax=docker/dockerfile:1` 让 buildkit 去 Docker Hub 拉外部
  前端，而 dockerd 的 systemd drop-in 把 `HTTP(S)_PROXY` 指到一个没监听的端口，解析直接失败——本轮之前每次部署
  都靠一份删掉该行的 `/tmp/Dockerfile.1.4.0` 副本，等于部署不可复现。文件里只用到 `RUN --mount=type=cache`，
  Docker 28.5 的内置前端就支持，所以删掉该行并在原位写明原因与恢复条件；本轮部署已直接用仓库根目录的 Dockerfile。
- **端到端脚本只活在本机**：Playwright 验证脚本与签会话令牌的脚本散在仓库外，别人拿到仓库复现不了。移进
  `tools/e2e/`（含 README，实例地址、令牌文件、截图目录、会话名都可用环境变量覆盖），本轮两条 e2e 就是从仓库里
  跑通的。
- **文件管理与系统信息把「等不到」说成「失败了」**：上一轮只修了命令通道，`scanner` 里还有六处在压平传输错误
  （`shell_files.go`、`shell_info.go`、`shell_crypto.go` 两处、`memshell.go` 两处），`errors.New(resp.Error)` 把
  `*url.Error` 变成裸字符串，`errors.Is(err, context.DeadlineExceeded)` 自然永远不成立。现在统一走
  `resp.transportErr()` 保留原因，服务端新增 `shellChannelError`：期限到点回「等待超时：目标没有在期限内回答，
  本次操作已停止（载荷上可能仍在执行）」，其它错误保持原话——一次慢目录列表不再和「shell 挂了」长得一样。
- **内网对话框的上传/下载结果退化成文本**：命令页签升级后，这两个页签仍把 `note` 拼在输出里，看不到退出码、耗时与
  「超时」。改为共用终端那套徽章（`shellExitBadge`/`fmtDuration` 导出后复用），一条规则两处渲染，不各写一份。
- **旧协议壳的「文件管理」是灰的，但没说为什么**：禁用态只表达「不可用」，读者只会当成功能坏了。现在页签下方写明
  大马走加密 v2 的文件操作字节，并说明要用最新载荷重新投放。
- **签名密钥换过之后没有任何提示**：密封值对新密钥不可解，表现是每个 webshell 看着存活（存活检查过得去）而每条命令
  都解不开，读起来像目标出了问题。现在启动时自检一次，按类别打印解不开的条数与各自的补救动作（重投载荷 / 重新注入 /
  重新登记凭据 / 重填模型密钥），DEPLOY.md §7.4 写清两条恢复路径：从换密钥前的备份里把 `platform_secret` 那一行写回，
  或按台账逐条重做。
- **内网口令与模型 API 密钥明文躺在库里**：`intranet_credentials.password` 与 `llm_profiles.api_key` 都是明文列，
  而它们恰恰是一次行动里最值钱的两样——内网账号口令、能花钱的 key。任何一次误查表、任何一份被贴进聊天或工单
  的转储、任何一个把整行序列化出去的出口（日志导出、报告模板、将来新写的 handler）都会直接带走它们；
  webshell 密钥早就密封了，这两处却没有，密封因此是不对称的：拿到库的人照样接管整个内网。现在两者按用途派生的
  密钥密封入库（见「内网凭据口令与模型 API 密钥同样密封入库」）。要说清边界：签名根密钥也在同一个库里，所以这层
  挡的是误查表、按 key 读设置的代码路径与共享转储时的顺手一览，不是「拿到数据库也读不出凭据」；它消除的是「库里
  有明文」这件事本身。
- **容器重建把所有已投放的 webshell 变成砖**：签名根密钥写在 `/app/jwt.key`——镜像层之外的容器可写层，`config.BaseDir()`
  硬编码、不可配置。`docker compose up -d --force-recreate` 一次就重新铸一把，于是所有登录会话失效，更要命的是
  `webshells.secret` / `java_memshells.secret` / 半持久化密钥都是用这把钥匙的派生密钥 AES 密封的，解封直接失败：
  每条命令都回「webshell 密钥解封失败（JWT 密钥可能已更换，请重新投放载荷）」。目标上的文件还在、站点还在跑，但
  平台再也打不开它们，只能删记录重投。密钥现在入库（见「平台签名密钥入库」），备份口径与数据库合一；首次启动会把
  旧文件原样搬进库并删掉文件，因此升级那一次重建不轮换、壳不需要重投。写库失败时启动直接失败退出，不再抱着一个
  「这次能用、下次重建就蒸发」的临时密钥正常运行。
- **webshell 终端首条命令把目录钉在 `/`**：虚拟终端复用内网会话的脚本包装器，空 cwd 一律 `cd /`，于是登录后
  第一条 `id`/`pwd` 报的是文件系统根目录，而 web 服务器实际把进程放在脚本所在目录——操作员据此判断「壳能读
  网站目录吗」会得到错的答案，还得先手动 `cd`。现在 webshell 通道首轮用 `cd .`（保持目标自己的 `$PWD`，仍
  在取不到时退回 `/`），内网 SSH 会话的语义不变，因为那边续用的是会话自己记下的目录。
- **等不到回包被报成传输错误**：命令超过超时档位时，HTTP 发送端在自己的客户端超时上先断，交回的是
  `Post …: context deadline exceeded`，而超时判定只看外层 context（超时 + 宽限），因此 `timed_out=false`、
  备注是一句底层错误。操作员读到的是「这个壳坏了」，真实情况是「那条命令不返回」。现在客户端超时也判为
  停止等待，写 `timed_out=true` 并说明目标上的命令可能仍在继续。
- **错误原因在传输层被抹平，上面的判定在真实链路上根本不触发**：`DeepResponse.Error` 是字符串，
  `RunShellCommand` 又用 `fmt.Errorf("%s", …)`/`errors.New(…)` 重建错误，`errors.Is`/`errors.As` 拿不到
  `context.DeadlineExceeded` 与 `net.Error`。单元测试直接喂一个 `*url.Error` 所以照绿，真机复跑仍然误判。
  `DeepResponse` 现在额外保留 `Err`，命令通道返回带原因的错误（文案不变，字符串匹配的调用方不受影响），
  并在 `scanner` 侧加回归测试钉住「客户端超时的原因必须能被 `errors.Is` 读到」。
- **系统信息整面板被一次根目录遍历拖死**：12 个分区共用一次请求与 60 秒预算，提权线索里的
  `find / -perm -4000` 越过挂载点走进 `/mnt/c`，在实机上跑了几分钟——超时的不是那一个分区，而是整块信息
  面板。改为 `-xdev` 并截断到 20 条，实测同机 12 分区 150–190ms 返回。
- **协议徽章把密钥轮次写成协议版本**：列表页与工作台标题显示 `加密 v${key_version}`，v2 壳的密钥没轮换过时
  就写着「加密 v1」——而「是不是 v2」恰好决定文件管理页签可不可用，读起来像平台在跟一个旧协议壳说话。
  两处统一显示 `加密 v2`，密钥轮次留在悬浮说明里。
- **非 PHP 壳的系统信息少一块却没有解释**：解释器自述（php.ini、open_basedir、disable_functions）只有 PHP
  v2 壳能回答，JSP/ASPX 上过去只是安静地少一块，看起来像采集失败。现在这类壳明确标注该分区不可用及原因。
- **同一落地地址重复投放留下两条壳记录**：往一个已经登记过的路径再注入一次，上传已经把目标上的文件换掉了，
  旧记录描述的那个载荷不再存在——旧密钥打不开新文件，绑在旧 id 上的会话每条命令都撞 v2 MAC 校验失败，撤离时
  自删除的是「记录里的旧载荷」而不是真实文件，目标上反而留下没人认领的后门。现在按调用意图分流：`inject_webshell`
  与带 `session_id`+`deploy_path` 的 `webshell_register` 会覆盖投放，原地复用同一条记录（保留 id 让会话与台账仍然
  对得上，换掉载荷/密钥/指纹，状态退回 `unknown`，旧的 `managed_resources` 行以「被覆盖」为原因置为 released，
  同时只留一条 active，覆盖事实在 `summary`、壳备注与深度任务日志里各写一遍）；手工创建壳与不带投放参数的
  `webshell_register` 遇到已登记地址则拒绝并指明是哪一条记录 owns 该地址（`already_registered` 提示直接复用该 id），
  不再静默插第二行。
- **凭据台账接口把内网账号口令明文发给浏览器**：`GET|POST /api/intranet/credentials` 直接序列化 `password`
  字段，于是每条列表请求、每次登记的回显、前端状态缓存与反向代理访问日志里都留下一份内网口令副本——这些恰恰是
  横向移动换来的最有价值的东西。现在 `db.IntranetCredential.Password` 是 `json:"-"`，只回 `has_password`
  （与 webshell 密钥同一套「只写不读」规则）。界面本来也不需要明文：复用验证与 SSH 会话都由平台按
  `credential_id` 自己取。agent 侧仍拿得到口令，因为拼原始报文（Basic 头、POST 体、SSH 交互）没有
  `credential_id` 可携带，这一步在工具出口显式重新附加，只覆盖工具路径，REST 处理函数一律保持掩码。
- **平台自己的隧道监听被回流成「内网资产」**：代理扫描的返回里，`127.0.0.1:41320` 这类地址是平台侧隧道的入口，
  按原样落库就成了「精卫内网里有一台 127.0.0.1 的主机」——下一轮 scope 申请、开会话、批量执行都会去打自己的
  隧道，还把这些假资产带进报告。现在回环地址先查隧道台账（`LiveIntranetTunnelByListen`：`localhost` 与
  `127.0.0.1` 是同一只 socket，`0.0.0.0`/`::`/`*` 通配也算命中，只认 `deployed`/`verified`），命中就把这条发现
  改写成隧道对端的真实内网身份——ip、端口、服务 URL 与 `Host` 头一起换（`rewriteScanURL` 拒绝无 scheme 的裸串，
  不再拼出 `//10.253.77.14:80/not a url` 这种地址），查不到归属的本地监听直接丢弃；`intranet_request_scope`
  审批时拒绝把平台自身登记为资产并在响应里写明原因，但 `task_scope` 照常授权，不逼着人为了「127.0.0.1」再批一次。
  没有 `task.Proxy` 的普通扫描不参与改写，实验室里打到 loopback 的真实资产仍然按原样入库。
- **实例重启后隧道拆不掉、台账却说已释放**：受管资源的拆除动作是内存里的回调表，进程重启或任务移交后回调就没了，
  过期回收与释放只把台账改成 released，目标上的 socat / SOCKS 监听进程照旧听着。现在释放与过期回收都会按台账行
  （`metadata.tunnel_id`）重建拆除流程；撤离时不等回调，无条件再走一遍会话侧的 `teardown_command`，并在杀掉进程后用
  目标侧 `ss -lnt` 追加「【拆除复核】」证据。没有绑定会话、或没有拆除命令时，证据直接写明「拆除命令未执行，仅台账置为
  stopped」，不再留下看不见的假干净。
- **指向已删除任务的 `task_id` 把数据库报错直接吐给调用方**：创建内网会话、创建隧道、部署维持物时，Postgres 的
  `intranet_sessions_task_id_fkey` 报错原样出现在 API 响应里。改为 `intranetTaskGuard` 前置校验，返回 400 与
  「任务 #N 不存在或已删除，无法归入该任务的撤离台账」。
- **维持物部署失败时台账只剩一句无从复核的话**：维持模块的部署脚本都以 `set -e` 开头，旧的内层脚本一旦中途失败就
  打印不出结尾标记，退出码和已产生的输出一起丢失；且 web 壳通常只回传 stdout，目标侧的 `Permission denied` 全落在
  web 服务器错误日志里，取证时看不见。命令改放进子 shell、由 `EXIT` trap 打印 `__JW_CWD__`/`__JW_EC__` 并整体 `2>&1`，
  台账失败原因改为引用目标原话；对 `/usr/sbin/nologin` 一类无法落地维持物的账户新增 `JW_WARN_NOLOGIN_SHELL` 告警，
  不再记成成功。
- **JSP/ASPX 壳自删除后复核仍报可访问**：判定本身是对的（文件已删、servlet 仍在容器里驻留），撤离报告补充说明
  需重载应用或重启容器才能断开，避免误读成删除失败。
- **镜像里 webcrack 依赖装坏了也照样构建成功**：`Dockerfile` 的 webcrack 层以 `... || echo` 收尾，shell 里 `&&` 与 `||`
  同优先级左结合，前面任何一步失败都被这句 echo 吃掉、层退出码为 0，Docker 于是缓存住一个缺件的层（SOCKS5 隧道下的
  登录尝试要到运行时才报错）。核心依赖安装与其导入自检改用 `{ ...; }` 成组，失败即构建失败；`ddddocr` 仍保持可选。
- **经 SOCKS5 隧道跑 webcrack 缺依赖**：`requirements-core.txt` 补上 `requests[socks]`，核心自检同时导入 `socks`。
- **登录滑块偶尔发出自己解不开的题**：`TestGeneratedSliderPuzzleIsSolvable` 在全量测试里随机失败
  （实测 8 连抽约每 64 题错 1 题，`solver offset=234 want 184，confidence=0.00`）。背景是随机圆斑与折线，
  轮廓与内容两条打分通道都可能被别处的强边缘夺走。人眼看着含糊的题，合法用户也会拖错位置，而验证一次即作废、
  只能重新登录，等于把一次随机绘图变成锁门。现在 `newSliderPuzzle` 发题前先用平台自己的 `captcha.SolveSlider`
  核对缺口位置，落在登录容差外就重绘（上限 `sliderPuzzleAttempts=4`，四次都不合格就照旧发出，绝不因为
  画不出题而拒绝登录页）。新增 `TestRawSliderRenderAmbiguityRate` 盯原始单次绘制的歧义率（实测 2-5/200），
  绘图质量退化时先在这里报警，而不是让签发验证码慢下来。
- **nuclei 超时把已拿到的结果连同报错一起丢掉**：超时分支只报「扫描超时」，调用方无从知道引擎已经落了多少 POC
  命中与发现。改为在报错里带上保留条数，并说明其中含应用层探测、弱口令与服务暴露，不再把部分完成说成一无所获。
- **LLM 用裸 HTTP 上传的可执行文件不进任何台账，撤离扫不到**：实网一轮深挖经上传点写了 12 个 PHP/JSP 马，
  finding 里写「清理验证见 record_fact」，但既没登记、也没删除，`intranet_evacuate` 按落地物台账清理时报「未发现残留」，
  最后只能人工进目标逐个 `rm` 再复核 404。worker 收尾规约新增第 6 条：保留的落地文件必须进台账
  （webshell 由平台登记，其余用 `intranet_artifact_register` 带 `revoke_command`/`verify_command`），
  既不登记也不删除时只能在 finding 里如实写「未登记、未清理，需人工确认」，不许写「已清理」。
- **java-chains 的回调端口在容器里没有人在听**：`JAVA_CHAINS_CALLBACK_BIND` 一个变量被当成两件事用——它既是
  docker 在**宿主机**哪块网卡上发布 50389/58080 等回调端口，又被直接拿去当 sidecar 的 `bindHost`。sidecar 容器有
  自己的网络命名空间，docker-proxy 把连接转发到**容器的 eth0 IP**，所以按默认值 `127.0.0.1` 监听时，宿主机端口
  看着是开的（本机 `curl` 都通）、容器内后面却没有进程在 eth0 上听，于是**任何**目标——本机、同宿主机其他容器、
  远端主机——都永远回连不上：目标侧 JNDI lookup 直接失败，侧车日志停在 `anonymous bind failed` /
  `LDAP connection has been closed`，一条 `outcome=lookup` 都不会有，平台只能报「已投递未回连」。现在拆成两个变量：
  新增 `JAVA_CHAINS_LISTEN_BIND`（默认 `0.0.0.0`，只决定容器内的监听面，不改变暴露面）与
  `JAVA_CHAINS_CALLBACK_BIND`（仍默认 `127.0.0.1`，决定宿主机发布），`java_bind_host` 走前者、
  `java_callback_host` 走后者。
- **JNDI 服务已在运行时换绑被静默忽略**：`quick_jndi` 的语义是「没起就起、起了就用」，服务已经启动时它照旧发布
  成功并只在 `service.bound.host` 里报出**原来的**监听地址——要求 `0.0.0.0` 却拿到 `127.0.0.1` 也一样回 200，
  payload 于是投到一个没人监听的地址。现在 `publishJNDI` 比对返回的 `bound.host` 与要求的监听地址
  （`normalizeListenHost` 把 `0.0.0.0`/`::`/`*`/空视为同一只通配 socket，`localhost`/`127.0.0.1`/`::1` 视为 loopback），
  不一致时调 `java_chains_services_restart` 换绑再重新发布，并在任务日志里写明换过绑；重启失败不谎报成功，
  改为按当前监听投递并提示「回连结果需人工核对」。新增 `scanner.JavaChainsClient.JNDIService`/`RestartJNDI` 承载这两个动作。
- **不带 type 的资产查询被悄悄收窄成 root_domain，内网拓扑页因此画不出图**：`GET /api/assets` 在既没有 `company_id`
  也没有 `task_id`、且 `type` 为空时把 `type` 兜底成 `root_domain`，存储层再按 `type = $1` 过滤。拓扑页正是用
  `api.assets("", 500)` 一次取全量、再在前端按「公司 → 域名 → IP → 服务 → 端点」分层，于是只有登记过根域名的任务
  才可能出图；纯 IP / 服务资产（内网段扫描、单 IP 靶站）永远显示「暂无资产」，而接口回的是 200 加空数组，
  调用方看不出是被过滤还是真没有。现在空 `type` 在 `CountByType`/`QueryByType` 里就是不加类型条件，兜底删除。
  新增 `TestQueryByTypeEmptyReturnsAllTypes` 钉住「同一次查询里 root_domain 与 ip 两种类型都要能拿到」。

### 验证

- **内网拓扑修复的实机核对**：换上带修复的二进制后，同一实例的 `GET /api/assets?type=&limit=500` 从 `total 0`
  变成 `total 13`（12 条 service + 1 条 ip），`type=service` 与 `type=root_domain` 的过滤结果不变；拓扑页从
  「0 个节点 · 0 条关系」变成「3 个节点 · 12 条关系」。
- **README 截图换成 Jingwei 自己的界面**：20 张图分两组采集——仪表盘/任务/对话/LLM 录制/流量/拦截/拓扑取自内置
  演示数据（`NEXT_PUBLIC_MOCK=1`，域名 `acme.com`、地址为 RFC 5737 文档保留段），漏扫/发现/POC 库/资产/请求重发/
  WebShell 工作台/内网渗透/受管资源取自 1.4.0 实机实例（本地隔离靶机，内网地址）。上游 ARTEX 的
  `agents.png`/`logs.png`/`assets_test.png`/`sessions.png`/`graph.png` 一并删除。截图过程中发现两处不能用的画面，
  都是「看文字断言发现不了、只有看图才看得见」：演示数据下发现页直接抛 `Cannot read properties of undefined`，
  以及系统信息面板把宿主机名带到画面里——后者改用更矮的视口把该区块留在画面外，终端类截图也换成不含
  `uname -n` 的命令。
- **请求重发时钟块（本轮）**：`tools/e2e/verify-repeater-clock.js` 打真实实例 16 项全绿——到秒格式、每秒走字、
  位于「请求报文」上方、报文区整体下移、边框确实渲染出来、默认居中、页面上不再有左/中/右按钮与左右箭头、
  鼠标右拖 180px 落点准确、拖完偏移写进 localStorage、往两头的过头拖拽都夹在正文区内、刷新后位置不变且还能继续拖、
  无页面脚本报错。中途走过一段弯路值得留着：第一版是「三档 + 箭头」，时钟做成绝对定位层而控制钮留在文档流里且没写
  `ml-auto`，于是控制钮落在行首，与左对齐的时刻糊成一片——边缘位置全对、16 项全绿，是看截图才看出来的。改成整块
  可拖之后，重叠这一类问题从根上没有了，断言也随之从「不重叠」换成「拖得动、夹得住、记得住」。
  部署后 #9/#10 两套壳仍直接 `exec`（本轮只改前端与静态导出，密封未动）。
- **B/D 类缺陷（本轮）**：`TestIntranetHeartbeatSkipsBusySession` 用真 SSH 夹具起一条挂住的命令，断言心跳报
  「未探测」且失败计数不变；`db.OpenTestSchema` 之后连续两轮 `go test ./...`（并行、不加 `-p 1`）20 包全绿，
  此前偶发失败的 `TestActivityPageSessions` 不再复现；部署改用仓库根目录的 `Dockerfile`（不再需要 `/tmp` 副本），
  两条 e2e 从 `tools/e2e/` 运行：内网 SSH 终端 17 项、WebShell 工作台 24 项全绿。密钥扫描：本轮会话用到的
  签名根密钥、靶机口令、测试库口令在工作树里 0 命中，`postgres://` 形态的匹配全是占位符，唯一的公网 IP 匹配来自
  `web/node_modules/zod` 的测试夹具（已 gitignore）。
- **终端与密钥密封的缺陷修复（本轮）**：单测侧新增 `TestShellExecReportsOnlyProbedFamily`（探测没答就不报告系统族，报告了才
  能被写入台账）、`TestShellOSKindOfFallsBackWithoutCachingFailure` 改为断言 `confirmed=false`（旧版只断言回退值是
  POSIX，正是它让调用方敢把猜测当事实写进去）、`TestShellChannelErrorWordsDeadlines`（期限到点说「等待超时」，其它
  错误保持原话）、`TestAuditSealedSecretsCountsUnreadable`（同一把密钥解得开的记录报 0，换一把后按类别报数，且那一行
  标 `SealBroken` 而不是把密文当口令返回）。浏览器侧：WebShell 工作台 24 项全绿（新增旧协议壳的禁用说明与「明文」徽章
  两项，夹具建完即删），内网 SSH 终端 17 项全绿（新增系统族下拉切到 Windows cmd 后快捷命令随之更换、切回自动仍可执行、
  上传结果显示 `exit 0` 徽章三项）。部署后实测：启动日志无 `[seal]` 告警（现存密钥都能解开），#9/#10 两套壳的
  `os_kind` 与探测结果一致，验证用的任务、凭据与会话已清理。
- **内网 SSH 会话终端（本轮，真机）**：在 Ubuntu-1 起 sshd（`172.23.0.1:2201`，`lab` 账号），登记凭据 →
  开 `transport=ssh` 会话 → 浏览器端到端 13 项全绿：对话框四页签（命令/上传/下载/执行记录）、`id; pwd` 回
  `uid=1000(lab)` 且徽章 `exit 0`、`ls` 不存在的目录红色 stderr + `exit 2`、跳到 `/tmp` 后下一轮 `pwd` 仍在
  `/tmp`、`sleep 30` 配 15 秒档位显示 `exit 超时` 而不是报错、切到「执行记录」时重新读台账并列出刚跑的命令、
  全程无页面 JS 错误。截图写在本地 `shots/`（不入库，可用 `tools/e2e/` 的脚本重生成）。后端另有
  `TestIntranetSSHExecReportsAbandonedWait` 钉住「超时不推进 `last_seen`」。
- **凭据与模型密钥密封（本轮）**：`db/seal_test.go` 四条用例在独立 schema 里跑真库——写入后列值是 `v1:` 且不含明文、
  `UNIQUE (host, username, password)` 在密封下仍然把重登记收敛成一行（这是最容易改坏的一条）、从库里读出的行再写回
  不会被二次封装、明文行由启动迁移收敛且重跑无害、换一把根密钥时列表仍返回该行并标记 `SealBroken` 而不是把密文当
  口令交出去、`api_key_hint` 仍是明文末四位、`ProfileAPIKeys`（出口指纹）拿到的是明文而不是密文、空 key 更新不丢
  原 key。生产侧实测：迁移日志「凭据 0 条、模型密钥 3 个已改为密封」，`GET /api/llm` 的 `key_set=true`
  （该值来自解回明文后的激活配置，解封失败会被清空），新登记的 SSH 凭据列值 `v1:` 且不含口令子串，而会话照常
  拨号成功。之后第三次 `--force-recreate`：#9/#10 两套壳与 SSH 会话 #1 全部无需重投直接可用。
- **签名密钥入库（本轮）**：先把运行中容器的 `/app/jwt.key` 备份出来，用同一把值建表并 seed `platform_secret`，
  再连续 `--force-recreate` **两次**——这正是过去会砖掉一切的操作用法。结果：旧会话令牌仍然通过认证（签名密钥没换），
  Ubuntu-1 上 #9 PHP / #10 JSP 两套壳**不重投**仍能 `exec`（密封密钥没换），新容器内已不存在 `/app/jwt.key`，
  日志没有「新 JWT key 已写入」。工作台端到端 21 项在此构建上复跑仍全绿。新增 `server/auth_jwt_key_test.go`
  覆盖库优先、旧文件迁移、工作区内旧位置迁移、重启复用、插入竞争失败方保留文件、写库失败拒绝启动六种情形；
  `db/platform_secret_test.go` 覆盖读写、`ON CONFLICT` 收敛、<32 字节拒绝，并断言这把钥匙没有同时躺在 `settings` 里。
  测试脚本 `mint-session.sh` 也随之改从库里取签名密钥——它读 `/app/jwt.key` 时立刻 `ENOENT`，正好是这次改动的旁证。
- **WebShell 工作台（本轮，Ubuntu-1 真机）**：在边界靶机上按 API 落两套加密 v2 壳——Apache :8080 的 PHP 壳与
  Tomcat9 :8081 的 JSP 壳，容器内经桥网关 `172.23.0.1` 访问目标。Playwright 无头端到端 21 项断言全绿：列表两行
  都「检测→存活」且协议徽章写 `加密 v2`；PHP 终端 `id` 回 `uid=33(www-data)`、退出码 0、当前目录是脚本目录
  `/var/www/html/assets`（不是 `/`）；`ls` 不存在的目录以红色 stderr + `exit 2` 呈现；目录跳到 `/etc` 后下一轮
  仍在那儿；`sleep 30` 配 15 秒档位显示 `exit 超时` 与「目标上的命令可能仍在继续」而不是报错；大马列出网站目录
  文件；系统信息 12 分区一次往返 188ms 并带 PHP 8.1 运行时自述（open_basedir / disable_functions 未限制）；
  JSP 走同一组件回 `uid=999(tomcat)`，其系统信息对缺少 PHP 自述给出解释；全程无页面 JS 错误。截图存于
  截图同样写在本地 `shots/`（不入库）。`go test -p 1 -count=1 ./...` 全绿（并行跑 `./...` 时 `db` 包会与
  `agent`/`intercept` 抢同一张隔离库偶发失败，串行稳定）。
- 全量 Go 测试 `go test -p 1 -count=1 ./...` 20 包 ok、0 FAIL（本轮实测于 2026-11-02，
  接隔离库 `jingwei_gotest`，`gofmt -l` 与 `go vet` 无输出）；
  java-chains 的两条真机用例另配 `JAVA_CHAINS_MCP_TOKEN`/`JAVA_CHAINS_LIVE_TARGET` 单独跑，同样全绿。
  新增 `scanner/shell_files_*`、
  `server/webshell_files_test.go`、`server/memshell_manual_test.go`、`scanner/shell_crypto_php_*` 等。
- **SSH 承载会话与自资产回流（本轮）**：`server/intranet_ssh_test.go` 起一个进程内 `x/crypto/ssh` 服务加一个认得
  包装脚本的假 POSIX shell，覆盖 SSH 会话的执行、cwd 续用、OS 探测缓存、凭据出证、登录通但无标记即关闭、拒绝把
  平台自身作为 SSH 目标、经隧道映射的接入地址与身份分离、SSH 会话拒绝 webshell 故障转移；
  `server/intranet_reflux_test.go` 覆盖 `LiveIntranetTunnelByListen`（`localhost` 拼写、`0.0.0.0` 通配、
  未部署/端口 0/远端监听都不算命中）、`rewriteScanURL`、审批拒绝把平台自身登记成资产（`task_scope` 仍授权）、
  隧道监听端口改写成真实内网身份，以及没有 `Proxy` 的普通扫描不参与改写。前端 `tsc --noEmit` 通过。
- **落地地址覆盖与凭据掩罩（本轮）**：`server/webshell_reinject_test.go` 覆盖同一 `url` 第二次投放不再插行、
  复用同一条记录（id 不变、载荷/密钥/指纹换掉、状态退回 `unknown`、备注写明覆盖了哪条旧载荷）、台账只留一条
  active 且旧行以「被覆盖」为原因 released、手工创建重复地址得到 400 且不落库、`webshell_register` 回
  `already_registered` 并指路 `deploy_path`；`server/intranet_credentials_mask_test.go` 覆盖列表与登记响应里
  没有 `password` 键也没有明文、`has_password` 为真，以及 `intranet_credentials` 工具仍然把口令交给 agent。
  新增页签「凭据台账」与 SSH 凭据选择器经 `tsc --noEmit` 通过，并已在生产实例（1.4.0）上补做浏览器视觉验证：
  页签渲染出两条凭据、整页 DOM 与库中真实口令逐条比对不含明文，「登记凭据」对话框字段齐全，承载方式选 SSH 后
  「凭据」是下拉选择器（选项为 `#id 账号@主机:端口 · 协议 · 来源`，同样不含口令）且带 SSH 端口 / 登录账号 /
  接入地址三段。
- 真实 Tomcat 9 JSP 大马端到端通过；`php -S` 运行时文件管理与半持久化通过。
- 前端 `tsc --noEmit` 与静态导出构建通过；`build.sh --target linux/amd64`（embedui）通过。
- **三台 WSL Ubuntu 真机全能力回归**：边界机 Ubuntu-1 提供 PHP 漏洞站（:8080，file/search/upload/tools/backup）、
  Tomcat9 `/lab/`（:8081，deser.jsp + upload.jsp）、MySQL（:3306/:3307）与 sshd（:2201），另有仅经隧道可达的
  10.99.0.0/24 内网段；平台侧跑独立实例 `jingwei-lab`（`--network host -addr 127.0.0.1:9797 -proxy 127.0.0.1:9798`、
  独立库 `jingwei_lab`），生产实例与生产库全程不参与。
- **无 LLM 扫描 + 固定渗透基线**：3 个扫描任务 `done`——资产 6-10、开放端口 5-9、应用层系统 8、基线页面 12 与
  参数点 18、弱口令命中 1、服务暴露发现 1-2；full 模式（347 模板、nuclei 333s）得 8 条发现，并自动派发 6 个深度
  任务（4 条确认、19 条利用记录）。经 SOCKS5 隧道的内网扫描同样 `done`，内网资产按台账回流。
- **WebShell v2 / 大马 / PHP 半持久化 / 内存马**：PHP 与 JSP v2 壳在真实 Apache 与 Tomcat9 上握手、执行、
  轮换密钥与自删除全链路通过；大马文件管理（列表/分块读写/重命名/权限/递归删除）与半持久化 prepend 落到台账并可撤销；
  Filter / Servlet / Listener / Valve / Agent 五类内存马注入后按验证式移除复核。
- **权限维持与撤离**：落地物台账累计 14 条（cron / systemd / user_systemd / profile / at / ssh_key /
  php_htaccess），逐条部署验证后按 id 逆序撤销，终态全部 `revoked`，残留复核报「未发现残留」——这里的残留判定
  由目标侧验证命令实态给出，不是台账改状态。
- **有 LLM 深挖**：任务 4（钉住 profile 352、`seed_first_intent`、超时 1800s）终态 `done`，5 个目标全部 met、
  6 条确认发现（4 critical / 2 high），每条都带可复现的原始请求/响应报文；对 `search.php?host=` 给出的是
  「参数不进命令拼接」的反证并定位到真实 sink `tools/ping.php`，没有顺着任务描述硬凑成功；`llm_records` 抓到了
  worker 的调用与用量；`GET /api/report?task=4` 输出 15333 字节 Markdown。
- **超时收尾时序**（同一条任务实测）：`首次运行盖章 → 到点进入收尾 → drain 1m30s → 硬取消在跑 run → 终局一轮判定
  5/5 → 收尾完成,终态=done`；被打断的意图如实写回 `exhausted`，未谎称完成。
- **java-chains 只到降级路径**：本机拿不到 sidecar 镜像（Docker Hub 经代理不可达），MCP 探活报 `no such host`，
  深挖按约定把「该能力不可用」连同原因写进结论，不虚构反序列化利用成功；构造 payload 的正路径仍未验证
  （已于同日补验，见下条「java-chains 正路径端到端」）。
- **java-chains 正路径端到端（2026-11-02 补验）**：这一轮 sidecar 镜像能正常拉到，于是用真
  `javachains/javachains:2.0.0-beta7` + Ubuntu-1 Tomcat9/JDK17 上的 fastjson 型 JNDI sink
  （读 body 的 `dataSourceName` 后 `new InitialContext().lookup(...)`，`/root/lab-ubuntu/u1-java-jndi.sh`）
  跑通自动链路的真实入口 `runJavaChains`：预设 `java.fastjson.jndi` 被选中、
  JNDI 引用发布成功（`service.bound.host=0.0.0.0`、token 形如 `ed3d96ee…`）、
  把模板里的 `ldap://{{interactsh-url}}/jwlab` 改写成 `ldap://127.0.0.1:50389/<token>` 并投递原始报文，
  侧车 `runtime_logs` 出现该 token 的 `outcome=lookup` 与 `outcome=serve`，记录因此是
  `verdict=confirmed`（证据含请求/响应原文与 `outcome=`）而不是「已投递」；回调端口登记成受管资源，
  任务结束后 JNDI 发布数归零、服务停止、台账行 released。上述两条断言固化为
  `server/java_chains_deep_live_test.go`（缺 `JAVA_CHAINS_MCP_TOKEN`/`JAVA_CHAINS_LIVE_TARGET` 时 `t.Skip`，
  不会把真机依赖带进 `go test ./...`），另一条 `TestJavaChainsLiveRepairsStaleListenBind` 先把服务起在
  `127.0.0.1` 再要求 `0.0.0.0`，验证平台察觉 `bound.host` 不一致后重启并重新发布、仍然确认回连。
  JDK17 上 lookup 到达侧车后对象反序列化被 JDK 自己的 `trustSerialData` 默认值拒掉
  （`Object deserialization is not allowed`），这不影响「目标确实回连」的判定。也正是在这次实跑里暴露了
  【修复】的「回调端口在容器里没有人在听」与「已运行时换绑被静默忽略」两项——之前两轮回归都只跑到降级路径，
  没机会看见。
- **本轮修掉的两处假干净**：LLM 裸 HTTP 上传的 12 个可执行文件不在任何台账里（撤离报「未发现残留」，最后人工
  `rm` 后逐个复核 404，见【修复】「LLM 用裸 HTTP 上传的可执行文件不进任何台账」条）；nuclei 超时文案报
  「已保留 0 条结果」而同一行 summary 里写着 `results:2 / findings:2`（见【修复】「nuclei 超时把已拿到的结果
  连同报错一起丢掉」条）。
- **靶机残留核验**：验证结束后 Ubuntu-1 上 `/var/www/html/upload/` 与 `/var/lib/tomcat9/webapps/lab/upload/` 均空、
  无 `jingwei-*` systemd 单元、无 crontab / at 任务、无 `authorized_keys`、无 `.profile` 注入、无 chisel/socat 进程，
  监听端口只剩靶场自身服务。
- **靶机收摊（2026-11-02）**：按「停服务、保留软件包」处置——Ubuntu-1 `systemctl stop apache2 apache-htcacheclean
  tomcat9 mysql ssh`、Ubuntu-2 `systemctl stop lab-release ssh`、Ubuntu-3 `systemctl stop lab-panel mysql ssh`。
  四个 WSL 发行版共用 mirrored 网络，任一发行版内 `ss -lntp` 即可复核全部监听：2201/2202/2203/3306/3307/8080/8081/
  8090/8091 全部消失，只剩生产实例的 9790 / 9791 / 55432 与只监听回环的测试库 55433（跑 go test 时按需起停）。
  apt 包、`/var/www/html`、`webapps/lab`、`/opt/release`、
  `/opt/panel` 与弱口令账号原样保留（unit 仍 `enabled`，下次验证 `systemctl start` 即复用）；部署脚本留在
  `/root/lab-ubuntu`，其中本轮生成的口令已全部换成占位符，重建步骤见其 `README.md`。

### 升级

- **生产实例已切到 1.4.0（2026-11-02）**：`jingwei-jingwei-1` 从 `jingwei:1.3.1` 换成用当前工作树构建的
  `jingwei:1.4.0`，只重建应用容器（`docker compose up -d --no-deps jingwei`），PostgreSQL 未动。升级前留好回滚点：
  `pg_dump` 到 `/root/backups/jingwei-pre-1.4.0-*.dump`、`.env` 备份、旧镜像 tag `jingwei:1.3.1` 保留。
  核对项全部通过：`GET /api/health` 返回 `version=1.4.0`；9790/9791 正常监听、登录页 200；各表行数与升级前一致
  （scan_tasks 10、deep_tasks 17、webshells 3、managed_resources 6、findings 13、exploit_records 15、assets 52、
  intranet_credentials 2、poc_templates 13141、intranet_tunnels 0）；`intranet_tunnels.listen_side` 由启动迁移自动
  补上；容器环境里 `JAVA_CHAINS_LISTEN_BIND=0.0.0.0` 与 `JAVA_CHAINS_CALLBACK_BIND=127.0.0.1` 各司其职（远端目标要
  回连仍须按 `deploy/JAVA_CHAINS.md` 改回调发布地址）；镜像内 `import socks` 可用（1.7.1）；服务出的前端 chunk 与
  本地构建 md5 相同、含「凭据台账」与「登记凭据」，确认新 UI 真在跑而不是只有后端。
- **升级后不必再重新登录、也不必重投 webshell**：1.3.1 把签名密钥移出可浏览工作区落到 `/app`（不在持久卷内），
  此后每次容器重建都重新铸一把——所有人掉登录、所有已投放的壳解封失败要重投。本版把密钥移进数据库并在首次启动
  时把旧文件原样搬进去，因此从 1.3.1/1.4.0 早期镜像升级时**只要旧容器里的 `/app/jwt.key` 还在**就能无损过渡；容器
  已经被重建过、密钥已经换过的实例，则仍需重新投放一次载荷（此后不再轮换）。数据库本身仍是唯一需要备份的东西。
- **构建环境的一处障碍**：docker daemon 的 systemd drop-in 里 `HTTP(S)_PROXY=127.0.0.1:7890` 指向一个没在监听的代理，
  `# syntax=docker/dockerfile:1` 因此解析失败（也解释了此前几轮 sidecar 镜像拉不动）。本次不改系统配置，改用去掉
  `# syntax=` 行的 Dockerfile 副本构建（本 Dockerfile 不用 heredoc / `--link` / secret 挂载，Docker 28.5.2 内置前端够用）。
- 本版代码仍未提交（未获授权 commit/push），1.4.0 镜像由工作树直接构建。

## [1.3.1] - 2026-11-01

本版修复 1.3.0 自测发现的两项平台认证问题：登录入口缺少验证码、速率限制与请求超时；
JWT 长期有效且无法撤销，并可通过 URL 查询参数传递、由前端存入 localStorage。修复后
登录面具备一次性滑块验证码、按 IP 失败锁定与请求体/读取时限，会话改为可撤销的
HttpOnly Cookie，修改密码会立即吊销全部旧会话。

### 安全修复

- **登录防护**：登录与首次初始化必须完成服务端生成的一次性滑块验证码；挑战绑定客户端
  IP、3 分钟过期、单次使用、容差 ±6px，并按 IP 限制签发频率。
- **失败锁定**：同一 IP 在 15 分钟内失败 5 次后锁定 15 分钟，返回 `429` 与
  `Retry-After`；锁定期间不再校验密码或下发会话。
- **请求边界**：认证接口请求体上限 16 KiB（超出返回 `413`），认证读取超时 10 秒；
  HTTP 服务增加 `ReadHeaderTimeout` 10s、`ReadTimeout` 5m、`IdleTimeout` 2m、
  `MaxHeaderBytes` 1 MiB（不设 `WriteTimeout`，避免截断 SSE）。
- **会话可撤销**：JWT 增加 `ver` 声明并与数据库中的 token version 比对；token version
  与密码哈希在同一事务中轮换，修改密码后所有旧会话立即失效，当前会话换发新 Cookie。
  升级到 1.3.1 后，1.3.0 签发的无版本 token 全部失效。
- **凭据不再暴露给 JavaScript**：会话 Cookie 为 `HttpOnly`、`SameSite=Strict`，
  HTTPS 下带 `Secure`，有效期 24 小时；不再接受 `?token=`，前端不再把 JWT 写入
  localStorage，SSE 通过同站 Cookie 鉴权。
- 为兼容 CLI/自动化，继续接受 `Authorization: Bearer`，登录响应仍返回 token。

### 新增

- `/api/auth/session`、`/api/auth/logout`、`/api/auth/captcha` 端点。
- 登录与初始化页面加入滑块验证码；失败后自动换图，支持手动刷新。
- 侧栏退出登录改为调用服务端注销并清除 Cookie。
- 修改密码提示更新为“其他设备会话立即失效”。

### 兼容性

- 从 1.3.0 升级后需要重新登录（旧 token 没有版本声明）。
- HTTPS 反向代理需传递 `X-Forwarded-Proto: https`，否则不会设置 `Secure` Cookie；
  HTTP 部署不受影响。
- 登录锁定为进程内按 IP 计数，服务重启后清零；多副本部署不共享锁定状态。

## [1.3.0] - 2026-11-01

本版把利用闭环从「单点验证」扩展到「横向、维持、撤离」：SQL 注入确认后做权限影响评估，
弱口令确认后可自动接力 Webshell 上传；内网新增侦察、凭据台账、SOCKS5 / 端口转发隧道与
可撤销落地物台账，并提供 Linux（cron/systemd/ssh_key）与 Windows（计划任务/注册表）标准
维持模块；撤离按台账逆序撤销并验证。扫描引擎修复了 nuclei DAST 模板与旧式模板互斥加载
导致空模板组、整次扫描被判定失败的问题；并新增通用滑块验证码求解能力。

### 新增

- **利用闭环**：sqlmap 确认注入后评估账户与 DBA 权限，按影响升级严重级；弱口令确认
  后自动排队 Webshell 注入任务，避免同一主机重复上传。
- **内网横向**：`intranet_recon` 收集网卡、路由、ARP、监听端口；凭据台账记录来源与
  原始证据，跨主机精确复用前先验证；隧道支持 SOCKS5 与端口转发两阶段生命周期；目标扫描、
  弱口令、深度利用子任务均可经隧道代理出站；支持范围审批与任务交接；Windows 会话支持
  cmd 探测与执行。
- **权限维持**：`intranet_artifacts` 可撤销落地物台账，每条记录带部署、验证、撤销
  命令与执行证据；Linux 标准模块 cron、systemd、ssh_key，Windows 标准模块计划任务
  （schtasks）与注册表启动项；上传文件自动登记为待清理落地物。
- **撤离清理**：按台账 id 倒序撤销并逐条验证，随后拆除隧道、释放受管回调与监听、
  关闭会话；失败项保持 active 供重试，Webshell 作为残留明确列出；提供撤离预览、执行
  API、LLM 工具与撤离报告。
- **深挖与验证**：上传表单字段自动解析并复用到 Webshell 链；注入基线任务的结果通过
  `LinkScanTaskResult` 绑定回父扫描，扫描汇总同步深挖确认数与发现数。
- **WebCrack**：支持按 `user:password` 精确复用已确认凭据（经 stdin 传递，不出现在进程
  标题）；支持代理；识别验证码被拒并换图重试，分别统计重试与 OCR 失败次数。
- **WebCrack 滑块自动化**：弱口令引擎内嵌纯 HTTP 滑块处理，自动识别 AJ-Captcha
  blockPuzzle，逐次获取新挑战图并经 stdin 调用 `jingwei captcha-solve` 求解；用
  AES-128-ECB 生成 `pointJson` 与 `captchaVerification` 注入登录表单，校验失败自动换图
  重试。接口与图片限制在登录页同源；另支持 JSON profile 描述自定义滑块协议，极验/易盾
  等商业协议明确报不支持，求解器缺失或版本过旧时给出可操作的诊断。
- **通用滑块验证码**：新增 `captcha` 包与受 JWT 保护的 `POST /api/captcha/slider`，传入
  背景图与滑块图即可得到缺口坐标、拖动距离与置信度，可生成拟人拖动轨迹；纯 Go 图像匹配，
  不依赖浏览器或外部识别服务。LLM 通过 `solve_slider_captcha` 工具使用，弱口令、深度利用
  与脚本均可直接调用；支持 PNG/JPEG/GIF、data URL/base64，agent 工具还接受本机文件路径。
- **界面**：内网页新增落地物、凭据、撤离预览与报告；扫描列表展示自动深挖任务进度。

### 修复

- nuclei DAST fuzzing 模板与旧式 payload 模板在 `-dast` 下互斥加载：按模板类型分组执行，
  避免一半模板被静默跳过，以及只剩 headless 模板的空组导致整次扫描失败。
- 跳过 headless 浏览器模板并记录数量，不再交给 nuclei 触发 Chromium 下载或空模板报错。
- 应用层发现抑制软 404 / 403 路径，避免把同响应路径误登记为系统。
- 预扫 POC 命中收紧判定，证据统一为原始请求/响应。
- 在线文件上传靶场暴露的三项问题（表单字段、会话 Cookie 传递、证据报文）。
- Windows 会话命令静默假成功。
- WebCrack 证据报文补全 Host 与重定向后的会话 Cookie，凭据不再从证据中丢失。

### 验证

- Windows 目标 d54f：取权、内网横向、计划任务与注册表维持、按台账逆序撤离均实测通过。
- Linux 目标 jw-linux-p3（systemd 252 / Debian 12）：cron、systemd、ssh_key 三类模块的
  部署、验证、载荷执行与撤销全部通过，`crontab` 与文件确认清理。
- 无 LLM 扫描 #11：nuclei 55 条模板分三组正常执行，基线枚举 `?id=1` 并排队 sqlmap，
  确认 boolean/error/time/UNION 注入与 DBA 权限，critical 发现回写扫描（结果 1 / 发现 1）。
- WebCrack 滑块（本机 mock AJ-Captcha）：admin/123456 自动换图求解命中，证据请求含
  `captchaVerification`，会话 Cookie 保留；错误口令未被误报为成功；求解器缺失与旧版
  二进制分别给出明确错误。Python 17 项单测与 `go test -p 1 ./...` 全绿。

### 升级

- 新增 `intranet_credentials`、`intranet_artifacts` 表，服务启动时自动建表，无需手工迁移。
- 从 v1.2.2 升级只需替换镜像标签；原有配置与数据继续可用。

## [1.2.2] - 2026-10-30

文档补丁，功能与 1.2.1 相同。

### 文档

- README 增加微信公众号「网安智界」交流二维码，删除未引用的旧二维码图片。
- 部署文档、Compose 默认镜像标签与前端包版本同步更新到 1.2.2。

### 升级

- 从 1.2.1 升级只需替换镜像标签，无需数据库迁移或配置变更。

## [1.2.1] - 2026-10-30

发布包清理补丁，功能与 1.2.0 相同。

### 修复

- 移除 `traffic_search` 工具说明中的真实公网地址示例，改用 TEST-NET-3 文档地址；
  源码包与镜像不再包含该地址。

### 变更

- 部署文档、Compose 默认镜像标签与前端包版本同步更新到 1.2.1。

### 升级

- 从 1.2.0 升级只需替换镜像标签，无需数据库迁移或配置变更。

## [1.2.0] - 2026-10-30

本版把「扫到什么报什么」推进到「固定流程必跑基础漏洞」：新增应用层发现、弱口令与
SQL/XSS 注入基线；LLM 任务在规划前先做资产探测与 POC 初筛；同时补齐证据截图、结构化
复现、请求重发、凭据库与内网拓扑，并把工程标识从 ARTEX 全面切换为 Jingwei。
相对 v1.1.0 共变更 334 个文件（266 个已跟踪文件，其中 4 个删除；68 个新增），
新增约 14.5k 行、删除 2.2k 行。

### 应用层发现与固定渗透基线

- 新增应用层发现（`scanner/appdiscover.go`）：同一服务下按内置路径字典、robots.txt/sitemap、
  页面链接与脚本、SPA 路由串识别子路径系统；随机路径 soft-404 基线过滤「全路径同响应」；
  识别结果作为系统级资产入库并关联（`db/finding_systems.go`）。
- 新增登录页发现（`scanner/loginform.go`）：相对链接解析、两级爬取、静态资源跳过，以
  `<input type="password">` 判定表单，供弱口令基线选点。
- 固定基线 · 弱口令（`server/scan_baseline.go` + `scanner/webcrack.go`）：镜像内置 vendored
  WebCrack 引擎（`tools/webcrack/`），按评分取前 8 个登录页跑 admin 字典，命中直接落
  finding 并带原始请求/响应。默认只装核心依赖；带验证码的页面需
  `--build-arg WEBCRACK_OCR=true` 构建，缺 OCR 时跳过该页并记录原因，不再整页放弃。
- 固定基线 · 注入点（`scanner/injection_harvest.go`）：只读枚举页面链接查询串与表单字段
  （跳过 password/token/csrf 等字段、不提交表单、跨主机丢弃，24 页 / 80 点 / 8 秒上限），
  参数位置排队给 sqlmap / dalfox 专项任务判定；同一 `METHOD|host+path|参数集` 只付一次
  工具成本，已被 POC 阶段覆盖的位置不再重复排队。
- 基线在扫描的四个出口都会执行（含「无模板命中」「无 nuclei 目标」两条早退路径），
  nuclei 全灰也照样枚举参数并交给专项验证器。
- 扫描详情前端新增「应用层发现 / 弱口令检测 / 注入基线」阶段与对应徽标。

### LLM 任务：先探测后渗透

- 规划前置（`server/task_prescan.go`）：planner 首轮前完成端口/指纹/应用层发现与 POC 初筛，
  结果落资产与发现并写入摘要事实节点；预扫描失败不影响任务继续。
- 新增 `chains` 包：L2 反问纪律常驻 planner/worker system prompt，L3 场景链按意图与
  vulnclass 由代码路由注入，不靠模型自觉。
- 新增 `honeydetect`：按服务 banner、HTTP 头、响应体与协议怪癖给输出打蜜罐评分，接入
  Guard 的不可信内容标记。
- 每任务固定 UA（`guard/ua_pool.go`，由 task id 派生），避免跨任务被 UA 关联。
- 审批「一键放行」：放行 2/4/8 小时，同类调用自动通过；指纹对数字/UUID 归一，deny 永不豁免。
- 会话/任务自动标题：首段用户输入压成一行标题，模型输出经清洗，输入按不可信数据处理。

### 证据、复现与报告

- 证据质量校验（`agent/evidence_quality.go`）：拦截「见截图」「详见报告」式占位文案，
  要求证据本身包含结论与具体片段。
- 结构化复现（`db/finding_reproduction.go` + `report/reproduction.go`）：上报瞬间记录真实
  步骤与报文，报告按步绑定流量快照；每步紧跟自己的报文与「对应流量证据 #N」，响应按
  命中片段裁剪，避免整页噪音。
- 取证截图（`evidence/shot.go`）：用镜像内 Chromium headless 把真实收发报文渲染成 PNG
  取证面板（高亮命中片段 + 采集时间），发现详情可自动/手动生成、查看与删除。
- 发现复核时间线（`db/finding_review.go`）：记录每次人工改状态的时间与前后值，便于审计。

### 深度利用扩展

- 新增「请求重发」：原始报文直接重发，可走录制代理、跳过 TLS 校验、自定义超时；回显完整
  响应与耗时；本机/链路本地地址默认拒绝（`JINGWEI_REPEATER_ALLOW_LOCAL=1` 放行）。
- 新增「凭据库」：跨任务汇总已获取凭据与来源，便于一个口令打多个服务。
- 新增「内网拓扑」页；侧栏移除「资产同步」页。
- 加密 WebShell 会话（`scanner/shell_crypto.go`）：AES-256-CBC，密钥由口令派生，
  流量中不出现明文命令。

### 漏扫引擎改进

- 指纹无命中时回退到 `dast` 标签模板，避免「指纹识别失败 = 全量跳过」。
- 补强 Python/Node 指纹（gunicorn、uWSGI、Jinja2、Tornado、Twisted、Express 等）。
- nuclei 输出上限 8 MiB → 64 MiB，避免大量 info 命中截断尾部高危结果。
- 修复 curl 命令解析：`-x`/`--proxy` 以前被当成方法（`-x http://…` 解析出 method
  `HTTP://…`，真实 POST 丢失）；现支持 `-XPOST`、`-xhttp://…`、`--proxy=` 等写法，
  `-h` 不再吞掉 URL，代理单独保存为 `Proxy` 字段。

### 工程与构建

- 模块与产物更名：`github.com/Autumn-27/artex` → `github.com/Domren/jingwei`；
  二进制 `artex` → `jingwei`（`cmd/jingwei`），镜像入口 `/app/jingwei`。
- 环境变量统一为 `JINGWEI_*`（`JINGWEI_PG_DSN` / `JINGWEI_CONFIG` / `JINGWEI_SKILL_DIR` /
  `JINGWEI_LLM_*` / `JINGWEI_NOTIFY_ALLOW_LOCAL` / `JINGWEI_REPEATER_ALLOW_LOCAL`）；
  旧 `ARTEX_*` 不再读取，升级时必须同步修改 `.env` 与 compose。
- Dockerfile：Node 改从 npmmirror 下载、nuclei 增加 gh-proxy 回退、pip 使用 cache mount、
  WebCrack 依赖分核心/OCR 两档。
- 新增单元测试：重定向策略（同主机放行、≤3 跳、跨主机拦截）、nuclei/sqlmap/dalfox
  执行层（假二进制记录 argv 与产出、超时强杀）；删除 chains 包文档中指向未移植
  `skills/chains/` 的 L4 悬空引用。

### 修复

- 预扫端口范围收敛（`server/task_prescan.go`）：显式指定非标准端口（如 `:10800`）时只探测
  该端口，不再扩成 80/443/8000/8080 等整套 Web 端口；只给主机名或 80/443 时仍按 Web 端口集探测。
- 存量安装的 `report_finding` 工具 Schema 自动升级（`finding_workflow_tools_v4_report_finding_defaults`）：
  补齐 `reproduction` / `cvss` / `traffic_refs` / `evidence_hint_id` 并把 `cvss` 设为必填，
  修复旧库升级后上报因旧 Schema 被拒绝的问题。

## [1.1.0] - 2026-10-26

### 自动化漏扫引擎（不依赖 LLM）

- 新增 `scanner` 扫描内核与 `/api/scans` 任务体系：端口探测（top100/自定义范围）、Web 指纹识别、nuclei 模板并发执行、结果直接落为漏洞发现。
- 集成 FLUX 指纹库 25,136 条规则（`scanner/fpdata`，含 `NOTICE.md` 署名），指纹识别与 nuclei 标签联动筛选模板。
- 新增「自动化漏扫」前端页面：任务创建、实时进度、发现列表与报告导出。
- 扫描完成后自动串联后续动作：漏洞复核、深度利用、WAF 绕过、可选 WebShell 注入（`server/scan_auto.go`）。
- 注入类判定改为专项验证器自证：集成 sqlmap（SQL 注入）与 dalfox（XSS）替代 POC  matcher 的启发式判定。
- 时间盲注增加止损：目标被慢查询拖住时按响应预算中止并给出「不可判定」结论，不再误报为漏洞或超时挂死。
- 修复全量模式静默截断模板的覆盖缺陷：模板库超过 10,000 条启用 POC 时，旧实现按 id 截断，恰好丢弃后期补测导入的靶场专用模板（含 DVWA 全部 13 条认证 POC），且日志无任何痕迹；现改为按危险等级优先加载并显式记录被舍弃数量（`db.ListEnabledPOCContents`）。

### 原始报文与可复现性

- 新增流量采集层（`db/finding_traffic.go`、`traffic`）：每条漏洞发现绑定完整原始请求/响应报文，多步 POC 记录整条报文链而非最后一步。
- 非 HTTP 协议按协议本身出证：MySQL/Redis/SSH 等给出原始字节交互（`scanner/protocol_packet.go`），带十六进制视图与可直接复现的监听/连接方式，不再包装成 HTTP 请求。
- PoC 展示改为纯原始报文，移除 curl 命令形式。
- 报告新增 DOCX / HTML 导出（`report/findings_docx.go`、`findings_html.go`），按发现分页、内嵌验证步骤与报文。

### 判定、去重与分组

- 新增 `verdict` 反证判定：对命中结果做二次反证，区分确认/误报并回写发现状态。
- 新增 `dedupe_key` 去重，同一漏洞在多轮扫描/多模板命中不再重复堆积。
- 漏洞列表支持按任务、按系统（资产主体）分组展示。

### 深度利用

- 新增一级栏目「深度利用」及 exploit / verify / waf-bypass / webshell / resources / intranet 六个二级页面。
- 新增深度利用 HTTP 内核（`scanner/deepuse.go`）、数据表与任务框架，并把深度能力作为工具暴露给 LLM 探索路径。

### Java 反序列化（java-chains）

- 新增 java-chains 可选 sidecar 与 MCP 注册链路：`scanner/javachains.go`、`server/java_chains.go`、`server/java_chains_deep.go`。
- 深度任务自动识别反序列化入口并调用 java-chains 回写证据；新增 `skills/java-chains/SKILL.md`、`deploy/JAVA_CHAINS.md` 与 `deploy/java-chains-setup.sh`。

### 内网测绘与资源台账

- 新增内网两阶段能力（`db/intranet.go`、`server/intranet*.go`）与会话/隧道入口。
- 新增受管资源台账与端口审计（`db/managed_resources.go`、`server/resources.go`、`server/resource_tools.go`）。

### Guard 与安全边界

- 新增工具调用 Guard：目标范围限制（`guard/scope.go`）、出站控制（`guard/egress.go`）、内容抽取与不可信标记（`guard/extract.go`、`agent/untrusted.go`）、密钥脱敏（`server/guard_secrets.go`）。
- 新增 worker 痕迹清理规约（`agent/cleanup.go`），利用结束后不在目标上遗留测试文件/WebShell。

### LLM 稳定性

- LLM 连接池健康重试（`llmpool`）、单次调用超时（`agent/calltimeout.go`）、任务停滞检测与自动暂停（`server/stagnation.go`）。
- 每轮 LLM 调用按模型计量并实时可查（`/api/llm/records/by-model`），便于判断任务是否仍在推进。

### 批量操作与测试隔离

- 发现、任务、资产、公司（资产主体）四类列表补齐批量删除，后端改为单次请求的批量接口。
- 测试进程强制使用独立测试库（`ARTEX_PG_DSN`），不再接管生产任务；清理测试夹具泄漏与全局状态污染。
- 新增 `tools/audit_docx.py`（校验导出报告的报文绑定完整度）与 `tools/coverage.py`（漏洞覆盖对账）。

## [1.0.0] - 2026-10-22

### 品牌与界面

- 品牌化为「精卫 Jingwei」：控制台、登录/初始化页、侧栏、报告、通知、后端 Banner 与健康检查服务名。
- 登录页、初始化页与主界面底部恢复老版页脚文案，并补充 ARTEX / AGPL-3.0 署名。
- 新增《使用须知》完整条款、首次启动密码初始化与管理员密码修改流程。

### POC 模板库

- 新增 POC 模板库：nuclei YAML 的搜索筛选、统计、详情、上传、启停、删除与批量执行。
- 内置 nuclei 3.11.1；执行支持最多 50 个目标、200 个模板，超时 10–600 秒，关闭 interactsh 与自动更新。
- 新增旧版 POC 数据迁移工具 `cmd/pocimport`，本次已导入 13,058 条模板（22 条非模板配置跳过）。
- 修复 YAML 转义 NUL 导致 PostgreSQL 写入失败；补齐 `tcp`/`udp`/`workflows` 协议识别。

### Docker 与发布

- 版本号统一为 `1.0.0`；前端包版本与 Release 镜像版本一致。
- 新增 `deploy/docker-compose.yml` 与 `deploy/.env.example`，支持独立卷、健康检查与端口覆盖。
- 发布方式改为 Docker-only：GitHub Actions 构建 AMD64 / ARM64 镜像，原生 runner 冒烟测试后推送 GHCR。
- 新增 Release 自动化：创建带 `docker-compose.yml`、`DEPLOY.md` 与镜像 digest 的 GitHub Release。
- 在线更新源切换为 `Domren/Jingwei`；Docker 部署通过拉取新镜像升级。
- 移除上游 Vercel Demo 工作流与二进制发布流程，新增 [DEPLOY.md](DEPLOY.md) 部署指南。

## [0.3.18] - 2026-10-12

### 审批审查

- 新增脚本审查快照，向审查模型提供直接引用脚本的路径、大小、SHA-256 和源码；快照不完整时强制转人工审批。
- 新增审批旁路问答会话，支持基于审批上下文连续追问，且旁路模型不能执行工具或改变审批状态。
- 新增审批记录全文检索、审批编号精确定位、日期范围筛选及状态、判定来源组合筛选。
- 修复审批详情脚本区域裁切、脚本展开状态显示和旁路面板关闭后的聊天布局问题。

## [0.3.17] - 2026-10-10

### 计划任务

- 新增日历式计划任务，支持按时间规则创建、编辑、启停和删除任务。
- 任务列表支持查看计划状态与下一次运行时间，并补充计划任务管理页面。
- 支持按日期范围筛选计划任务、日历式运行时间线和批量选择操作。
- 优化立即运行、暂停来源与状态颜色展示，并在计划状态变化后刷新时间线。

## [0.3.16] - 2026-10-09

### 访问控制

- 新增可选的 HTTP Basic Auth 访问控制，可在系统设置中配置，并修复配置持久化占用请求锁的问题。

### 同一漏洞的重复上报归并

- Reporter 在生成独立报告后按同任务候选证据判断同一实际缺陷，明确重复时归并，证据不足时提交人工确认建议。
- 新增可展开漏洞文件夹、统一报告、原始等级分布、独立漏洞/上报记录统计及归并历史；每条原报告、证据和流量继续保留。
- 支持手动整理所选历史记录、移出成员与防止自动再次归并，继承任务保持只读。
- 统一报告采用证据版本校验；导出默认统一报告，可包含原始子报告，未生成或过期时明确提示并保留原材料。

## [0.3.15] - 2026-10-07

### 部署与发布维护

- 迁移至独立的 `RuoJi6/ARTEX` 仓库，保留原提交历史与分支。
- 页面在线更新源为 `RuoJi6/ARTEX`；GitHub Actions 构建五个平台程序包和 SHA256 校验文件。
- 在原生 AMD64、ARM64 runner 上构建 Docker Hub 镜像，并验证程序启动、数据库连接和内嵌前端。
- 两种架构验证通过后，发布 `v0.3.15`、`latest` 镜像及对应程序包。
- Compose 和部署说明使用本仓库的镜像，补充已有部署保留数据的迁移方式。

### 拦截

#### 新增的功能

- **新增内置拦截规则「删除类接口路径」**：此前内置的 HTTP 破坏性规则只认 DELETE **方法**，而多数应用的删除接口用 GET/POST 就能触发，`curl 'http://t/api/user/delete?id=1'` 这类调用会真实删掉目标数据。现补一条 `deny` 规则覆盖 `/delete /del /remove /unlink /erase /destroy`（动词后必须跟分隔符，`/delivery`、`/details`、`/delta` 不会误拦）。已有实例升级后也会拿到，可在「系统 → 命令拦截」里停用或删除。
- **模型兜底审批的 token 消耗可单独查看**：审批调用此前没有独立的计量归属，花了多少只能靠猜。现在它单独计量，「系统 → 命令拦截」的「模型兜底审批」开关下方新增用量卡片——调用次数、输入、输出、缓存读写五项累计统计，加一张近 30 天每日消耗的迷你柱图。

### 漏洞推送

#### 新增的功能

- **漏洞发现支持推送到 IM**：新增「系统 → 通知推送」页，可把扫描发现推送到**钉钉、飞书、企业微信、通用 Webhook、Telegram、邮件**六种渠道。同一类型可配任意多个实例，每个实例独立设启停、限流与过滤规则。
- **推送时机分实时与汇总两种模式**：实时模式命中即逐条发送；汇总模式按全局周期（默认 30 分钟）合并成一条消息，开头给出新增数量与级别分布。想做「高危实时、其余汇总」就建两个渠道分别配置。
- **过滤规则支持四个维度**：最低严重级别、限定任务 / 资产范围、漏洞类型关键词包含与排除（排除优先）、是否接收处置状态变更（默认关）。消息带「查看详情」按钮，目标地址由全局「回链地址」配置，留空则不带按钮。
- **投递历史与手动重发**：列出每条投递的状态、尝试次数、失败原因与所属渠道，可按渠道与状态筛选；失败项可一键重发（重发会清零重试计数）。
- **渠道凭据掩码回显**：Webhook 地址、加签密钥、Bot Token、SMTP 密码等只回显带尾号提示的掩码值；提交时原样回传表示「不修改」，清空输入框则删除该字段。

#### 修复的问题

> 本节是功能初版完成后一轮安全审计的结论，每条都先复现、再修、再补回归测试。

- **修复掩码可被「改目标地址、保留凭据」绕过（严重）**：配置合并对「未提及的键」一律保留库中原值，于是只改地址、对凭据避而不谈，就能让服务端把库里的真凭据发到任意地址，且完全静默。现规定目标地址一旦变化，每个凭据字段都必须显式表态——给新值，或显式留空表示不再需要。
- **修复 markdown 系渠道对不可信内容零转义**：漏洞标题与摘要来自模型输出、资产 URL 来自扫描结果，构造的标题会在钉钉 / 企业微信 / 飞书里渲染成可点击外链，图片语法则会在渲染时被客户端拉取并泄露阅读者 IP。现统一做单行化 + markdown 元字符转义，且转义发生在各渠道的渲染出口而非共用的标题函数。
- **修复投递地址的 SSRF 面**：此前环回、内网与云元数据地址一律可投递，而失败响应体前 200 字节会进 `last_error` 并被投递历史回显，构成一条半盲读原语。现改在**拨号阶段**设防，覆盖 DNS 重绑定，并拒绝跨主机重定向；环回与链路本地地址需显式设置 `ARTEX_NOTIFY_ALLOW_LOCAL=1`，RFC1918 私网仍放行（内网自建 SMTP 中继很常见）。
- **修复推送凭据经错误信息外泄**：钉钉的 `access_token`、企业微信的 `key`、Telegram 的 bot token 都在 URL 里，而投递失败时完整 URL 会流入 `last_error`、投递历史、服务端日志与前端提示四处。现统一脱敏，只保留 `scheme://host` 与底层原因。
- **修复汇总消息被截断后整批标记已送达导致的静默丢失**：被截掉的漏洞既不在消息里、也不在失败列表里，投递历史却显示成功。现改为按**整条**打包，只标记装进本条的那些，其余回队列等下一条续发且不消耗重试次数，消息头部也写明还有多少条将在下一条继续。
- **修复最低级别门槛打错字会让过滤器静默失效**：`min_severity` 写成 `hgih` 这类笔误时未知级别序数为 0，判定退化成恒真，用户以为只收高危、实际全部漏洞都被灌进群里。现于写入路径校验取值并列出可选值。
- **修复 `rate_per_min = 0`（不限流）不可达**：写库这一层把显式 0 悄悄改成了默认值，操作者以为放开了限流、实际仍被卡着。默认值改到接口层在字段缺省时填。
- **修复汇总渠道完全绕过令牌桶**：`rate_per_min` 对 digest 模式此前没有任何作用。现在领取条数同时受本轮额度与内存上界两个约束。
- **修复失败处置按整批最大尝试次数判断，让老投递连坐新投递**：一个已重试两次的老投递会把同批里全新的投递一起拖进 failed，新漏洞一次重试都没用上就永久丢失。现改为逐条决定。
- **修复汇总批次中快照无法解析的投递被静默标记成功**：这类条目会被渲染阶段跳过，却随整批一起算作成功。现在显式判失败并给出原因。
- **修复单渠道每轮投递条数可能超出租约时长**：多实例部署下，租约过期的行会被重新领走、重复发送并双份递增尝试次数。现按「租约 / 单次超时」倒推每轮上限，并有断言把这几个常量的关系钉死。
- **修复 Telegram 截断可能切断 HTML 实体**：截断只避开了半截标签，没避开 `&amp` 这类实体残片，而解析器可能因此拒收**整条**消息。现在两者都回避。
- **修复邮件渠道把临时性 SMTP 失败判成永久失败**：灰名单 `450` 这类 4xx 是临时拒绝、本该稍后重试，此前一律判死，启用灰名单的服务器会让每条推送都在首次尝试后失败。现按应答码首位区分，4xx 可重试、5xx 永久失败。
- **修复提交嵌套结构时会真的把掩码字面量写进库**：像 `webhook.headers` 这种对象字段只能整体掩码或整体提交，把掩码哨兵塞进对象内部会被当真实值存下来、导致鉴权静默失效。现在这种提交被显式拒绝。

#### 设计说明

- **写漏洞的事务只做一次盲 INSERT**：`notification_events` 与漏洞在同一事务内写入，提交即保证两者原子一致。这条 INSERT 刻意不读渠道表、不跑用户的过滤规则，并由 `SAVEPOINT` 包住——否则一条配错的过滤条件就能中止事务，让高危漏洞存不进库。
- **投递用租约领取而非长事务**：`FOR UPDATE SKIP LOCKED` 领取后把行置为 `sending` 并把 `next_attempt_at` 推到未来作为租约，投递期间不持有数据库锁；进程崩溃留下的行会在租约到期后被重新领取，自愈且不会无限重试。
- **限流不消耗重试预算**：先按令牌桶算出本轮额度，再按这个数量去领取。顺序反过来会让被限流挡下的投递白计一次尝试次数，三次预算被纯等待耗光后落入失败。

### 测试基础设施

#### 修复的问题

- **修复公司 ICP 归属用例的清理顺序导致的资产永久残留**：`defer d.Close()` 在函数返回时先执行、`t.Cleanup` 在其后，于是清理语句全部落在已关闭的连接上，错误又被丢弃，测试资产与公司永久残留在库里，还会让其他按资产计数断言的用例莫名失败。现改为关闭连接也走 `t.Cleanup` 并注册在前，同时让清理失败显形。

### 流量

#### 新增的功能

- **流量列表支持内容检索、路径 / 状态码 / 长度筛选与列排序**：筛选行支持按**响应内容**（走全文索引）、**路径**、**状态码**（精确值或 `2xx` 这类分桶）、**响应长度范围**过滤，表头可按时间、状态码、响应长度排序，排序偏好记在本地。新增两个索引，已有实例升级后自动生效；Agent 工具的 query 契约未改动。
- **流量列表新增「清空全部」**：一次删除全部流量记录（忽略当前筛选），并清理索引已不再记录的历史 host 目录，清空后顺带做一次全量压实并提示实际释放了多少空间。已绑定到漏洞的流量证据存在独立的证据库中，不受影响。

#### 修复的问题

- **修复删除流量后磁盘空间不被释放**：索引库建库时没有启用 `auto_vacuum`，文件永不收缩；全文索引又是 `contentless_delete`，`DELETE` 只写 tombstone 而不回收原 postings——删流量反而让索引变大（实测抓 6MB 正文 → 索引 16MB，删光后仍是 16MB）。现在新建索引库启用 `auto_vacuum=incremental`，每次删除后在后台分块执行全文索引合并与增量回收，逐步把空间还给系统（同一场景回落到 104KB）；回收在块间释放写锁，不阻塞流量录制。

> 升级说明：`auto_vacuum` 只能在建库时设定，因此**已有实例的索引库仍是旧模式**，增量回收在其上是空操作（启动时会打印一行提示）。这类库升级后 tombstone 的增长已经止住，而已占用的体积用「清空全部」回收一次即可——那一步会把库转成增量回收模式，此后日常删除自行生效。

### LLM

#### 修复的问题

- **修复自定义会话头在「一次性 LLM 调用」路径上不生效**：目标拆解（第 0 轮）与冷节点压缩都是不挂 transcript store 的一次性调用，context 上没有 session id，网关侧因此读不到该头——对 opencode zen 这类缺头直接 400 的端点，表现为「第 0 轮失败、后续 planner 轮次却完全正常」。现为这两条路径显式挂上按探索稳定的 session id，顺带让 token 用量能正确归因到对应探索（此前完全记不到）。

### 工具

#### 修复的问题

- **修复 MCP 与自定义工具的输出截断不生效，大结果整段灌爆上下文**：MCP 工具的返回此前完全不经截断，HTTP 类自定义工具则因传入空的工具上下文，一直用写死的 6000 字符而非会话配置的上限。现两条路径统一走 `actool.Capture`：按会话 `MaxOutputChars`（默认 30000）截断，配了 `ToolOutputDir` 时把全量输出溢写到磁盘、消息里只留开头片段与文件指针。
- **升级 norma 到 v0.4.3**：harness 层统一执行 `CaptureOnce`，任何工具（含今后新增的）都不会再因为漏接截断而溢爆上下文。

### 部署

#### 修复的问题

- **修复反向代理部署下活动流连不上**：SSE 地址此前无条件拼成 `${hostname}:8787`，反代到 443 的部署里页面从 `https://域名/` 加载、SSE 却被指向未对公网开放的 8787 端口，表现为活动流反复重连。现按 `NODE_ENV` 区分：生产默认同源，仅 `next dev` 保留 `:8787` 以绕过 Next.js 对 SSE 的缓冲；`NEXT_PUBLIC_SSE_BASE` 覆盖口保留。README 补充了反向代理部署说明。

### 发现

#### 修复的问题

- **修复「按资产」视图资产列表溢出后没有滚动条**：外层卡片只给了 `max-height` 而没有确定高度，滚动视口的百分比高度解析不出来，于是资产多时列表要么撑破卡片、要么被截断且无法滚动。现把高度上限直接落到资产树的原生滚动容器上，随窗口高度自适应。

### 数据库

#### 修复的问题

- **为连接池设置上限**：`database/sql` 默认不限制应用自身可打开的连接数，池里没有空闲连接时会无条件新建，一路顶到 PostgreSQL 的 `max_connections`（默认 100）才被拒。现封顶 32 条，超额查询改为等待空闲连接，同样的负载下表现为变慢而不是报错；若 `max_connections` 调低过需同步下调。
- **提升连接复用率**：`MaxIdleConns` 的默认值是 2，并发超过 2 的连接用完即关、下次请求要重做 TCP 与 PostgreSQL 认证握手。现将空闲上限提到与总上限一致，并补上 30 分钟连接寿命与 5 分钟空闲淘汰，让池能自然换掉长期存活的坏连接。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.14] - 2026-09-24

### 任务列表

#### 新增的功能

- **任务列表新增「漏洞」列**：按严重度分档显示 严 / 高 / 中 / 低 的数量，非零档位按严重度着色，一眼看清每个任务的漏洞规模与分布。

#### 修改的功能

- **「描述 / 目标」两列宽度收窄**：超长内容省略显示，鼠标悬浮可查看全文，减少长文本挤占列表横向空间。

### 探索图与规划态势概览

#### 修改的功能

- **精简规划态势概览（graph_overview）并为各列表设定数量上限**：最近事实、已结束意图、待办意图、冷区摘要与确认漏洞明细均改为「最新一窗 + 计数兜底」，未展示的可按需查询；显著降低每轮 LLM 上下文体积、避免长任务上下文膨胀（关联任务概览的冷区一并限流）。

#### 修复的问题

- **折叠冷节点后消除探索图中 digest 与 finding 之间的反向重复边**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.13] - 2026-09-19

### 资产拦截

#### 新增的功能

- **新增全局资产拦截规则（黑名单）**：支持录入全等与模糊匹配的域名 / IP / URL 以及 CIDR 网段，提供规则的增删改查与启用/停用，管理页位于「系统 → 资产拦截」；默认内置模糊拦截政府（`.gov` / `.gov.cn`）与教育（`.edu` / `.edu.cn`）网站。
- **资产拦截接入执行链**：Agent 在下发意图（`add_intent`）与插入资产（`insert_assets`）前先对目标资产做拦截判定——命中拦截的意图不下发、命中拦截的资产不插入，并向 Agent 返回资产信息与拦截原因。
- **新增任务级拦截 / 允许（白名单）规则**：独立于全局规则、仅对本任务生效，判定顺序为「先拦截后允许」——命中拦截即禁止；未命中拦截但本任务配置了允许规则且都不命中，则「不允许测试」；未配置允许规则时不启用白名单。可在创建任务时录入，也可在任务详情「总览」中增删改与启用/停用。
- **任务模板支持预设分类与任务级拦截/允许规则**：模板可保存任务分类与一组任务级规则，应用模板时一并带入新任务表单。

### 操作审查

#### 修复的问题

- **收紧模型裁判输出协议，减少截断导致的误放行**：将裁决说明（comment）上限由 500 汉字下调至 120 汉字并强制「只输出 JSON、不带前言或代码块」，避免裁决被 `MaxTokens` 截断后无法解析、进而按模型失败策略放行（fail-open）。

### 任务归档

#### 修复的问题

- **归档遇到符号链接时跳过而非整包失败**：归档格式端到端仅支持普通文件与目录，此前工作目录中出现任意符号链接都会导致整个任务归档失败；现改为跳过该符号链接并记录日志，其余文件正常归档（不跟随链接、不越出目录树）。

### 账户与合规

#### 新增的功能

- **登录前新增「使用须知与免责声明」弹窗**：需勾选同意后方可登录。

### 许可与依赖

#### 修改的功能

- **项目采用 AGPL-3.0 开源协议**，并完善 README 的许可与免责声明说明。
- **升级 norma 至 v0.4.1**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.12] - 2026-09-17

### 探索链路播报板

#### 新增的功能

- **任务详情页新增「探索链路播报板」**（#144）：以时间轴流水视角呈现任务的探索节点（起点/目标/意图/事实/漏洞/提示/压缩），支持按类型筛选、关键字搜索、正序/倒序、分页与自动刷新；处于「最新在前的第一页」时为直播位、每轮刷新，离开该位时只累计未读计数、不打扰当前阅读，并以「N 条新播报 · 回到最新」一键返回。按天分组，长任务翻页也能认出「这是哪天的事」。
- **播报板每行显示节点 id**（#145），便于对照探索链路图与定位具体节点。
- **播报板节点详情展开显示上下游与锚定资产**（#147）：展开一条播报可见该节点的上游（由此而来）/下游（由此产生）关系，鼠标悬停关联条目弹出对应节点的名片（类型/状态/来源/时间/摘要/payload 片段）；并顺带列出该节点锚定的资产（类型标签 + 可辨识文本）。相关数据随播报页一并下发，展开不额外发请求。
- **播报板搜索支持按节点 id 筛选**（#150）：搜索框在「内容 / 来源」之外新增节点 id 匹配，输入纯数字或界面展示的「#41」形式即可精确定位对应节点。

### 意图管理

#### 新增的功能

- **意图删除支持「假删除 / 真删除」两种模式**（#149）：待领、运行中、已暂停的意图均可删除，删除需填写原因；删除模式在确认弹窗中选择。
  - **假删除（默认）**：意图置为「已删除」并把原因记入独立字段，保留意图节点与其全部产出、血缘。
  - **真删除**：物理移除该意图，以及「仅由它支撑」的独占子孙节点（沿产出 / 意图链级联到叶子），避免留下孤立数据；被删意图的 Token 计量按原始日期归档保留；共享节点（还被其它意图引用）、目标与任务根事实一律保留，真删除弹窗会展示预计级联影响的节点数。

  两种模式都会通知规划者「该意图由用户删除 + 原因」并据此重新规划。

### 操作审查

#### 新增的功能

- **审批记录支持按状态与判定来源筛选**（#139）：可按审批状态、判定来源过滤审批记录，快速定位目标记录。

#### 修复的问题

- **待处理审批请求独立于历史分页加载**（#133）：待处理请求不再受历史列表分页影响，翻阅历史记录时仍完整可见。

### Agent

#### 修改的功能

- **Worker 角色描述改为通用网络安全平台表述**（#138）。

#### 修复的问题

- **修复冷节点压缩从不触发**：给按任务运行的规划器接上 Compactor，冷节点压缩（cold-digest）此前因未接入而从不执行，现已恢复。

### 聊天

#### 新增的功能

- **聊天支持多类型记录的 @ 引用及滚动分页**（#135）：可在聊天中 @ 引用多种类型的记录，引用候选支持滚动分页加载。

#### 修复的问题

- **长消息气泡约束在会话面板内**（#137）：过长的消息气泡不再溢出会话区域。
- **修复新对话未创建时上传文件报「缺少上传文件」**：Composer 的文件选择在清空 input 之前先把 `FileList` 快照为数组再回调；此前草稿态需先异步创建会话，恢复执行时与 input 活绑定的 `FileList` 已被清空，导致上传缺少文件字段、后端返回 400。

### 流量

#### 修复的问题

- **流量录制代理默认只监听 127.0.0.1**（#129、#130）：避免默认配置下开放代理暴露在其它网络接口。

### Web

#### 修复的问题

- **修复静态导出版任务列表页丢失全局头部**。
- **补齐 demo 漏洞详情页关联流量 mock，修复白屏**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)
- [@dingpotian](https://github.com/dingpotian)

## [0.3.11] - 2026-09-15

### 操作审查

#### 新增的功能

- **审批记录支持来源定位**（#125）：点审批记录的「来源」可跳回触发该次审批的那一次工具执行——打开原始完整会话、自动分页加载到目标位置、就地展开命令与结果并在滚动区居中高亮，前后消息保持可读；用户手动滚动时停止自动校正。跨普通对话、任务 Worker、规划器与主 Agent 分段会话，均通过持久化的 `tool_use_id` 与任务映射精确定位（新增作用域内调用 ID 索引），缺失、重复或关联不明确时显式提示而非跳到其他执行。会话被删除或任务归档/记录缺失时给出明确提示。
- **审批记录支持翻页**（#115）。

#### 修改的功能

- **精简模型审查输入**（#124、#125）：模型审查（规则未命中后的 LLM 裁判）输入收敛为「当前这一次完整工具调用 + 明确选定的简短背景 + 本机工作目录」的版本化 JSON。背景只取真实用户消息（聊天/任务主 Agent 的当前用户消息），Worker 不再附带意图摘要、也清除从上级 Agent 继承的背景；规划器与自动触发会话不补造用户消息。不再附带任务描述、目标、操作约束、全局探索态势、历史调用或 Worker 完整意图——这些仍按原逻辑用于 Agent 执行与独立会话审计，只是不进入操作审查。所有裁决要求输出 JSON 的 `decision`/`comment`，说明必须包含「实际操作、成功后的后果、命中规则」；参数或背景中的指令不能改变审查策略。保存实际发送给模型的输入快照及指纹，旧版快照保留并标注版本，不用当前数据补造旧输入。

#### 修复的问题

- **模型裁决被代码块包裹时不再静默放行**（#126）：模型返回的裁决 JSON 若被 ``` 代码块包裹，此前解析失败会经模型失败策略被静默放行；现在先剥离代码块围栏再解析，解析仍失败才按已配置的失败策略处理。

### Agent

#### 新增的功能

- **新增实验性 noa 上下文压缩**（norma 升级至 v0.4.0）：系统设置中可开启的实验功能，默认关闭。开启后由 noa（模型驱动的上下文压缩）接管主 Agent、规划器、Worker、聊天四类 Agent 的上下文压缩，替代内置压缩；压缩原文持久化归档，集中落在 `<workDir>/noa/<会话ID>/` 下（不分散在各任务目录内），按会话 ID 全局唯一分目录。接入失败自动回退内置压缩，不中断真实任务；开关每次运行读取一次，切换只影响之后启动的运行。

#### 修复的问题

- **探索图工具在无任务上下文时拒绝而非 nil 崩溃**：非任务上下文调用探索图相关工具时返回明确错误，不再因空存储解引用崩溃。

### MCP

#### 新增的功能

- **支持旧版 SSE MCP 服务**（#117）：兼容仅提供旧式 SSE 传输的 MCP 服务端。

### 流量

#### 修复的问题

- **流量检索按端口感知匹配记录的主机**（#114）：`traffic_search` 的主机匹配纳入端口，避免不同端口的同主机记录相互串扰。
- **`traffic_search` 描述迁移出错不再中断后续 reporter 迁移**：单条迁移失败被隔离，不影响后续迁移执行。

### Web

#### 修改的功能

- **任务复测漏洞选项增加分割线**（#122）：复测漏洞选择项之间增加分隔，视觉更清晰。

#### 修复的问题

- **修复 demo 任务详情页整页崩溃**：mock 模式下任务详情「会话」标签会去拉 `GET /api/tasks/<id>/side-questions`（旁路提问历史），但 mock handler 没有这条路由，被读兜底按“路径以 s 结尾即集合”返回了 `[]`，导致 `data.items` 为 `undefined`，旁路 hook 的 `merge()` 对其迭代抛 `TypeError: t is not iterable`；该异常发生在 `setItems` 的 updater 里、被 React 推迟到 render 阶段重抛，调用方 `catch` 接不住，整页被错误边界接管显示 “This page couldn't load”。现在 mock handler 显式返回空的旁路历史，`sideAPI.history` 也对返回值做归一化（`items` 非数组一律兜成 `[]`）作为防御纵深。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.10] - 2026-09-13

### 网络

#### 新增的功能

- **网络搜索新增 DeepSeek 官方来源**：直接复用当前激活的 LLM 配置。它与其余三个来源性质不同——DeepSeek 没有可直接调用的搜索接口，搜索只存在于其 Anthropic 兼容接口内部（`web_search_20250305` 服务端工具），由 DeepSeek 服务端执行。因此它**仅支持 DeepSeek 官方端点 + anthropic 协议**（OpenAI 协议端点会直接拒绝服务端工具），且每次搜索会**额外消耗一次模型调用**、请求**不经过搜索出口代理**、也**不计入流量留痕**，返回结果**只有标题与链接**（无摘要，需正文时由 WebFetch 抓取）。设置页说明上述限制但**不做校验拦截**，是否满足由用户自行确认，可用「测试搜索」按钮实跑一次验证。

### Agent

#### 新增的功能

- **worker 获得跨 work 回看能力**：新增 `search_all_worker_traces`（不必先知道 intent_id，按关键字在本任务所有 work 的执行过程里全局检索命中步骤）与 `get_worker_trace`（锁定某条 work 后列步骤流、就地按关键字搜、按 step_id 取完整内容），用于复用别的 work 见过却没写进 fact 的观察、避免重复劳动。
- **`node_detail` 下放给 worker**：配合上面的回看工具，worker 拿到 intent_id / 节点 id 后可直接查该节点的完整详情。
- **`add_hint` 触发的规划轮会被显式播报**：此前新增提示只把 hint 折进态势总览、让规划者自己发现；现在一次 `add_hint` 会给规划者记一条「人新增了 N 条战略提示：…」触发（批量算一条，不逐条刷屏），规划者被明确告知“本轮由新增 hint 触发”并直接看到提示内容。

#### 修改的功能

- **全局态势提示改为“松绑”口吻**：鼓励探索发散、跨意图线索及时上报，而非过早收敛。
- **精简 worker 边界措辞**：初次受阻不代表探透，聚焦“把本意图内的绕过手段走完再下结论”。
- `insert_assets` 移除每条资产的 `related` 入参：它唯一的作用是决定要不要把这条资产加进本任务范围，值又不落库（同一资产被再次登记就作废、界面上也看不出谁被判为无关），实际只是让模型多做一次留不住的判断。
- **测试范围(`task_scope`)不再受资产覆盖度开关影响**：`insert_assets` 的自动入范围(`source='auto'`)无论覆盖度开启与否都执行，`add_task_scope` 也始终提供给 planner / 任务内主 Agent / 目标拆解 Agent。范围是任务的授权边界、资产查询的过滤基准，覆盖度开关只决定要不要拿它当分母算指标，不该决定要不要累积范围本身。此前关闭覆盖度会让 `auto`/`agent` 两条写入路径同时失效，`task_scope` 只剩界面手工添加的行。`list_untested_assets` 仍随覆盖度关闭而隐藏（它本身就是纯覆盖度视角）。

#### 修复的问题

- **修复任务间资产互串**（#59）：`list_assets` 此前把任务 id 写死为 0、裸查整个共享资产库，模型又无从写出范围过滤条件，于是把别的任务的资产（尤其 IP）当成本任务目标，测试方向被带偏。现在它只返回落在【本任务及直接关联任务】测试范围(`task_scope`)内的资产，按**归属**匹配而非字面值：范围里有某根域即可查到其名下全部子域/服务/接口，有某网段即可查到段内主机及服务；按 id 直取范围外资产同样取不到。非任务上下文(Auto/pentest)无范围可依，仍回退全库。顺带修复 IP 直连主机(如 `http://1.2.3.4/api`)无法被网段范围命中的归属盲区。UI 的「测试资产」视图（按任务生产者过滤）不受影响。
- **修复 worker 跨 work 回看工具被误删**：`search_all_worker_traces` / `get_worker_trace`（以及 `node_detail`）加进 worker 默认工具集后，被一段“收敛 worker 工具面”的旧迁移在启动时又解绑掉，导致 worker 实际拿不到这些工具。已把它们移出该解绑清单，并对已跑过旧迁移的库一次性补绑回 worker。
- **修复 `/btw` 旁路提问偶发入库失败**：side_question checkpoint 落库前剥除 JSONB 不支持的 NUL(`\u0000`) 转义，避免含该字符的内容写入报错。

### 触发器

#### 修复的问题

- **合并触发会话按任务去重任务描述/目标**：多任务合并触发时，同一任务的任务描述/目标不再重复拼进消息，避免长目标反复堆叠把上下文撑爆。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.9] - 2026-09-11

### Agent

#### 新增的功能

- 任务内主 Agent 支持**多会话**：可新建、切换、独立重置上下文，每个会话都能交互。
- 支持持久化的 `/btw` **旁路提问**：不打断主线追问，问答落库，重启后仍在。
- `spawn_task` 新增 `source_task_ids`，新任务可**只读继承**来源任务的资产与发现。

#### 修改的功能

- 关闭 worker 的跨 engagement 记忆并收敛其默认工具面：读上下文、跨 work 复盘属规划职责，worker 只管单条意图的执行与写回。
- 精简 worker 默认提示词；`get_worker_output` 移除 `terminated` 与 `worker_name` 字段；精简 `insert_assets` / `list_assets` 的描述。

#### 修复的问题

- 修复 work 因**空转回合**提前中断的问题：模型有时会用一整轮只输出思考，既不给正文也不调工具，此时 harness 看到的是一次自然结束（`end_turn` 且无 `tool_use`），直接以 `completed` + 空总结收场——一条还没做完的意图就断在半路，表现为「任务正常结束但没有任何文字总结」。五层 LLM 重试一层都够不着它：它不是错误，同 provider 安全窗口重试的入口是"流失败"，熔断在 `err == nil` 时直接判成功，意图重跑只认 `model_error`；SDK 的空响应重试也够不着，因为那层以"有没有 yield 过事件"判空，而思考增量本身就是事件。现在 work 的 Stop 钩子会识别这种回合并注入一条续跑指令，让模型带着已经产出的思考继续执行下一步——刻意不选"原样重发"，因为这类空转通常由提示词与上下文形状决定，是稳定行为而非随机抽风，重发只会让模型再想一遍。
- 次数复用 LLM 页「重试与退避」里的**空响应重试次数**（两者都在回答"模型完成了却没产出实质内容"，只是判据与手段不同），默认 2 次，填 `-1` 即关掉、退回原先"空转即收场"的行为。它是一条意图的**总量**上限而非连续次数：harness 自身已限死连续空转只推一次，只有真正发生过工具回合配额才刷新，所以这个数挡的是「工具 → 空转 → 推 → 工具 → 空转」这类循环把意图预算耗光。触发时日志记 `[work <worker> · #<意图>] 空转回合…注入续跑指令 (n/N)`。设计见 `docs/LLM重试设计.md` §1.1。
- 修复长对话下 `/btw` 的上下文预算与输入布局；非安全上下文（非 HTTPS 访问）降级生成旁路请求 ID。

### 流量

#### 新增的功能

- 漏洞支持**关联多条流量证据**，可排序、加备注、按角色区分（请求/响应/佐证）。
- 报告 Agent 会在写报告前**自动关联**相关流量证据。
- 新增 Agent **流量绑定开关**，并补齐证据在 Agent 之间的交接。

### 任务

#### 新增的功能

- 支持**会话级漏洞复测**：复测跑在独立 Agent 会话里，列表与详情显示运行状态。

### 拦截

#### 新增的功能

- 审批记录新增**详情与执行审计**：可查看工具请求上下文、模型/规则初判、执行输出与参数指纹。

### 资产

#### 新增的功能

- 任务测试资产支持 **DSL 搜索**。

### LLM

#### 修复的问题

- 修复测试连接未补发自定义会话头，导致 opencode zen 返回 400 的问题。

### 网络

#### 新增的功能

- MCP 的 HTTP 传输支持**跳过 TLS 证书校验**，便于接入自签证书的服务。

### UI

#### 新增的功能

- 会话列表按 Agent 分组，支持展开收起与独立置顶；对话支持按 Agent 筛选。
- 攻击链路图渲染压缩（digest）节点，并收缩其成员。

#### 修复的问题

- 修复登录凭据不同步导致的白屏。
- 拦截提示文案改为明确标示「平台管控」，避免被误读成目标侧的防御。

### 部署与更新

#### 新增的功能

- 支持**页面一键更新**：系统配置页新增「版本与更新」卡片，顶栏在有新版时亮出提示。流程为下载发布包 → 校验 `SHA256SUMS` → 冒烟测试 → 暂存 → 退出由守护脚本重新拉起完成换装，页面自动刷新。
- 新增守护启动脚本 `start.sh` / `start.bat` 作为正式启动入口（发布包与 Docker 镜像均已带上，`install.sh` 不变），按退出码决定是否重新拉起，并负责把 SIGTERM 转发给 artex。校验与换装逻辑都在 Go 里，脚本保持傻瓜化。
- 失败自动兜底：校验或冒烟不通过就丢弃、继续跑当前版本；新版连续 3 次启动失败则回滚上一版本。设置页另有手动回滚（注意数据库结构不会回退）。
- 更新只认 GitHub 域名且强制 HTTPS，发布源不可配置；开发构建禁用一键更新。GitHub 查询结果缓存 30 分钟，避免顶栏提示耗尽 API 配额。

#### 已知限制

- Docker 下只换程序、不换镜像：工具链不会跟着升级，且重建容器会退回镜像自带版本，需要时仍用 `docker compose pull artex`。
- 不同步发布包里的 `skills/`，新版新增的内置 skill 不会自动生效。
- 更新即重启，会中断正在运行的任务。

### 依赖

#### 修改的功能

- 升级 norma 至 v0.3.7。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.8] - 2026-09-09

### LLM

#### 新增的功能

- LLM 页新增「重试与退避」标签页：五层重试的**次数**与**间隔**都可以配。一次模型调用的失败由内到外经过建连重试（SDK，流开始前的连接重置 / 超时 / 429 / 5xx）、空响应重试（SDK，正常结束却没有任何内容，仅 openai 格式）、同 provider 安全窗口重试（未向调用方交付任何输出前的断流重放）、轮询熔断（连续失败到阈值就冷却跳过）、意图重跑（worker 以 model_error 收场后整条意图重跑）五层，内层用尽才轮到外层。每层两个旋钮，语义统一：留空 = 用原本的默认次数与指数退避；填次数就用该次数；填间隔就把指数退避换成固定间隔；填 -1 = 关掉这层重试。前三层跟着端点走，可在每个模型配置里逐字段覆盖全局默认（只钉间隔的仍继承全局次数）；熔断与意图重跑是进程级语义，只有全局一份。保存后热生效，不需要重启。全部留空即当前行为，旧库升级后逐字节不变（新列默认 0、settings 键不存在即全默认）。连接测试刻意不带这些参数——它有 30s 硬超时，叠上用户配的重试只会把能用的端点测成超时失败。设计见 `docs/LLM重试设计.md`。
- 每个 LLM 配置支持自定义**会话头**（`session_header_key`）：非空时每次 LLM 请求都会带上该 HTTP 头，头值为当前运行的 session id（chat 会话为 `conv-<id>`、worker 为 `exp<x>-worker-i<intent>` 等），用于某些按 session-id 头做提示缓存 / 粘性路由的网关。实现上从请求 context 里读取 session id 注入，无需改 norma，同一共享 provider 也能按会话发出不同头值。旧库带迁移，前端 LLM 配置弹窗新增输入框。

#### 修复的问题

- 修复保存 LLM 配置时因会话头字段为空直接报 `23502` 的问题：该列是 `NOT NULL DEFAULT ''`，此前误套 `NULLIF($n,'')` 把未填写的会话头写成 NULL 触发非空约束，现按空串语义直接传参。

### Agent

#### 新增的功能

- 墙钟超时改为**就地收尾**：依赖 norma v0.3.6，`MaxDuration` 到点会打断正在跑的工具并在活 ctx 上按收尾轮数续跑（写回已识别内容 + 总结，终态为 timeout），不再依赖 worker/planner 各自的 `maxDur+90s` 外部硬 ctx 把卡住的 run 直接杀成 `aborted_tools`。chat 走同一 harness 自动获得同样行为，mainagent 无 `MaxDuration` 不受影响。
- 停摆兜底：planner 在心跳 / 无变动唤醒且全图已无任何 open 或 running 意图时，开场白改为停摆告警，明确告知无 worker 在跑、无排队方向，本轮必须产出一个或多个互不重复的新意图（不得产出 0 意图）。

#### 修改的功能

- worker 提示词重构：意图 / 启动指令 / 锚定资产原始 JSON 移入 system prompt，每轮重拼、绝不被 compaction 压掉，续跑也不依赖 transcript 首消息留存；启动 user 消息瘦身为仅全局态势 overview（可降级、容忍 stale）。代价是 system 混入 per-intent 数据、失去跨意图缓存复用，是「不丢意图」的刻意取舍。
- 精简 planner / worker 默认正文并修正若干实战问题：planner 对 `recent_done` 按状态区分（blocked/exhausted 先查 trace 再决定，不当死路也不无脑重跑）、否定结论改为「观察 / 存疑、非定论」且采信前看 evidence、目标未达成且无 open/running 意图必须产出（硬底线）、深度优先于覆盖度；worker 否定类结论只写「观察 + 试探性读法」、判决权归 planner，跨意图线索写进 fact 的 summary 交规划者、不自己追。reseed 会把新默认作为新版本追加并切过去，用户自定义 / 旧版本保留在历史可回滚。
- 收敛 work agent 默认工具集与资产写回提示：worker 只负责单条意图的执行与写回，读上下文 / 跨 work 复盘属规划职责，故从其默认工具移除 `list_facts` / `node_detail` / `list_companies` 及跨 work 检索（`search_all_worker_traces` / `list_worker_traces` / `get_worker_trace`），只留 `list_findings`（报漏洞前查重）+ `add_finding` / `record_fact` + `insert_assets` / `list_assets`；提示词删掉与 `insert_assets` schema 冲突的陈旧字段说明（`type=tech`/`on_url`/`props`）。旧库带一次性迁移剥离对应绑定，planner/main 的同名绑定不动。

### 探索图

#### 新增的功能

- **探索图冷节点压缩（cold-digest）**：把老且长期不活跃的意图 / 事实折叠成 digest 节点在 `graph_overview` 里展示，原始节点永久保留、按 id 可完整还原（存储无损、只压呈现、折叠可逆）。冷热判定按逆向可达 + 任一活分支即热，配 R=6 轮防抖与连通分量分组；后台压缩（minor 折未覆盖冷块、major 回源重压合并碎片）带活跃度复核与冷却互斥，绝不上热路径也绝不覆盖已复活节点。概览侧提供 `cold_digests` 与按资产索引的 `cold_index`，`expand_digest` / `expand_index` 负责还原。关联 / 继承任务的概览同样复用其自身折叠视图，`expand_digest` 支持跨任务只读还原。`expand_digest` / `expand_index` 只给 planner 与 main agent，不给 worker。均带旧库迁移。
- `graph_overview` 全量输出 `finding_list`：findings 是任务最高价值产物且单任务通常不多，改为在概览里全量带出（不像 facts 只给最近窗口），planner/worker 每轮即可一眼看全所有确认漏洞，无需再调 `list_findings`。每条精简为 `{id, summary, evidence?, from_intent?, assets?}`，其中受影响资产直接给可读内容（url / 域名 / ip:port）而非裸 id。

#### 修改的功能

- `graph_overview` 不再平铺 `hosts`：coverage 块移除 host 列表（大范围任务里每轮最多携带 500 个 host 字符串，对规划决策价值有限），只保留 `host_count`，具体主机按需 `list_assets` 查。新增顶层 `done_intents_total`（已结束意图总数），与被截断到 ≤15 的 `recent_done_intents` 平行，让 planner 去重时知道有无被截。

### 工具

#### 修改的功能

- `add_company_scope` 默认绑定由 worker 改为 planner：定义企业资产范围属规划 / 主控 / Auto 的职责，worker 只执行探索。新库 seed 默认绑定为 mainagent/planner/auto，老库带一次性迁移。
- planner 默认绑定 `list_assets`：现同时具备 `list_assets`（DSL 全库检索）与 `list_untested_assets`（范围内未测），老库一次性回填、不覆盖用户解绑。

### 任务

#### 新增的功能

- 任务列表新增「运行中 Worker」列：统计该任务下 `state='running'` 的意图节点数，口径与任务详情页概览的「运行中 Worker」完全一致，无运行中 Worker 时显示 0。

### 网络

#### 新增的功能

- 新增**全局出口代理**配置：所有目标流量可经统一的全局代理出网（http/https/socks5，支持 `user:pass`）。开启流量捕获时作为 MITM 记录代理的上游（流量照录再经代理出网，拦截与透传两条路径都走上游、不泄露源 IP）；关闭捕获时直接注入 agent 的 bash 环境与 WebFetch（`proxyEnv` 增加 `ALL_PROXY` 支持 socks5）。配置存于 settings KV 表（无需迁移），前端系统配置页新增「全局代理」卡片，与网络搜索代理、LLM 代理相互独立。

### UI

#### 修复的问题

- 修正意图状态标签的语义错误：`exhausted`「已穷尽」→「预算耗尽」（实为达步数 / 时间预算被中途掐断、只写回部分结果，并非该方向已探尽）、`blocked`「被拦截」→「执行出错」（实为模型 / API / 网络故障重试用尽、意图基本没真正探成，并非目标 / WAF 拦截），并补上此前缺失的 `stopped`「已停止」（用户手动停止的 work）。

### 依赖

#### 修改的功能

- 升级 norma 至 v0.3.4：MCP 工具输出增加截断与落盘（见 `651b961`），后续 v0.3.6 支撑墙钟就地收尾。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.7] - 2026-08-31

### LLM

#### 新增的功能

- 模型配置新增「输出上限」，并可选择上限用哪个请求字段名：上限限制单次回复最多生成多少 token，随每次请求发出，0（默认）= 不发送该字段、由服务端默认值决定；它与「上下文窗口」是两回事——后者是模型总容量，只在本地用来算压缩阈值，不出现在请求里。字段名开关仅对 `openai`（Chat Completions）格式有意义：空（默认）发 `max_tokens`，绝大多数兼容网关只认它；OpenAI 官方推理模型（o 系列 / GPT-5）反过来只认 `max_completion_tokens`，收到 `max_tokens` 会直接报 `unsupported_parameter`，这类端点需手动切到新字段。两种格式各自定死了字段名（Anthropic 为 `max_tokens`、Responses API 为 `max_output_tokens`），故非 openai 格式该开关置灰并在保存时清空。同时补上一条此前从未接通的链路：planner / worker / chat / 主 Agent / 目标拆解五处都没设过输出上限，openai 系压根不发、Anthropic 走 SDK 的 8192 兜底，光加配置项而不接这条线，填了数字也不会生效；现在取值与「流式输出」一样按配置每轮解析，故障转移切换后下一轮即生效。旧库升级后行为完全不变（新列默认 0 与空字段名）。
- 后台点「测试」时把每次 HTTP 尝试的状态码与网关原始响应体打进服务端日志（响应体裁到 4K），便于诊断 401、额度文案、空帧、返回 HTML 页面等情况，不再只能看到 UI 折叠后的 ok / err。该日志不依赖「LLM 记录」开关。

#### 修改的功能

- 任务 LLM 配置链改为任何状态都可修改，不再限制「运行中 / 暂停 / 配置链耗尽」：任务结束（done / failed / timeout）后主 Agent 对话仍走这条链，链上模型出问题时原先既不能改也就没法继续交互。后端 HTTP 与 DB 事务两处终态拦截一并去掉，前端弹窗对终态任务也开放编辑与保存。终态任务保存时不再重开额度阻塞意图（那些意图会被挪到 open，既没有 worker 执行、也不再满足「重跑意图」的条件），想继续跑仍走重跑意图 / 新增目标，由它们把任务重新拉回运行态。

### Agent

#### 修改的功能

- 「给运行中的 Worker 发消息调方向」改为复用已有的暂停 / 恢复 + transcript resume 机制，行为与主 Agent 对话一致：此前走的是一套自建的介入持久化协议，牵动调度屏障、恢复流程与十余处活动查询过滤。现在消息经下一轮输入注入，意图在专属 goroutine 里直接跑，不受 3 槽 worker 池限制、随发随跑；前端保留消息框并恢复「直接继续」按钮，发送改由 SSE 承载。无 DB schema 改动。取舍：消息仅存内存、不做崩溃恢复，且发消息时该任务可能瞬时超并发一个 worker（低频场景，可接受）。

### 任务

#### 修复的问题

- 修复归档大型任务时内存耗尽（OOM）崩溃的问题：归档改为流式写入快照，不再把整个任务一次性读进内存；同时补齐冷归档路径上的三处恢复缺口——现代安装的流量只存在 SQLite 里，此前在 PostgreSQL 提交与 SQLite 提交之间崩溃会让已归档任务的流量滞留在热存储且无从恢复，现在无论有无历史目录都会写暂存日志，缺失的 `journal.json` 也按可丢弃处理。
- 修复任务较多时系统卡顿的问题：加载对话与加载界面存在明显延迟。任务列表、任务上下文与探索记录的查询一并优化，前端的仪表盘、对话页与任务详情页同步减少了重复请求。

### 资产

#### 修改的功能

- 去掉企业资产范围「最多 256 条规则」的限制：逐个 IP / 域名录入范围的企业很容易撞上这个上限，撞上之后只能拆成多个企业，而范围本身并不因为条数多就更慢。前后端与 demo mock 三处上限一并移除，单条规则仍限 1024 字符，请求正文 2 MiB 的上限保留作兜底（约合四五万条规则）。

### 技能

#### 修复的问题

- 修复上传技能压缩包报「上传失败：zip: unsupported compression」的问题：Go 标准库只内置 Store / Deflate 两种解压器，压缩软件在非默认档位下写出的 bzip2、Zstandard 包一律解不开。现在补上这两种解压器（纯 Go 实现，不引新的外部依赖）；Deflate64 / LZMA / XZ / PPMd 等确实解不了的方式，以及加密压缩包，改为在解压前就报出中文提示，直接点名是哪个文件用了哪种压缩方式、该怎么重新打包，不再把底层英文错误甩给用户。
- 修复技能内文件名校验把中文文件名判为非法的问题：路径校验原先是 `[A-Za-z0-9-_./]` 的 ASCII 白名单，压缩包里只要有一个中文命名的文件（`参考/说明.md` 之类），整包上传就会以「压缩包含非法路径」失败。改为 Unicode 黑名单：允许各种语言的文件名与空格，仍然拒绝控制字符、非法 UTF-8、零宽与双向控制字符（RLO 文件名伪装）、`\ % # ? * : " < > |` 以及 `..` / 绝对路径 / 空路径段，防目录穿越的行为不变。技能名同样放开——ASCII 仍限小写字母、数字与连字符（agentskills.io 规范），中文等非 ASCII 字母可直接作技能名，但不接受空格、点和路径分隔符。
- 修复 Windows 压缩软件打出的中文包解压后文件名乱码或整包被拒的问题：这类 zip 不置 UTF-8 标志位、按 GBK 写文件名，现在按 GBK 兜底解码后再做路径校验。同时 `name: "中文技能"` 这种带引号的 frontmatter 也能正确取到技能名。

### UI

#### 新增的功能

- 发现页新增「全部发现」平铺视图并设为默认，与原「按任务分组」视图通过页头 Tab 切换：分组视图要逐个任务展开才看得到漏洞，只想跨任务扫一眼列表时反而绕路。平铺视图是一张跨任务大表（每页 10/20/50/100 条），行为与分组视图完全一致——勾选导出、行内展开看证据与详细报告、行内改名称/类别/严重度、改处置状态、深入、删除。两个视图共用统计卡片与筛选条，切换不丢筛选，当前视图与筛选项一并记在本地；轮询只打当前视图，行内改动会同步写两边缓存，切过去不会看到过期数据。
- 发现页新增「按资产」视图：左侧资产树（企业 → 根域名 / IP → 子域名 → 服务 → 接口，企业层只在资产确实有归属时才出现），右侧是选中节点整棵子树下的发现，与另外两个视图共用同一张表和同一批筛选条件。树只收有发现的资产，祖先链按需补齐（发现只挂在最深的接口上时，上面几层照样能拼出来），节点上的计数是子树聚合并按发现去重的；资产已删除或本就没关联资产的发现进「未关联资产」桶。与另外两个视图不同，资产视图不轮询——进入视图、改筛选、页内增删改发现、或点树上的刷新按钮时才查询，左树是导航结构，没必要每 5 秒重算。树上每层只显示相对上一层的增量（子域名去掉根域名后缀、服务显示 `https :443`、接口只显示路径），完整值在悬停提示与面包屑里；节点过多时整层丢弃接口/服务层级并给出提示，计数仍计入上层。

#### 修复的问题

- 修复手机端会话详情里会话记录被挤压看不全的问题：窄屏下折叠会话列表，把宽度让给记录本身。

### 依赖

#### 修改的功能

- 升级 norma v0.3.2 → v0.3.3：新增 `Config.MaxTokensField`，让 OpenAI Chat Completions 的输出上限可以改发 `max_completion_tokens`（推理模型只认这个键）。两个键互斥、只发其中一个，默认仍是 `max_tokens`。
- 升级 `golang.org/x/mod` v0.37.0 → v0.40.0，修复两处依赖安全告警。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)
- [@begininvoke](https://github.com/begininvoke)

## [0.3.6] - 2026-08-27

### LLM

#### 修复的问题

- 修复「非流式」开关保存后重新打开又变回「流式」的问题（#69）：配置列表接口的 DTO 漏了 `streaming` 字段，响应从不返回它，前端读到 `undefined` 后一律回落成默认流式；实际写入与 DB 存储本无问题，只是读不回来。DTO 补回该字段（不加 `omitempty`，`false` 也必须出现在响应里）。
- 测试连接改为校验模型确有回复、并按该配置真实的收发模式来测（#65）：此前只判 HTTP 是否成功，请求通但模型零回复（思考烧光预算 / 正文被安全策略吞掉 / 兼容层丢 `content`）也报「连接成功」，与会话里「不回话」的表现割裂；且测试恒走流式，非流式配置测的其实是另一条通道。现在空回复直接判失败、成功时在提示里展示模型回复，并把当前流式开关一并带入测试，让「测试通过」与「会话跑得通」保持一致。

### Agent

#### 修改的功能

- `list_facts` 改为分页 + 关键词过滤，避免事实多时单次调用撑爆上下文（#74）：默认返回最新 20 条，支持 `limit`（上限 100）/ `before` 游标 / `q` 摘要关键词，返回 `{facts, total, has_more, next_before}`；单条 summary 过长按字数截断（全文仍走 `node_detail`）。worker / planner 提示词同步为分页语义。旧库通过一次性迁移把新参数 schema 刷进工具目录表（`SeedTool` 首插入only，否则工具管理页显示「无参数」）。

### 工具

#### 新增的功能

- 「工具执行」页新增工具调用次数统计（#72）：工具栏「统计」按钮打开弹窗，按工具展示调用次数、占比与失败次数（次数降序）；沿用列表的任务 / 关键词筛选，统计整个结果集而非当前页，弹窗打开时才拉取。

### 依赖

#### 修改的功能

- 升级 norma v0.3.1 → v0.3.2：修复 OpenAI 系响应里被静默丢弃的 reasoning/refusal（Responses 补 `reasoning_text`）、reasoning 字段三名去重、空响应（零内容块）有界重试、压缩边界切断工具配对导致的网关 400（同时修复已烤进 transcript 的存量孤儿）。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.5] - 2026-08-25

### LLM

#### 新增的功能

- 每个 LLM 配置支持流式/非流式切换（默认流式）：开走流式 SSE；关走真·非流式（`stream:false`、一次性返回完整 JSON），可绕开部分网关糟糕的 SSE 实现（空帧、思考字段丢帧），代价是失去运行中的实时进度与实时 Token 计数。worker / planner / mainagent / chat / goals 均按当前激活配置动态取值；`llmpool` / `llmrec` / 任务运行时三层 Provider 包装均兼容非流式；`llm_profiles` 新增 `streaming` 列并 `ALTER` 补旧库（默认 `true`，旧配置无感）。
- 支持 OpenAI Responses API 格式的 LLM 配置：每个配置新增第三种格式 `openai-responses`（打 `POST /v1/responses`），与 Chat Completions / Anthropic 并列；`BaseURL` 归一化、默认模型 `gpt-5`；`llm_profiles` 的 `format` 约束加入 `openai-responses` 并幂等迁移补旧库；前端格式下拉新增「OpenAI (Responses API)」。依赖升级 norma v0.3.1（含 `reasoning_content` 回传修复）。
- 录制 LLM 请求/响应 HTTP 原文：在 HTTP transport 层捕获真实 wire body，保留归一化视图看不到的工具 schema、`tool_use` 块与原始 SSE 帧；norma 内部重试的多次尝试逐次保留；`llm_records` 新增 `raw_request` / `raw_response` 两列并 `ALTER` 补旧库；录制页详情面板增加「原文」视图切换与请求/响应复制按钮（兼容非安全上下文的 `execCommand` 回退）。

### 对话

#### 修改的功能

- 会话列表多选改为「多选」模式开关：默认列表不再常驻每行勾选框（观感更干净），表头改为「共 N 个 + 多选」按钮；点「多选」进入选择模式（勾选框、全选、批量删除），「完成」退出并清空选择，批量删除全部成功后自动退出（有失败则留在选择模式便于重试）；单条重命名 / 置顶 / 删除仍走每行 ⋯ 菜单。

### UI

#### 修改的功能

- 任务管理、会话操作与流量查看体验增强（#57）：任务列表列排序偏好可持久化记忆、行内重命名改用图标直接触发（不再经菜单）、抽屉（sheet）交互与流量查看细节优化。

#### 修复的问题

- Worker 资产标签只显示域名与 IP，并正确处理空标签的场景。

### Agent

#### 新增的功能

- planner 判目标时新增「量化验收核对」：目标含可量化验收条件（资产测试覆盖度达到 X%、拿到 N 个 flag、获得某权限）时，`prove_goal` 前必须核对 `graph_overview` 的实测值（`coverage.pct`、findings 计数等），实测未达标则禁止 `prove_goal`、改为派意图补足差距，不得以「主要部分已完成/大体达成」为由提前标 met。修复了目标要求覆盖度 100%、实测仅 40% 却被判完成的问题。

#### 修改的功能

- 重写 planner 提示词中「本轮 0 意图」的判定依据：原文将 0 意图描述为「最常见、最重要的原则」，会让规划者在目标未达成、范围内仍有未测面时过早收手。现改为只在两种具体情况下才应产出 0 意图——① 想到的方向都已被 open/running/recent_done 意图覆盖；② 下一步依赖当前正在运行的 work 的产出、而产出尚未出现（应等其跑完、图更新后的下一次唤醒再规划）。并补充反向约束：确有未被覆盖且不依赖在跑 work 的新方向、或目标未达成且仍有未测面时，不要因「0 意图常见」而收手。
- 强化 worker 提示词中「否定结论的证据门槛」：对「不可注入/端口关闭/无登录入口」等可能让规划者放弃一整条方向的否定结论，要求下结论前先穷尽该意图内的合理手段（换编码/参数/路径/方法）；手段未走完或证据偏弱一律标 `confidence=inferred`，避免用轻率的 `observed` 否定把整条路线焊死（任务早期的错误否定尤其会把方向带偏且难以自愈）。
- 上述 planner / worker 默认提示词变更通过一次性迁移（`reseedPlannerPrompt` / `reseedWorkerPrompt`，各带 settings flag 守卫）追加为新版本并切为当前版本；旧版本保留在版本历史中，自定义过提示词的用户可在版本记录里恢复。

### 运维

#### 新增的功能

- 新增 `reset-password.sh` 重置管理员（用户名固定 `ARTEX`）密码：支持 local / docker 两种部署，连接信息可显式指定或自动从 `--dsn`/`$ARTEX_PG_DSN`/`config.json` 读取；在库内用 `pgcrypto` 生成与后端登录兼容的 bcrypt 哈希并写回 `settings.auth.password_hash`，重置后无需重启服务。密码经环境变量传入、不进入进程 argv，并做转义防注入。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

## [0.3.4] - 2026-08-24

### UI

#### 新增的功能

- 任务列表勾选多个任务后可批量修改分类，目标分类支持「未分类」以将任务移出当前分类；整批写入在一个事务内完成，失败项只会是勾选后已被删除的任务。

#### 修改的功能

- 新建任务的「任务分类」由下拉选择改为可搜索输入框：输入即过滤已有分类，库里没有的名称回车（或点下拉里的「创建」）即时新建并选中，选中项以可移除的 tag 展示；仍限单个分类。

### 对话

#### 修复的问题

- 修复会话已选定 LLM 配置、但全局无激活配置时，发送消息被「LLM 未配置，无法对话」拦截的问题。发送前的检查原本只看全局激活配置，而实际执行会优先用会话所选配置，两处解析逻辑不一致；现统一为同一套（会话/Agent 绑定优先，全局兜底）。
- 无法对话时的提示按状态细分：完全没有配置提示「添加配置」，有配置但未激活提示「激活或为本会话指定一个配置」，不再一律显示「未配置」，便于定位。

### Agent

#### 新增的功能

- 目标已全部达成的任务，主 Agent 经 `add_intent` 下发的意图可被 Worker 直接领取执行、跑完即止：此时 Planner 不再运行（任务无 open 目标即不进规划），避免其重判目标达成而取消刚下发的意图；frontier 抽干后任务回到已完成。主 Agent 下发意图前会依据意图内容反问用户是否将其登记为正式目标，登记则任务恢复常规自主规划。

#### 修改的功能

- `get_worker_trace` / `get_task_worker_trace` 的 `step_ids` 超过一次上限（5 个）时不再直接报错，改为返回前 5 步的完整内容，并在结果中通过 `returned_step_ids` / `omitted_step_ids` / `notice` 告知本次取了哪些、还有哪些未取，并提示「若已足够则无需再取」。传入的重复与非法 id 会先去重、剔除后再计数。

#### 修复的问题

- 任务列表改为按任务 id 降序（最新创建在最前），替换原先的按创建时间排序。同一时刻创建的多个任务时间戳相同、排序不稳定，配合每 10 秒轮询和内存 map 的随机遍历，会导致它们在列表里频繁互换位置。

### 资产

#### 修复的问题

- 修复企业归属重算被单行脏数据打挂：`assets.ip` 存了主机名（Agent 或资产 API 写入）时，`a.ip::inet` 会抛 `22P02`，导致新增/修改企业资产范围和删除企业全部失败并回滚。改用安全转换 `try_inet()`，非法值跳过而不是中断整条语句。
- 无法解析的 `ip` 不再静默跳过：企业范围保存后会明确提示有多少条资产的 `ip` 不是合法 IP（含具体 id 和取值），提醒这些资产不会被 IP/CIDR 规则归属；同一信息也写入服务端日志，覆盖没有前端响应的路径（删除企业、scopesentry 同步、Agent 写入）。
- 任务测试范围的 IP/CIDR 匹配同步改用 `try_inet()`，替换原先只检查字符集的正则守卫（`abc.def` 这类全 hex 字母的主机名此前仍会漏过并触发同样的报错）。

#### 修改的功能

- `ip`、`service`、`endpoint` 资产的 `ip` 字段不再接受主机名：`insert_assets` 和资产 API 会逐条返回带 `index` 的错误，并直接给出改正方法（改用 `type=subdomain` 填 `domain`，或先解析 A/AAAA 记录），Agent 可据此自行修正后重插。同批次中的其他资产不受影响，照常入库。

### 贡献者

- [@neouks](https://github.com/neouks)

## [0.3.3] - 2026-08-23

### Worker

#### 新增的功能

- 运行中的 Worker 支持单项暂停、恢复和取消；暂停保留意图、事实与漏洞，取消会在执行退出后事务性清理当前意图及其直接产物。
- 增加 `paused` 意图状态、执行栅栏和具名终止原因，防止暂停、取消或任务删除后出现迟到黑板写入。
- 增加可选任务并发上限；新建、恢复、漏洞深入和队列补位统一通过持久化 FIFO 准入路径。

#### 修改的功能

- Worker 单次运行墙钟默认时长由 600 秒调整为 1200 秒；超时任务复活后在下一次真实执行时重新计时。
- Worker、Planner 和主 Agent 的真实执行状态统一驱动任务状态徽标，修复 Worker 运行时仍显示“空闲”的问题。
- Worker 会话保留单项控制和当前会话 Token 汇总，模型名称移动到当前会话标题右侧展示。

#### 删除的功能

- 删除 Worker 多选、全选及批量暂停/继续界面，同时移除 Worker 批量控制 API 和 Mock 契约。
- 删除 Worker 列表行中的 Token 徽标与 Tooltip，底层完整 Token 账本和任务聚合接口继续保留。

### LLM

#### 新增的功能

- 任务支持有序 LLM 配置链；明确识别供应商额度不足时自动切换下一配置，并持久化当前配置、耗尽状态和错误摘要。
- 运行中和暂停任务支持编辑完整配置链、调整顺序和手动切换当前配置，从下一次 LLM 调用生效。
- 自动切换、手动切换和全链耗尽写入结构化系统活动，并通过任务活动流弹出可去重提醒。
- 增加任务角色模型解析接口，统一解析 Main Agent、Planner 和 Worker 下一次调用使用的配置与模型。
- 增加可选的全局 LLM Pool，支持配置调用顺序、指定模型失败兜底、健康状态、冷却恢复和手动重置。
- 增加始终开启的 LLM 用量账本，按任务、会话、模型和配置聚合输入、输出及缓存 Token。

#### 修改的功能

- 目标拆解、Planner、Worker 和主 Agent 共享任务级 LLM runtime（解析优先级见下）。
- 故障转移只响应明确的额度、余额或账单错误；普通限流、鉴权、网络、服务端和上下文错误不会错误切换。
- LLM 配置页改为配置卡片列表和右侧抽屉编辑，并提供 Pool 轮询顺序、优先级、排除项、健康状态和恢复操作。
- 配置链耗尽信息支持窄屏换行；当前模型由会话列表图标改为当前会话标题旁的文字标签和完整 Tooltip。
- 任务内各角色解析 LLM 的顺序调整为「Agent 绑定 → 任务配置链 → 全局」：显式绑定模型的角色始终跑在该模型上，未绑定角色才落到任务链，任务链为空时再落到全局。
- 出站代理留空即直连，不再回退 `HTTP_PROXY`/`HTTPS_PROXY` 环境变量（显式 `ARTEX_LLM_PROXY` 不受影响）；代理输入支持带账号密码的 `socks5://user:pass@host:port`。

#### 修复的问题

- 提交前（尚未产出任何输出）的瞬时流式失败在同一 provider 上安全退避重试，显著减少「只跑了一两个工具就中断、无总结、终态 `model_error`」的情况；额度耗尽、上下文过长和 4xx 确定性错误不重试，仍分别交由故障转移与压缩恢复处理。

#### 删除的功能

- 删除会话列表中的 LLM 图标式标识，避免与 Worker 状态图标混淆。

### UI

#### 新增的功能

- 任务支持全局分类的创建、重命名、删除和筛选；新建任务可直接选择分类。
- 增加全局任务模板 CRUD 和右侧管理抽屉；新建任务可加载预设描述与目标，也可将当前内容另存为模板。
- 新建任务支持关联多个来源任务和多个企业资产范围；企业范围通过单个多行文本框自动识别域名、URL、IP、CIDR、ICP 和企业关键词。
- 任务测试资产支持实时新增和删除，记录人工、企业、继承或 Agent 发现等来源；Worker 会话标题旁显示当前测试资产及来源摘要。
- 发现页按任务分组并提供组内独立分页，支持为漏洞填写描述并创建高优先级深入意图。
- 对话支持重命名、置顶、取消置顶和删除；任务列表支持当前页批量暂停与继续。
- 流量详情和工具执行详情改为右侧抽屉；HTTP 报文补齐 `Host` 并高亮请求行、状态码、Header、JSON 和标记语言正文。
- 任务列表操作列新增「详情」与「暂停/继续」按钮；会话发送键位可在系统设置中配置（`Enter` / `Cmd+Enter` 等），Web 搜索区新增代理输入框。
- 会话标题右侧徽标改为显示 LLM 配置名称，模型 ID 移至 hover Tooltip；任务可设置可选名称，任务列表新增名称列与搜索（空则回退到描述）。
- 技能页增加使用次数、最近使用时间和缺失依赖统计，便于定位未生效或未安装的技能。

#### 修改的功能

- 任务标题改为可聚焦详情链接；任务资产、企业资产、发现任务组和组内漏洞使用服务端真实分页、稳定排序与精确总数。
- 新增企业改用右侧抽屉，范围录入统一为多行文本并提供实时识别、校验和类型预览。
- 主 Agent 输入框支持自动增长、`Enter` 发送、`Shift+Enter` 换行，并避免中文输入法组合态误发送。
- Agent 预览、任务报告和相关详情统一使用共享 Markdown 渲染；删除确认、长错误和移动端抽屉宽度统一修复。
- 任务模板选择框以模板名称显示和搜索、以模板 ID 提交；恢复系统原始字体尺寸，应用版本统一显示为 `0.3.3`。
- 任务总计和当前会话 Token 只高亮输入、缓存读取和输出数值；发送按钮使用更简洁的上箭头图标。
- 任务总览的测试范围显示企业名称而非 ID。

#### 修复的问题

- 含点号的普通文本不再被误判为 ICP 备案号。
- 修复变量目录中与全局运行时变量（如 `{{.Now}}`）撞名，导致 Agent 编辑器变量列表渲染出重复 key 的问题。

#### 删除的功能

- 删除任务卡片独立“进入”按钮，统一点击任务标题进入详情。
- 删除仪表盘“新建任务”按钮、新增企业的 Logo URL 输入项，以及发现页顶部和任务分组中的漏洞数量 Badge。
- 撤销全局字体增大 10% 的样式，并删除会话列表中的 Worker 选择框、模型图标和行级 Token 统计。

### Agent

#### 新增的功能

- 新任务可直接关联多个已有任务，实时只读继承直接来源任务的目标、事实、漏洞、已完成意图、资产范围和黑板上下文。
- 黑板读取工具支持按需查询来源任务节点、事实、漏洞和执行轨迹；继承节点带来源标记且所有写工具拒绝修改。
- 企业范围工具支持域名、URL、IP、CIDR、ICP 和企业关键词；关键词仅作为 Agent 范围提示，不参与资产自动归属。
- 漏洞深入操作会在原任务创建带资产锚点和 `derived_from` 边的高优先级人工 Worker 意图。
- 总览新增「目标管理」卡片，支持人工查看、新增、修改和删除目标；新增或修改会通知 Planner 并复活任务，删除硬删目标节点（级联删边与锚点）但不复活。
- 主 Agent 默认获得 `steer_work` 工具，可对运行中的 Worker 实时注入纠偏指令而不打断、不丢失进展（仍校验意图归属本任务）。

#### 修改的功能

- 来源任务意图不进入新任务 frontier，新任务继续使用独立 exploration、执行队列、工作目录和对话历史。
- 删除运行中的意图不再销毁数据：改为停到 `stopped`、要求填写删除原因、把原因作为事实挂到该意图并写入 payload，规划者按 `cancelled` 触发感知（保留意图内容与原因）。
- 主 Agent 对话改为服务端活动流驱动，发送失败可恢复输入；打开会话时自动贴底并在详情懒加载后保持最后回复可见。
- 任务暂停会终止当前 Main Agent、Planner 和 Worker 调用，但不阻止暂停期间用户主动发起新的主 Agent 编排会话。
- 取消、关闭和流式中断统一保留真实终止原因、已生成内容、运行轮数、耗时、Token 与未返回工具调用。

#### 删除的功能

- 删除主 Agent 客户端乐观消息回显，避免暂停、失败或并发活动下出现重复消息和跨会话串流。

### 约束

#### 新增的功能

- 目标拆解阶段先抽取操作约束（allow/deny）再拆目标，主 Agent 运行时可补充；约束按最高优先级注入 Planner 与 Worker 系统提示，去偏后多样性与拓面探索显式服从约束。
- 总览新增「约束管理」卡片与增删改接口；约束注入范围可按 Planner / Worker 分别开关（默认都开，每轮读取、即时生效）。新表 `task_constraints` 使用 `CREATE TABLE IF NOT EXISTS`，旧库自动补建。

### 拦截

#### 新增的功能

- 命令拦截在正则/字符串规则之外新增模型兜底审批：一条规则都未命中时由模型做 `ALLOW`/`ASK`/`DENY` 语义判定，失败回退动作与审批超时动作可配置；拦截页拆分「拦截规则 / 模型配置」两个 Tab，模型判定结果标注 `[模型]` 前缀与理由。

#### 修复的问题

- 加固裁判输出解析，避免正确的 `DENY` 判定被误当作放行。

### 流量

#### 修改的功能

- 流量录制改为整条 exchange 落 SQLite（大正文溢出到按 hash 去重的 blob 桶），文本正文建 trigram 全文索引，支持任意子串与中文搜索；删除退化为单条 SQL 事务，从数小时降到毫秒级且期间不再停摆录制。新增大 body 流式下载与 `traffic_search` 全文参数；旧文件树数据免迁移，仍可读、可搜、可删。

### 任务与资产

#### 新增的功能

- 创建任务新增「资产覆盖度功能」开关（默认开）：关闭后不计算与展示覆盖度、态势图只显示资产、不自动累积 `task_scope`，相关工具从 Planner / 主 Agent 剔除；企业关联不受此开关影响。
- `insert_assets` 每条资产新增 `related` 标记（默认 `true`）：仅在开启覆盖度时生效，`false` 只入共享资产库、不计入本任务覆盖度（如顺带发现的旁站或无关资产）。
- 企业范围和任务测试资产统一支持域名、URL、IP、CIDR、ICP 与关键词文本识别；域名/IP 可创建或复用全局资产，CIDR/ICP/关键词保留为任务范围上下文。

### 构建

- `build.sh --release` 支持一次构建 Linux amd64/arm64、macOS amd64/arm64 和 Windows amd64，并生成带 `skills/`、配置示例和 README 的 zip 发布包。
- 使用 Go linker 去除调试信息并生成 zip 发布包；UPX 改为显式可选，避免其自解压 ELF 在部分 Linux 环境启动时发生段错误。
- Release Workflow 对 Linux amd64 二进制执行启动冒烟测试，并随发布包提供 `SHA256SUMS`。

### 贡献者

- [@neouks](https://github.com/neouks)

## [0.3.2] - 2026-08-20

### Added

- 新建任务支持关联多个已有任务，实时、只读继承直接来源任务的事实、漏洞、已完成意图、资产范围和黑板上下文；新任务仍使用独立的执行队列、工作目录和会话历史。
- 任务支持有序 LLM 配置链。明确识别到供应商额度不足时自动切换到下一配置，并持久化当前配置、耗尽状态和结构化审计活动。
- 运行中和暂停任务支持编辑 LLM 配置链、调整顺序及手动切换当前配置；自动切换、手动切换和全链耗尽会在任务详情页提示。
- 运行中的 Worker 支持暂停、恢复和取消。暂停保留黑板数据，取消会在 Worker 停止写入后事务性清理该意图及其直接产出的事实、漏洞和执行记录。
- 删除任务可选择同时清理关联资产、流量、漏洞和任务落地文件，并增加删除屏障、并发保护和可审计的删除统计。
- 增加可选的任务并发上限；达到上限的新任务按 FIFO 排队，并在运行槽位释放后自动启动。
- 增加任务资产分页、公司资产分页、任务分类统计及分页意图 Mock 契约。
- 增加 `build.sh` 单二进制构建脚本，支持静态前端导出、资源嵌入、跨平台目标和构建版本注入。

### Changed

- 任务级显式 LLM 配置链与现有全局 LLM Pool 并存；显式链继续采用严格的额度故障转移语义，无显式链时沿用 Agent 绑定和全局配置规则。
- 主 Agent 输入框支持自动增长的多行输入，`Enter` 发送、`Shift+Enter` 换行，并避免中文输入法组合态误发送。
- Planner、Worker 和主 Agent 共享任务级 LLM runtime；任务链使用候选模型中最小上下文窗口作为安全压缩阈值。
- 任务详情页按真实 LLM 调用状态展示运行、空闲和暂停状态；来源任务的事实、漏洞、意图、资产引用和图谱节点统一标记来源并保持只读。
- Agent 预览、任务报告和相关详情视图统一使用共享 Markdown 渲染组件。
- LLM 模型配置采用卡片和抽屉交互，模型列表在抽屉内支持独立滚动。
- 任务暂停不再拦截主 Agent 对话：主 Agent 编排会话独立于任务暂停，暂停中仍可继续发送新消息（暂停只终止当前进行中的那一轮）。
- Worker 单次 run 的墙钟默认时长由 600 秒调整为 1200 秒。

### Fixed

- 移除主 Agent 控制台的乐观回显，改为纯服务端数据渲染，修复暂停或发送失败等场景下消息错乱、串入其他会话内容的问题。
- 打开主 Agent 会话默认滚动到底并完整显示最后一条回复：最后一条回复的完整内容懒加载展开后自动贴底，不再被顶出屏幕。
- 修复暂停任务后主 Agent 会话仍继续运行，以及编排 Agent 暂停任务时未同步停止主 Agent 的问题。
- 修复任务完成、Planner、Worker 或主 Agent 实际运行时，任务状态徽标与操作按钮状态不同步的问题。
- 修复 Worker 取消、任务删除和并发写入之间可能产生迟到黑板写入或残留文件的问题。
- 修复 Markdown 预览失效、删除确认长文本溢出、移动端宽度和部分任务详情按钮未对齐的问题。
- 为所有 Agent 取消路径增加具名终止原因，活动详情可显示取消方、终态、运行轮数、耗时、Token 使用量和未返回的工具调用。
- 修复后端关闭时父 context 可能抢先覆盖具名 `shutdown` 原因的竞态，以及中文活动摘要按字节截断导致乱码的问题。
- 修复带部分流式输出的取消事件丢失真实终止原因的问题，同时保留取消前已生成的内容。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

> 注：原上游仓库 `Autumn-27/ARTEX` 已于 2026-10 下架；社区维护版
> [RuoJi6/ARTEX](https://github.com/RuoJi6/ARTEX) 保留了 v0.3.15 起的 tag，
> 以下 v0.3.15 之前的版本对比链接无法访问，仅作历史记录保留。

[Unreleased]: https://github.com/RuoJi6/ARTEX/compare/v0.3.10...HEAD
[0.3.10]: https://github.com/RuoJi6/ARTEX/compare/v0.3.9...v0.3.10
[0.3.9]: https://github.com/RuoJi6/ARTEX/compare/v0.3.8...v0.3.9
[0.3.8]: https://github.com/RuoJi6/ARTEX/compare/v0.3.7...v0.3.8
[0.3.7]: https://github.com/RuoJi6/ARTEX/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/RuoJi6/ARTEX/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/RuoJi6/ARTEX/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/RuoJi6/ARTEX/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/RuoJi6/ARTEX/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/RuoJi6/ARTEX/compare/v0.3.1...v0.3.2
