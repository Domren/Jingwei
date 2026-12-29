package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

// 漏洞档案（dossier）落库口径。
//
// 为什么要单立一个概念：报告的每一节都必须能回答「这段字是谁写的、从哪条数据
// 来的」。以前这个问题没有答案——findings.report 是模型整篇生成的 markdown，
// 导出时直接塞进模板，同一条漏洞每次导出措辞都不同，人工核对 POC 只能来回翻。
// 现在把「档案是否完整」写成列（dossier_state），把缺口写成清单（Missing），
// 导出时按缺口显式打印，而不是让渲染器自己编一段话补上。
//
// 三个状态：
//   - complete：步骤、参数来源、可重放报文、影响说明四项齐备，报告正文可直接出；
//   - partial：缺项，仍可进正文（有 proof 的前提由准入校验保证），报告显式列缺口；
//   - legacy：历史数据（没有结构化复现），只出现在附录，待人工补录。
const (
	DossierComplete = "complete"
	DossierPartial  = "partial"
	DossierLegacy   = "legacy"
)

// findings.severity_source
const (
	SeveritySourceTemplate = "template"
	SeveritySourceHuman    = "human"
	SeveritySourceLLM      = "llm"
)

// DossierAssessment 是一条漏洞档案的完整度判定结果。
type DossierAssessment struct {
	State   string   `json:"state"`
	Missing []string `json:"missing,omitempty"`
}

// DossierGapSteps 等是缺口的中文名，报告与核验台共用同一套字面量，
// 避免「页面写缺步骤、报告写缺验证」这种同一件事两种说法。
const (
	DossierGapSteps      = "结构化复现步骤"
	DossierGapParam      = "POC 参数来源"
	DossierGapProof      = "可重放的证明报文（role=proof）"
	DossierGapImpact     = "影响说明（impact）"
	DossierGapRationale  = "POC 理由（why_target / why_endpoint / why_param / why_payload 至少两项）"
	DossierGapRepro      = "结构化复现（reproduction）"
	DossierGapTruncated  = "证明报文被截断"
	DossierGapInferredNo = "推断参数的推断理由"
)

// AssessDossier 判定一条漏洞档案的完整度。
//
// 判定只读结构化字段，不读 evidence 文本——从一段话里猜「有没有证明」正是
// 旧实现不可靠的原因。hasProof 由调用方给（绑定里存在 role=proof 的快照，或
// 非 HTTP 协议的原始报文），因为绑定关系在另一张表里。
func AssessDossier(repro *Reproduction, hasProof bool) DossierAssessment {
	if repro == nil || repro.Empty() {
		return DossierAssessment{State: DossierLegacy, Missing: []string{DossierGapRepro}}
	}
	var missing []string
	if len(repro.Steps) == 0 {
		missing = append(missing, DossierGapSteps)
	}
	if repro.HasParameterizedHTTPStep() && len(repro.ParamSources) == 0 {
		missing = append(missing, DossierGapParam)
	}
	for _, ps := range repro.ParamSources {
		if ps.Inferred && strings.TrimSpace(ps.InferredReason) == "" {
			missing = append(missing, DossierGapInferredNo+"（"+ps.Name+"）")
		}
	}
	if !hasProof {
		missing = append(missing, DossierGapProof)
	}
	if strings.TrimSpace(repro.Rationale.Impact) == "" {
		missing = append(missing, DossierGapImpact)
	}
	if repro.Rationale.Filled() < 2 {
		missing = append(missing, DossierGapRationale)
	}
	if len(missing) == 0 {
		return DossierAssessment{State: DossierComplete}
	}
	return DossierAssessment{State: DossierPartial, Missing: missing}
}

// NormalizeAssetURL 把任意地址收敛成「scheme://host[:port]/path」。
//
// 不做「智能补全」：没有 scheme 的输入返回空。报告里的资产定位宁可缺失，
// 也不能猜一个看起来合理的地址——那会让操作员点开别人的系统。
func NormalizeAssetURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	// 兼容「METHOD /path HTTP/1.1」这种请求行输入。
	if i := strings.Index(raw, " HTTP/"); i > 0 {
		raw = raw[:i]
	}
	fields := strings.Fields(raw)
	if len(fields) >= 2 && (strings.HasPrefix(fields[0], "GET") || strings.HasPrefix(fields[0], "POST") ||
		strings.HasPrefix(fields[0], "PUT") || strings.HasPrefix(fields[0], "DELETE") ||
		strings.HasPrefix(fields[0], "PATCH") || strings.HasPrefix(fields[0], "HEAD") ||
		strings.HasPrefix(fields[0], "OPTIONS")) {
		raw = fields[1]
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	u.Fragment = ""
	u.RawQuery = ""
	u.User = nil
	return u.Scheme + "://" + u.Host + u.Path
}

// dossierAssetURL 取档案的主受影响端点，优先级：POC 的 URL > 入口点里的 URL >
// 证据快照里第一条的 URL。三者都没有就留空（页面显示「未定位」）。
func dossierAssetURL(in RecordFindingInput, prepared []PreparedTrafficEvidence) string {
	if in.Reproduction != nil {
		if u := NormalizeAssetURL(in.Reproduction.Poc.URL); u != "" {
			return u
		}
		if u := NormalizeAssetURL(in.Reproduction.EntryPoint); u != "" {
			return u
		}
	}
	for _, p := range prepared {
		if u := NormalizeAssetURL(p.Snapshot.URL); u != "" {
			return u
		}
	}
	for _, st := range stepRequestsOf(in.Reproduction) {
		if u := NormalizeAssetURL(st); u != "" {
			return u
		}
	}
	return ""
}

func containsID(ids []int64, id int64) bool {
	for _, v := range ids {
		if v == id {
			return true
		}
	}
	return false
}

func stepRequestsOf(r *Reproduction) []string {
	if r == nil {
		return nil
	}
	out := make([]string, 0, len(r.Steps))
	for _, s := range r.Steps {
		out = append(out, s.Request)
	}
	return out
}

// hasProofEvidence 判断这条漏洞是否已有可重放的证明：绑定了 role=proof 的快照，
// 或者带了非 HTTP 协议的原始报文。
func hasProofEvidence(prepared []PreparedTrafficEvidence, in RecordFindingInput) bool {
	for _, p := range prepared {
		if strings.EqualFold(p.Ref.Role, "proof") {
			return true
		}
	}
	return strings.TrimSpace(in.RawRequest) != "" && strings.TrimSpace(in.RawResponse) != ""
}

// companyIDForTaskTx 取任务所属企业；任务不存在或未归属时返回 NULL。
func companyIDForTaskTx(tx *sql.Tx, taskID int64) (sql.NullInt64, error) {
	if taskID <= 0 {
		return sql.NullInt64{}, nil
	}
	var cid sql.NullInt64
	err := tx.QueryRow(`SELECT company_id FROM tasks WHERE id=$1`, taskID).Scan(&cid)
	if errors.Is(err, sql.ErrNoRows) {
		return sql.NullInt64{}, nil
	}
	return cid, err
}

// writeDossierTx 在漏洞落库的同一事务里补齐档案列与关联表。
//
// 为什么必须在同一事务：档案状态是导出闸门的判据，若与漏洞行分两次写，
// 会出现「漏洞在正文、档案说 legacy」的中间态，导出结果就不确定。
func writeDossierTx(tx *sql.Tx, findingID int64, in RecordFindingInput, prepared []PreparedTrafficEvidence, assetURL string, bindings []FindingTrafficBinding) error {
	// 绑定关系已落库时，以库里实际的 role 为准（可能包含 evidence_hint 继承来的）。
	hasProof := hasProofEvidence(prepared, in)
	if len(bindings) > 0 {
		for _, b := range bindings {
			if strings.EqualFold(b.Role, "proof") {
				hasProof = true
				break
			}
		}
	}
	assess := AssessDossier(in.Reproduction, hasProof)
	cid, err := companyIDForTaskTx(tx, in.TaskID)
	if err != nil {
		return err
	}
	if assess.State == DossierLegacy {
		// 存量/无复现的漏洞保持 legacy，不把它抬高成 partial——「没有档案」和
		// 「档案缺两笔」在页面上是两件事。定位列仍然补上，便于按 URL 检索。
		if _, err := tx.Exec(`UPDATE findings SET
			asset_url = CASE WHEN $2 <> '' THEN $2 ELSE asset_url END,
			company_id = COALESCE(company_id, $3)
			WHERE id=$1`, findingID, assetURL, cid); err != nil {
			return err
		}
		return syncFindingAssetsTx(tx, findingID, in.AssetIDs, assetURL)
	}
	if _, err := tx.Exec(`UPDATE findings SET
		asset_url = CASE WHEN $2 <> '' THEN $2 ELSE asset_url END,
		company_id = COALESCE(company_id, $3),
		dossier_state = $4,
		dossier_version = GREATEST(dossier_version, 1)
		WHERE id=$1`, findingID, assetURL, cid, assess.State); err != nil {
		return err
	}
	return syncFindingAssetsTx(tx, findingID, in.AssetIDs, assetURL)
}

// syncFindingAssetsTx 把资产绑定写成行（替代 asset_ids jsonb 的 JOIN 反查）。
// 主端点所在资产标 primary，其余标 related；jsonb 一列保留双写。
func syncFindingAssetsTx(tx *sql.Tx, findingID int64, assetIDs []int64, assetURL string) error {
	if len(assetIDs) == 0 {
		return nil
	}
	primary := sql.NullInt64{}
	if assetURL != "" {
		// 用 host 匹配资产的 ip/domain 列（assets 没有 address 列，只有 url/ip/domain，
		// url 带 scheme 与路径、ip/domain 是纯 host）。取不到就不标 primary，不猜。
		h := strings.TrimPrefix(strings.TrimPrefix(assetURL, "https://"), "http://")
		if i := strings.IndexByte(h, '/'); i >= 0 {
			h = h[:i]
		}
		// 端口单独拆：assetURL 是 host[:port]/path，ip/domain 列只存 host 不带端口。
		if i := strings.IndexByte(h, ':'); i >= 0 {
			h = h[:i]
		}
		var primaryID int64
		// 只在**本次落库的资产**（assetIDs）里找主端点。
		//
		// 之前这条 SQL 是 `WHERE (ip=$1 OR domain=$1) ORDER BY id LIMIT 1`——在非空资产库
		// 上它取的是全表同 host 的**最小 id**，而不是本次绑定的那条资产。同 host 有多条
		// 资产（同一主机的不同端口/路径）在渗透测试库里是常态，于是主端点被判成
		// related：finding_assets 里没有 primary 行，导出/检索按主端点定位就失效。
		// 现在把候选集限制在 assetIDs 内，用 ANY($2) 传入，并按 id 取最小（稳定、可重现）。
		if err := tx.QueryRow(`SELECT id FROM assets
			WHERE id = ANY($2::bigint[]) AND (ip=$1 OR domain=$1)
			ORDER BY id LIMIT 1`, h, assetIDs).Scan(&primaryID); err == nil {
			if containsID(assetIDs, primaryID) {
				primary = sql.NullInt64{Int64: primaryID, Valid: true}
			}
		}
	}
	for _, aid := range assetIDs {
		role := "related"
		if primary.Valid && primary.Int64 == aid {
			role = "primary"
		}
		if _, err := tx.Exec(`INSERT INTO finding_assets(finding_id, asset_id, url, role) VALUES($1,$2,$3,$4)
			ON CONFLICT (finding_id, asset_id) DO UPDATE SET url=EXCLUDED.url,
			role=CASE WHEN finding_assets.role='primary' THEN 'primary' ELSE EXCLUDED.role END`,
			findingID, aid, assetURL, role); err != nil {
			return err
		}
	}
	return nil
}

// RecomputeFindingDossier 在绑定变更后重算档案状态（绑定/解绑会改变 proof 是否存在）。
func (d *DB) RecomputeFindingDossier(ctx context.Context, findingID int64) error {
	var reproText string
	var assetURL string
	var hasProof bool
	err := d.QueryRowContext(ctx, `SELECT COALESCE(reproduction::text,''), COALESCE(asset_url,''),
		EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.finding_id=f.id AND lower(b.role)='proof')
		FROM findings f WHERE id=$1`, findingID).Scan(&reproText, &assetURL, &hasProof)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrEvidenceNotFound
	}
	if err != nil {
		return err
	}
	assess := AssessDossier(ParseReproduction(reproText), hasProof)
	_, err = d.ExecContext(ctx, `UPDATE findings SET dossier_state=CASE WHEN $2='legacy' AND dossier_state<>'legacy' THEN dossier_state ELSE $2 END,
		dossier_version=dossier_version+1 WHERE id=$1`, findingID, assess.State)
	return err
}

// SetFindingAnalysis 写入 LLM/人工分析补充（≤500 字纯文本）。
//
// 过滤是按「报告结构不可被内容改变」来的：标题、表格、图片一旦进来，模型就能
// 用一段话篡改章节结构。截断按字符而不是字节，避免把中文切成半个字。
func (d *DB) SetFindingAnalysis(ctx context.Context, findingID int64, body, source, model, promptHash string) error {
	body = SanitizeAnalysis(body)
	src := strings.ToLower(strings.TrimSpace(source))
	if src != "human" {
		src = "llm"
	}
	_, err := d.ExecContext(ctx, `INSERT INTO finding_analysis(finding_id, body, source, model, prompt_hash, chars, updated_at)
		VALUES($1,$2,$3,$4,$5,$6,now())
		ON CONFLICT (finding_id) DO UPDATE SET body=EXCLUDED.body, source=EXCLUDED.source,
		model=EXCLUDED.model, prompt_hash=EXCLUDED.prompt_hash, chars=EXCLUDED.chars, updated_at=now()`,
		findingID, body, src, strings.TrimSpace(model), strings.TrimSpace(promptHash), utf8.RuneCountInString(body))
	return err
}

// maxAnalysisChars 是分析补充的字数上限。长度本身就是一种结构：500 字以内
// 写不出第二套章节，模型只能补「为什么这里危险、边界在哪」。
const maxAnalysisChars = 500

// SanitizeAnalysis 去掉会改变报告结构的内容并截断。
func SanitizeAnalysis(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var kept []string
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "#") || strings.HasPrefix(t, "|") || strings.HasPrefix(t, "![") ||
			strings.HasPrefix(t, "---") || strings.HasPrefix(t, "```") || strings.HasPrefix(t, ">") {
			continue
		}
		t = strings.ReplaceAll(t, "**", "")
		kept = append(kept, t)
	}
	out := strings.Join(kept, "\n")
	if utf8.RuneCountInString(out) > maxAnalysisChars {
		r := []rune(out)
		out = string(r[:maxAnalysisChars]) + "…"
	}
	return out
}

// ComposeAnalysis 把复现里的「理由」整理成一段分析补充（≤500 字）。
//
// 报告里「为什么危险、边界在哪」以前是导出时现生成，同一份报告每次措辞都不同；
// 现在改成入库时固化：内容来自模型自己写的 rationale，导出只读。给不出理由的
// 就留空——空白比一段编造的影响描述更诚实。
func ComposeAnalysis(repro *Reproduction) string {
	if repro == nil {
		return ""
	}
	r := repro.Rationale
	var parts []string
	add := func(label, v string) {
		if v = strings.TrimSpace(v); v != "" {
			parts = append(parts, label+"："+v)
		}
	}
	add("影响", r.Impact)
	add("适用范围与限制", r.Limitation)
	add("为什么选这个目标", r.WhyTarget)
	add("为什么是这个接口", r.WhyEndpoint)
	add("为什么是这个参数", r.WhyParam)
	add("为什么是这个载荷", r.WhyPayload)
	if len(r.Bypass) > 0 {
		add("绕过说明", strings.Join(r.Bypass, "；"))
	}
	if len(parts) == 0 {
		return ""
	}
	return SanitizeAnalysis(strings.Join(parts, "\n"))
}

// writeAnalysisTx 在发现入库的同一事务里固化分析补充。
//
// 为什么必须进事务：分析和漏洞是同一份档案的两半，事务外写会出现「漏洞在、
// 分析丢」的中间态；导出时读到空分析又会以为「模型没写」，于是重新生成——
// 那就退回到「同一条漏洞每次报告措辞不同」的老问题。
func writeAnalysisTx(tx *sql.Tx, findingID int64, body, source string) error {
	body = SanitizeAnalysis(body)
	if body == "" {
		return nil
	}
	src := strings.ToLower(strings.TrimSpace(source))
	if src == "" {
		src = "agent"
	}
	_, err := tx.Exec(`INSERT INTO finding_analysis(finding_id, body, source, chars, updated_at)
		VALUES($1,$2,$3,$4,now())
		ON CONFLICT (finding_id) DO UPDATE SET body=EXCLUDED.body, source=EXCLUDED.source,
		chars=EXCLUDED.chars, updated_at=now()`,
		findingID, body, src, utf8.RuneCountInString(body))
	return err
}

// FindAnalyses 批量读分析补充（导出用）。空结果不含 key，调用方按「没有分析」处理。
func (d *DB) FindAnalyses(findingIDs []int64) (map[int64]string, error) {
	out := map[int64]string{}
	if len(findingIDs) == 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT finding_id, body FROM finding_analysis WHERE finding_id = ANY($1)`, findingIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var body sql.NullString
		if err := rows.Scan(&id, &body); err != nil {
			return nil, err
		}
		if body.Valid && strings.TrimSpace(body.String) != "" {
			out[id] = body.String
		}
	}
	return out, rows.Err()
}

// GetFindingAnalysis 读取分析补充（无记录返回空串）。
func (d *DB) GetFindingAnalysis(ctx context.Context, findingID int64) (string, error) {
	var body string
	err := d.QueryRowContext(ctx, `SELECT COALESCE(body,'') FROM finding_analysis WHERE finding_id=$1`, findingID).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return body, err
}

// ArchiveLegacyReports 把存量 LLM 报告搬进 finding_report_archive 并清空正文来源。
//
// 一次性、幂等：只搬「有内容且不是确定性生成」的报告。搬完 findings.report 仍然
// 保留原文（历史留档），但报告渲染不再读它——读路径改由 finding_analysis 提供。
func (d *DB) ArchiveLegacyReports(ctx context.Context) (int, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, report FROM findings
		WHERE COALESCE(report,'') <> '' AND report NOT LIKE '%jingwei:auto-report%'
		AND NOT EXISTS (SELECT 1 FROM finding_report_archive a WHERE a.finding_id=findings.id)`)
	if err != nil {
		return 0, err
	}
	type rec struct {
		id   int64
		body string
	}
	var batch []rec
	for rows.Next() {
		var r rec
		if err := rows.Scan(&r.id, &r.body); err != nil {
			rows.Close()
			return 0, err
		}
		batch = append(batch, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	for _, r := range batch {
		sum := sha256.Sum256([]byte(r.body))
		if _, err := d.ExecContext(ctx, `INSERT INTO finding_report_archive(finding_id, body, sha256)
			VALUES($1,$2,$3) ON CONFLICT (finding_id) DO NOTHING`, r.id, r.body, hex.EncodeToString(sum[:])); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// =====================================================================
// 机器产出漏洞的资产定位（逻辑/专项探测等不走 RecordFinding 的写入路径）
// =====================================================================
//
// 为什么单独开一组方法：RecordFinding 走完整档案流程（复现步骤 + 流量快照），
// 而专项探测（logic_probe / sqli_probe / xss_probe）只有「目标 URL + 原始报文」，
// 没有结构化复现。它们原先直接调 UpsertFinding(0, 0, ..., nil, key)——taskID、
// nodeID、assetIDs 全空，asset_url 列更是压根不在 INSERT 语句里。结果是这些
// 漏洞在库里成了孤儿：按资产树、按任务、按 URL 检索都查不到，页面上显示 0。
//
// 这里补的定位能力刻意保持「精确优先、不猜」：
//   - 资产匹配只认 service/http 的 url 全等，不做 host 兜底。同一 IP 上多端口
//     service 资产在渗透库里是常态，按 host 匹配会把漏洞挂到错误端口的资产上。
//   - 匹配不到就不关联，asset_url 仍然写（便于按 URL 检索），绝不伪造资产 id。

// AssetIDByServiceURL 按 service/http 资产的 url 全等查资产 id。
// 找不到返回 (0, false)；不做 host/端口的模糊兜底，理由见上。
func (d *DB) AssetIDByServiceURL(rawURL string) (int64, bool) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return 0, false
	}
	var id int64
	err := d.QueryRow(`SELECT id FROM assets
		WHERE type='service' AND service_type='http' AND url=$1
		ORDER BY id LIMIT 1`, rawURL).Scan(&id)
	if err != nil {
		return 0, false
	}
	return id, true
}

// AssetIDsByServiceURLs 批量版：一次查多个 url，避免逐条 finding 往返数据库。
// 返回 url -> assetID 映射，只含命中的。
func (d *DB) AssetIDsByServiceURLs(rawURLs []string) map[string]int64 {
	out := map[string]int64{}
	uniq := make([]string, 0, len(rawURLs))
	seen := map[string]bool{}
	for _, u := range rawURLs {
		u = strings.TrimSpace(u)
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		uniq = append(uniq, u)
	}
	if len(uniq) == 0 {
		return out
	}
	rows, err := d.Query(`SELECT DISTINCT ON (url) url, id FROM assets
		WHERE type='service' AND service_type='http' AND url = ANY($1::text[])
		ORDER BY url, id`, uniq)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var u string
		var id int64
		if err := rows.Scan(&u, &id); err != nil {
			return out
		}
		out[u] = id
	}
	return out
}

// AssetIDsByProbeOrigins 是探测类漏洞（logic_probe 等）实际该用的定位入口：
// 先按 service/http 的 url 全等，miss 再按 host 精确落到域名资产 / IP 资产。
//
// 为什么需要第二层：生产上 694 个 logic_probe 任务里只有 11 个 target 存在
// service/http 资产，其余全是「只登记了域名、没有具体 http service 资产」的站点
// （assets 里是 type='root_domain' 或 'subdomain'，url 列为空）。只做 url 全等
// 的话，这些站点的漏洞照样全部落进「未关联资产」，等于修复只覆盖了 1.6%。
//
// 为什么第二层仍然安全（这是关键区别，不能退化成按 host 匹配 service 资产）：
//   - 第一层刻意不做 host 兜底：同一 IP 上多端口 service 资产是渗透库常态，
//     按 host 匹配 service 会把漏洞挂到错误端口的资产上（生产实测：5 个任务
//     因此命中 156 行）。
//   - 第二层只匹配**非 service** 资产：uq_av2_root_domain / uq_av2_ip 都是唯一
//     索引，subdomain 由 (domain, record_type) 唯一——同一个 host 命中的是
//     「这个域名/IP 本身」这条资产，不存在「挂到别的端口」的问题。
//     端口信息仍然保留在 findings.asset_url 里，不丢精度。
//
// 优先级：url 全等 > subdomain > root_domain > ip 资产 > 剥 www. 后的 root_domain。
// 同一 host 命中多条 subdomain（不同 record_type）时取 id 最小的一条，保证结果稳定可复现。
func (d *DB) AssetIDsByProbeOrigins(origins []string) map[string]int64 {
	out := d.AssetIDsByServiceURLs(origins)

	// 收集第一层没命中的 origin 的 host。
	hostToOrigins := map[string][]string{}
	hostList := make([]string, 0, len(origins))
	for _, o := range origins {
		o = strings.TrimSpace(o)
		if o == "" {
			continue
		}
		if _, ok := out[o]; ok {
			continue
		}
		u, err := url.Parse(o)
		if err != nil || u.Host == "" {
			continue
		}
		h := u.Hostname()
		if h == "" {
			continue
		}
		if _, seen := hostToOrigins[h]; !seen {
			hostList = append(hostList, h)
		}
		hostToOrigins[h] = append(hostToOrigins[h], o)
	}
	if len(hostList) == 0 {
		return out
	}

	// 第二层 a) 域名资产：subdomain 优先于 root_domain。
	domainAsset := map[string]int64{}
	rows, err := d.Query(`SELECT DISTINCT ON (domain) domain, id FROM assets
		WHERE domain = ANY($1::text[]) AND type IN ('subdomain','root_domain')
		ORDER BY domain, (CASE type WHEN 'subdomain' THEN 0 ELSE 1 END), id`, hostList)
	if err == nil {
		for rows.Next() {
			var dom string
			var id int64
			if err := rows.Scan(&dom, &id); err != nil {
				break
			}
			domainAsset[dom] = id
		}
		rows.Close()
	}

	// 第二层 b) IP 资产（host 是 IP 字面量时才会命中）。
	ipAsset := map[string]int64{}
	rows2, err := d.Query(`SELECT ip, id FROM assets
		WHERE type='ip' AND ip = ANY($1::text[])`, hostList)
	if err == nil {
		for rows2.Next() {
			var ip string
			var id int64
			if err := rows2.Scan(&ip, &id); err != nil {
				break
			}
			ipAsset[ip] = id
		}
		rows2.Close()
	}

	// 第二层 c) www. 前缀兜底：只退到 root_domain，不退到 subdomain。
	// 生产上存在「只登记了 example.com，没有 www.example.com 资产」的站点，
	// 这时把 www.example.com:12124 的漏洞挂到 example.com 的 root_domain 资产上，
	// 比让它落进「未关联资产」好；root_domain 有唯一索引，不会指错对象。
	// 刻意只剥 www. 这一个前缀，不做「取最后两段当主域」那种泛化——那会把
	// a.b.example.com 的漏洞挂到 example.com 上，跨站误挂。
	wwwHosts := make([]string, 0, len(hostList))
	for _, h := range hostList {
		if _, ok := domainAsset[h]; ok {
			continue
		}
		if _, ok := ipAsset[h]; ok {
			continue
		}
		if strings.HasPrefix(strings.ToLower(h), "www.") && len(h) > 4 {
			wwwHosts = append(wwwHosts, h[4:])
		}
	}
	rootAsset := map[string]int64{}
	if len(wwwHosts) > 0 {
		rows3, err := d.Query(`SELECT domain, id FROM assets
			WHERE type='root_domain' AND domain = ANY($1::text[])`, wwwHosts)
		if err == nil {
			for rows3.Next() {
				var dom string
				var id int64
				if err := rows3.Scan(&dom, &id); err != nil {
					break
				}
				rootAsset[dom] = id
			}
			rows3.Close()
		}
	}

	for h, os := range hostToOrigins {
		id, ok := domainAsset[h]
		if !ok {
			id, ok = ipAsset[h]
		}
		if !ok && len(h) > 4 && strings.HasPrefix(strings.ToLower(h), "www.") {
			id, ok = rootAsset[h[4:]]
		}
		if !ok || id <= 0 {
			continue
		}
		for _, o := range os {
			out[o] = id
		}
	}
	return out
}

// LinkFindingAsset 把一条已落库的 finding 关联到资产：
// 补 asset_url / asset_ids 两列，并同步 finding_assets 关联表。
//
// assetIDs 为空时仍然写 asset_url（让「按 URL 检索」和资产树的未关联桶都能用），
// 但不写 finding_assets——关联表只存真实存在的资产关系。
// assetURL 为空且 assetIDs 为空时整条调用是 no-op。
func (d *DB) LinkFindingAsset(findingID int64, assetURL string, assetIDs []int64) error {
	if findingID <= 0 {
		return fmt.Errorf("findingID 无效: %d", findingID)
	}
	assetURL = strings.TrimSpace(assetURL)
	if assetURL == "" && len(assetIDs) == 0 {
		return nil
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	assetIDs = dedupeInt64(assetIDs)
	aidsJSON, _ := json.Marshal(assetIDs)
	if assetIDs == nil {
		aidsJSON = []byte("[]")
	}
	// asset_url 只在传了值时覆盖，避免把已有的定位抹掉；
	// asset_ids 只在本次真的解析出资产时覆盖，避免把已有人工关联清空。
	if _, err := tx.Exec(`UPDATE findings SET
		asset_url = CASE WHEN $2 <> '' THEN $2 ELSE asset_url END,
		asset_ids = CASE WHEN $3::jsonb <> '[]'::jsonb THEN $3::jsonb ELSE asset_ids END
		WHERE id=$1`, findingID, assetURL, string(aidsJSON)); err != nil {
		return err
	}
	if len(assetIDs) > 0 {
		if err := syncFindingAssetsTx(tx, findingID, assetIDs, assetURL); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func dedupeInt64(ids []int64) []int64 {
	if len(ids) == 0 {
		return nil
	}
	out := make([]int64, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}
