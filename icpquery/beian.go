package icpquery

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ── 备案记录类型 ─────────────────────────────────────────────────────────

// Record 是一条备案查询结果（按主办单位名称查询返回的网站备案行）。
type Record struct {
	UnitName    string `json:"unitName"`    // 主办单位名称
	UnitNature  string `json:"unitNature"`  // 主办单位性质（企业/事业单位/个人…）
	SiteLicense string `json:"siteLicense"` // 网站备案号，如 京ICP备12345678号-1
	SiteName    string `json:"siteName"`    // 网站名称
	SiteDomain  string `json:"siteDomain"`  // 备案域名（可能多条以 ; 分隔）
	MainLicense string `json:"mainLicense"` // 主体备案号
	UpdateDate  string `json:"updateDate"`  // 审核时间
	ServiceType string `json:"serviceType"` // 服务类型（网站/APP）
}

// QueryResult 是一次完整查询的汇总（多页翻完）。
type QueryResult struct {
	Company string   `json:"company"`
	Total   int      `json:"total"`
	Records []Record `json:"records"`
	Domains []string `json:"domains"` // 去重后的备案域名清单（资产测绘的落点）
	Note    string   `json:"note,omitempty"`
}

// ── 应用层协议 ───────────────────────────────────────────────────────────
//
// 应用层协议（token + 点选验证码 + sign 头）按 2023 新版系统的公开逆向资料整理。
// 工信部前端不定期改版；端点路径、头名、签名算法集中在下方 Endpoints 结构，
// 运行时校准或改版后只改这一处（流程代码不动）。校准工具：cmd/icpquery calibrate
// （穿 JSL 抓首页与 JS 包，从中检索真实端点）。

// Endpoints 是备案系统应用层接口的可校准配置。
type Endpoints struct {
	Base        string // 站点根
	TokenPath   string // 取 token（uuid）的端点
	CaptchaPath string // 取点选验证码图的端点
	CheckPath   string // 校验点选坐标的端点
	SearchPath  string // 备案查询端点
	// 查询请求体字段名（JSON）
	FieldUnitName string
	FieldName     string // 域名查备案时的字段
	FieldPageNum  string
	FieldPageSize string
	// 响应字段
	RespListKey  string // 响应里记录数组的键（"params.list" 形式点分层级）
	RespTotalKey string
	// 请求头
	HeaderToken string // 携带 token 的头名
	HeaderSign  string // 签名头名
	HeaderTime  string // 时间戳头名
	// SignFunc 计算查询请求的 sign 头（token+timestamp → 签名）。校准后注入；
	// nil 表示该系统版本不需要 sign 头。
	SignFunc func(token, timestamp string) string
}

// DefaultEndpoints 是按公开逆向资料整理的默认值；校准后整体替换。
var DefaultEndpoints = Endpoints{
	Base:          "https://beian.miit.gov.cn",
	TokenPath:     "/api/v1/common/token",
	CaptchaPath:   "/api/v1/common/captcha",
	CheckPath:     "/api/v1/common/check",
	SearchPath:    "/api/v1/record/search",
	FieldUnitName: "unitName",
	FieldName:     "domain",
	FieldPageNum:  "pageNum",
	FieldPageSize: "pageSize",
	RespListKey:   "params.list",
	RespTotalKey:  "params.lastPage",
	HeaderToken:   "token",
	HeaderSign:    "sign",
	HeaderTime:    "timestamp",
}

// md5Sign 是 2023 新版的公开签名算法之一（校准后替换为 JS 实证算法）。
func md5Sign(token, timestamp string) string {
	sum := md5.Sum([]byte("timestamp=" + timestamp + "&token=" + token))
	return hex.EncodeToString(sum[:])
}

// CaptchaSolver 是点选验证码求解接口。MIIT 验证码为「按提示顺序点击图中汉字」。
// image 为验证码主图（PNG/JPEG 原始字节），tipImage 为提示小图（要点的字，
// 可为空），tipText 为文本提示（可为空），返回点击坐标序列（像素，图内坐标系）。
//
// 平台侧默认实现 ExternalOCRSolver：对接外部 OCR HTTP 服务（如 ddddocr/自建服务）。
// 平台 Agent 层无视觉模型，本地解点选码需要外部服务；未配置时查询降级失败并给出
// 明确报错（不会静默返回空结果冒充「无备案」）。
type CaptchaSolver interface {
	Solve(ctx context.Context, image, tipImage []byte, tipText string) ([]Point, error)
}

// Point 是一个点击坐标。
type Point struct {
	X int `json:"x"`
	Y int `json:"y"`
}

// ExternalOCRSolver 通过外部 HTTP 服务解点选验证码：POST {url}
// body={"image":"<base64>","tip_image":"<base64可选>","tip":"<文本可选>"}
// → {"points":[{"x":..,"y":..}]}。
type ExternalOCRSolver struct {
	URL  string
	HTTP *http.Client
}

// NewExternalOCRSolver 创建外部 OCR 求解器；url 为空返回 nil（未配置态）。
func NewExternalOCRSolver(url string) *ExternalOCRSolver {
	if strings.TrimSpace(url) == "" {
		return nil
	}
	return &ExternalOCRSolver{URL: strings.TrimSpace(url), HTTP: &http.Client{Timeout: 30 * time.Second}}
}

type ocrResponse struct {
	Points []Point `json:"points"`
	Error  string  `json:"error"`
}

// Solve 调外部服务解题。
func (s *ExternalOCRSolver) Solve(ctx context.Context, image, tipImage []byte, tipText string) ([]Point, error) {
	if s == nil || s.URL == "" {
		return nil, fmt.Errorf("未配置点选验证码 OCR 服务")
	}
	payload := map[string]any{"image": encodeBase64(image)}
	if len(tipImage) > 0 {
		payload["tip_image"] = encodeBase64(tipImage)
	}
	if tipText != "" {
		payload["tip"] = tipText
	}
	raw, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, strings.NewReader(string(raw)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("OCR 服务不可达: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("OCR 服务返回 %d", resp.StatusCode)
	}
	var out ocrResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("OCR 响应解析失败: %w", err)
	}
	if out.Error != "" {
		return nil, fmt.Errorf("OCR 求解失败: %s", out.Error)
	}
	if len(out.Points) == 0 {
		return nil, fmt.Errorf("OCR 返回空坐标")
	}
	return out.Points, nil
}

func encodeBase64(b []byte) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var sb strings.Builder
	for i := 0; i < len(b); i += 3 {
		rem := len(b) - i
		sb.WriteByte(chars[b[i]>>2])
		var b1, b2 byte
		switch {
		case rem >= 3:
			b1 = b[i+1]
			b2 = b[i+2]
		case rem == 2:
			b1 = b[i+1]
		}
		sb.WriteByte(chars[(b[i]&3)<<4|b1>>4])
		if rem >= 2 {
			sb.WriteByte(chars[(b1&15)<<2|b2>>6])
		} else {
			sb.WriteByte('=')
		}
		if rem >= 3 {
			sb.WriteByte(chars[b2&63])
		} else {
			sb.WriteByte('=')
		}
	}
	return sb.String()
}

// ── 备案查询客户端 ───────────────────────────────────────────────────────

// BeianClient 组合基础客户端 + 协议配置 + 验证码求解，实现完整查询流程。
type BeianClient struct {
	cli      *Client
	eps      Endpoints
	solver   CaptchaSolver
	pageSize int
	maxPages int
	// Logf 可选调试日志（校准与排查用；nil=静默）。
	Logf func(format string, args ...any)
}

// NewBeianClient 创建备案查询客户端。solver 可为 nil（未配置 OCR，验证码环节
// 将明确报错而不是静默失败）。
func NewBeianClient(cli *Client, eps Endpoints, solver CaptchaSolver) *BeianClient {
	if eps.Base == "" {
		eps = DefaultEndpoints
	}
	return &BeianClient{cli: cli, eps: eps, solver: solver, pageSize: 40, maxPages: 25}
}

func (b *BeianClient) logf(format string, args ...any) {
	if b.Logf != nil {
		b.Logf(format, args...)
	}
}

// QueryByUnit 按主办单位名称查询备案记录：token → 验证码 → 分页查询。
// 返回汇总结果（含去重域名清单）。
func (b *BeianClient) QueryByUnit(ctx context.Context, unitName string) (*QueryResult, error) {
	unitName = strings.TrimSpace(unitName)
	if unitName == "" {
		return nil, fmt.Errorf("主办单位名称为空")
	}
	// 1. token
	token, err := b.fetchToken(ctx)
	if err != nil {
		return nil, fmt.Errorf("获取 token 失败: %w", err)
	}
	// 2. 点选验证码（求解 → 校验），失败即终止并如实报错
	if err := b.passCaptcha(ctx, token); err != nil {
		return nil, fmt.Errorf("验证码环节失败: %w", err)
	}
	// 3. 分页查询
	out := &QueryResult{Company: unitName}
	for page := 1; page <= b.maxPages; page++ {
		list, total, err := b.searchPage(ctx, token, map[string]any{
			b.eps.FieldUnitName: unitName,
			b.eps.FieldPageNum:  page,
			b.eps.FieldPageSize: b.pageSize,
		})
		if err != nil {
			if page == 1 {
				return nil, err
			}
			out.Note = fmt.Sprintf("第 %d 页起查询失败: %v（已返回前序页）", page, err)
			break
		}
		out.Records = append(out.Records, list...)
		if len(list) == 0 || (total > 0 && len(out.Records) >= total) {
			break
		}
	}
	out.Total = len(out.Records)
	out.Domains = extractDomains(out.Records)
	return out, nil
}

// fetchToken 取查询令牌。
func (b *BeianClient) fetchToken(ctx context.Context) (string, error) {
	body, status, err := b.cli.Get(ctx, b.eps.Base+b.eps.TokenPath)
	if err != nil {
		return "", err
	}
	b.logf("token: HTTP %d, %d 字节: %s", status, len(body), clip(body, 300))
	if status != 200 {
		return "", fmt.Errorf("token 端点 HTTP %d", status)
	}
	var resp map[string]any
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		return "", fmt.Errorf("token 响应解析失败: %w", err)
	}
	// 兼容多种字段名：data.token / data.uuid / 顶层 token/uuid
	for _, path := range [][]string{{"data", "token"}, {"data", "uuid"}, {"token"}, {"uuid"}} {
		if v := digValue(resp, path); v != nil {
			if s, ok := v.(string); ok && s != "" {
				return s, nil
			}
		}
	}
	return "", fmt.Errorf("token 响应无令牌字段（msg=%v）——端点或字段名需校准", clip(body, 200))
}

// passCaptcha 走完整验证码流程：取图 → 求解 → 提交坐标。
// 校验不通过时自动取新图重试，最多 captchaMaxTries 次。
const captchaMaxTries = 3

func (b *BeianClient) passCaptcha(ctx context.Context, token string) error {
	if b.solver == nil {
		// 先探测一次验证码端点，把真实响应带给调用方（校准线索），再报未配置。
		capURL := fmt.Sprintf("%s?%s=%s", b.eps.Base+b.eps.CaptchaPath, b.eps.HeaderToken, token)
		if imgBody, status, err := b.cli.Get(ctx, capURL); err == nil {
			b.logf("captcha(未配置求解器): HTTP %d, %d 字节: %s", status, len(imgBody), clip(imgBody, 300))
		}
		return fmt.Errorf("未配置点选验证码求解器（OCR 服务），无法自动求解")
	}
	for try := 1; try <= captchaMaxTries; try++ {
		image, tipImage, tipText, err := b.fetchCaptcha(ctx, token)
		if err != nil {
			return err
		}
		points, err := b.solver.Solve(ctx, image, tipImage, tipText)
		if err != nil {
			return fmt.Errorf("求解失败(第 %d 次): %w", try, err)
		}
		if err := b.checkCaptcha(ctx, token, points); err != nil {
			b.logf("check 第 %d 次未通过: %v", try, err)
			if try == captchaMaxTries {
				return err
			}
			continue
		}
		return nil
	}
	return fmt.Errorf("验证码校验失败")
}

// fetchCaptcha 取验证码图：兼容 JSON(base64 字段) 与二进制图两种响应形态，
// 主图/提示图/文本提示三种提示载体。
func (b *BeianClient) fetchCaptcha(ctx context.Context, token string) (image, tipImage []byte, tipText string, err error) {
	capURL := fmt.Sprintf("%s?%s=%s", b.eps.Base+b.eps.CaptchaPath, b.eps.HeaderToken, token)
	body, status, err := b.cli.Get(ctx, capURL)
	if err != nil {
		return nil, nil, "", err
	}
	b.logf("captcha: HTTP %d, %d 字节, 前 120 字节: %q", status, len(body), clip(body, 120))
	if status != 200 {
		return nil, nil, "", fmt.Errorf("验证码端点 HTTP %d: %s", status, clip(body, 200))
	}
	trimmed := strings.TrimSpace(body)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var resp map[string]any
		if jerr := json.Unmarshal([]byte(body), &resp); jerr == nil {
			data, _ := resp["data"].(map[string]any)
			if data == nil {
				data = resp
			}
			main := firstB64(data, "image", "bigImage", "captcha", "img")
			tip := firstB64(data, "smallImage", "tipImage", "tip_image", "small")
			tipText = str(data, "tip", "tipText", "tip_text", "desc")
			if len(main) > 0 {
				return main, tip, tipText, nil
			}
			if code, _ := toInt(resp["code"]); code != 0 && code != 200 {
				return nil, nil, "", fmt.Errorf("验证码响应码 %d（msg=%s）", code, str(resp, "msg", "message"))
			}
		}
	}
	// 二进制图直出
	if sniffImage([]byte(body)) != "" {
		return []byte(body), nil, "", nil
	}
	return nil, nil, "", fmt.Errorf("验证码响应无法解析（前 200 字节：%s）——字段名需校准", clip(body, 200))
}

// checkCaptcha 提交点选坐标校验。
func (b *BeianClient) checkCaptcha(ctx context.Context, token string, points []Point) error {
	pointJSON, _ := json.Marshal(points)
	checkURL := fmt.Sprintf("%s?%s=%s", b.eps.Base+b.eps.CheckPath, b.eps.HeaderToken, token)
	body, status, err := b.cli.PostJSON(ctx, checkURL, fmt.Sprintf(`{"pointJson":%s}`, pointJSON), nil)
	if err != nil {
		return err
	}
	b.logf("check: HTTP %d, 响应: %s", status, clip(body, 300))
	if status != 200 {
		return fmt.Errorf("验证码校验 HTTP %d: %s", status, clip(body, 200))
	}
	var resp map[string]any
	if err := json.Unmarshal([]byte(body), &resp); err == nil {
		if code, ok := toInt(resp["code"]); ok && code != 200 {
			return fmt.Errorf("验证码校验返回码 %d（%s）", code, str(resp, "msg", "message"))
		}
	}
	return nil
}

// searchPage 执行一页查询并解析记录列表。
func (b *BeianClient) searchPage(ctx context.Context, token string, params map[string]any) ([]Record, int, error) {
	raw, _ := json.Marshal(params)
	ts := fmt.Sprintf("%d", time.Now().UnixMilli())
	headers := map[string]string{
		b.eps.HeaderToken: token,
		b.eps.HeaderTime:  ts,
	}
	if b.eps.SignFunc != nil {
		headers[b.eps.HeaderSign] = b.eps.SignFunc(token, ts)
	}
	body, status, err := b.cli.PostJSON(ctx, b.eps.Base+b.eps.SearchPath, string(raw), headers)
	if err != nil {
		return nil, 0, err
	}
	b.logf("search p%v: HTTP %d, %d 字节, 前 200 字节: %s", params[b.eps.FieldPageNum], status, len(body), clip(body, 200))
	if status != 200 {
		return nil, 0, fmt.Errorf("查询端点 HTTP %d（响应前 200 字节：%s）", status, clip(body, 200))
	}
	var resp map[string]any
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		return nil, 0, fmt.Errorf("查询响应解析失败: %w", err)
	}
	if code, ok := toInt(resp["code"]); ok && code != 200 {
		return nil, 0, fmt.Errorf("查询返回码 %d（%s）", code, str(resp, "msg", "message"))
	}
	list := digList(resp, strings.Split(b.eps.RespListKey, "."))
	total := 0
	if tv := digValue(resp, strings.Split(b.eps.RespTotalKey, ".")); tv != nil {
		if n, ok := toInt(tv); ok {
			total = n
		}
	}
	var records []Record
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			records = append(records, Record{
				UnitName:    str(m, "unitName", "unit_name"),
				UnitNature:  str(m, "unitNature", "unit_nature"),
				SiteLicense: str(m, "siteLicense", "site_license", "serviceLicence"),
				SiteName:    str(m, "siteName", "site_name"),
				SiteDomain:  str(m, "siteDomain", "site_domain", "domains"),
				MainLicense: str(m, "mainLicense", "main_license"),
				UpdateDate:  str(m, "updateDate", "update_date", "updateTime"),
				ServiceType: str(m, "serviceType", "service_type"),
			})
		}
	}
	return records, total, nil
}

// extractDomains 从记录里抽出全部域名（备案行 siteDomain 可能含多域名分号分隔）。
func extractDomains(records []Record) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range records {
		for _, d := range strings.Split(r.SiteDomain, ";") {
			d = strings.TrimSpace(strings.ToLower(d))
			if d == "" || seen[d] {
				continue
			}
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// sniffImage 按魔数识别图片类型。
func sniffImage(b []byte) string {
	if len(b) >= 8 && b[0] == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G' {
		return "png"
	}
	if len(b) >= 3 && b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff {
		return "jpg"
	}
	if len(b) >= 6 && string(b[:6]) == "GIF8" {
		return "gif"
	}
	if len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP" {
		return "webp"
	}
	return ""
}

// SniffImageType 按魔数识别图片类型（png/jpg/gif/webp，未知返回空串）。
func SniffImageType(b []byte) string { return sniffImage(b) }

// firstB64 从 map 里取第一个非空的 base64 图片字段并解码。
func firstB64(m map[string]any, names ...string) []byte {
	for _, n := range names {
		if v, ok := m[n]; ok {
			if s, ok := v.(string); ok && s != "" {
				if img := decodeB64(s); len(img) > 0 {
					return img
				}
			}
		}
	}
	return nil
}

func decodeB64(s string) []byte {
	if s == "" {
		return nil
	}
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "base64,"); i > 0 && strings.HasPrefix(s, "data:") {
		s = s[i+len("base64,"):]
	}
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	vals := map[byte]int{}
	for i, c := range []byte(chars) {
		vals[c] = i
	}
	var out []byte
	var buf int
	var bits int
	for _, c := range []byte(s) {
		if c == '=' || c == '\n' || c == '\r' {
			continue
		}
		v, ok := vals[c]
		if !ok {
			return nil
		}
		buf = buf<<6 | v
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(buf>>bits))
		}
	}
	return out
}

func digList(root map[string]any, path []string) []any {
	cur := digValue(root, path)
	if l, ok := cur.([]any); ok {
		return l
	}
	return nil
}

func digValue(root any, path []string) any {
	cur := root
	for _, k := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[k]
	}
	return cur
}

func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

func toInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	}
	return 0, false
}
