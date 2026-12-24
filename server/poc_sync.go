package server

import (
	"archive/zip"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/internal/tmpstore"
	"github.com/Domren/jingwei/pocparse"
)

// nucleiTemplatesZip 是 projectdiscovery/nuclei-templates 的主分支压缩包。
// 用 codeload 而不是 git clone：镜像里没有 git，也不该为了同步模板装一个。
const nucleiTemplatesZip = "https://codeload.github.com/projectdiscovery/nuclei-templates/zip/refs/heads/main"

// nucleiTemplatesMirrors 是内置的国内 GitHub 加速前缀，按顺序尝试。
// 同步优先在线拉最新 main 分支（镜像内置库只是构建期快照，拿不到之后新披露的
// CVE）；国内直连 codeload 常被限速到无法完成，所以先走这些加速前缀，全部失败
// 再直连，最后才回退内置快照。
var nucleiTemplatesMirrors = []string{
	"https://ghfast.top/",
	"https://ghproxy.net/",
	"https://gh-proxy.com/",
	"https://ghproxy.cc/",
	"https://mirror.ghproxy.com/",
}

// nucleiTemplatesSrcs 返回依次尝试的下载地址：加速源包装在前，直连压后兜底。
func nucleiTemplatesSrcs() []string {
	out := make([]string, 0, len(nucleiTemplatesMirrors)+1)
	for _, m := range nucleiTemplatesMirrors {
		out = append(out, m+nucleiTemplatesZip)
	}
	out = append(out, nucleiTemplatesZip)
	return out
}

// 同步隔离保证：runNucleiSync 只调用 CreatePOCTemplate（INSERT ... ON CONFLICT DO NOTHING），
// 绝不 DELETE 或 UPDATE 既有行。因此本地导入的 source='cn_catalog'（及 manual 等）POC
// 在点击「POC 同步」后一定完整保留；对应的分类/指纹元数据保存在 poc_catalog 表。
const nucleiSyncSource = "nuclei"
const localPOCSource = "cn_catalog"

// nucleiSyncWorkers 与 cmd/pocsync 保持一致：解析是 CPU 活，写库是 IO 活，
// 8 路足够把一万多个模板压到一两分钟，又不会把容器内存打满。
const nucleiSyncWorkers = 8

var nucleiSkipDirs = map[string]bool{
	"workflows": true, // 多模板编排，YAML 结构与单模板不同
	"helpers":   true, // 片段包含，不是可执行模板
	"profiles":  true, // 扫描档案：只列模板目录，没有 info.name，不是模板
	".github":   true,
	".git":      true,
}

// nucleiSkipFiles 是仓库里长得像 YAML、但不是可执行模板的配置文件（无 info.name）。
var nucleiSkipFiles = map[string]bool{
	".pre-commit-config.yml":  true,
	"wappalyzer-mapping.yml":  true,
	"wappalyzer-mapping.yaml": true,
}

// pocSyncState 记一次 nuclei 模板同步的进度。进程内单例：同一时间只允许一个
// 同步在跑，重复点击返回 409。
type pocSyncState struct {
	mu         sync.Mutex
	running    bool
	stage      string
	total      int64
	imported   int64
	dup        int64
	failed     int64
	startedAt  time.Time
	finishedAt time.Time
	errMsg     string
}

type pocSyncStatusDTO struct {
	Running    bool   `json:"running"`
	Stage      string `json:"stage"`
	Total      int64  `json:"total"`
	Imported   int64  `json:"imported"`
	Dup        int64  `json:"dup"`
	Failed     int64  `json:"failed"`
	StartedAt  string `json:"started_at,omitempty"`
	FinishedAt string `json:"finished_at,omitempty"`
	Error      string `json:"error,omitempty"`
}

func (st *pocSyncState) snapshot() pocSyncStatusDTO {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := pocSyncStatusDTO{
		Running:  st.running,
		Stage:    st.stage,
		Total:    atomic.LoadInt64(&st.total),
		Imported: atomic.LoadInt64(&st.imported),
		Dup:      atomic.LoadInt64(&st.dup),
		Failed:   atomic.LoadInt64(&st.failed),
		Error:    st.errMsg,
	}
	if !st.startedAt.IsZero() {
		out.StartedAt = st.startedAt.Format(time.RFC3339)
	}
	if !st.finishedAt.IsZero() {
		out.FinishedAt = st.finishedAt.Format(time.RFC3339)
	}
	return out
}

func (st *pocSyncState) setStage(stage string) {
	st.mu.Lock()
	st.stage = stage
	st.mu.Unlock()
}

func (st *pocSyncState) fail(err error) {
	st.mu.Lock()
	st.errMsg = err.Error()
	st.stage = "失败"
	st.mu.Unlock()
}

// pgSyncNucleiPOCs starts a background sync from the official nuclei-templates
// repository. The download+parse can take minutes, so the request only flips the
// state and the UI polls GET /api/pocs/sync-nuclei for progress.
func (s *Server) pgSyncNucleiPOCs(w http.ResponseWriter, r *http.Request) {
	st := s.pocSync
	st.mu.Lock()
	if st.running {
		st.mu.Unlock()
		writeErr(w, 409, "同步已在进行中，请等待当前任务完成")
		return
	}
	st.running = true
	st.stage = "准备下载"
	st.errMsg = ""
	st.startedAt = time.Now()
	st.finishedAt = time.Time{}
	atomic.StoreInt64(&st.total, 0)
	atomic.StoreInt64(&st.imported, 0)
	atomic.StoreInt64(&st.dup, 0)
	atomic.StoreInt64(&st.failed, 0)
	st.mu.Unlock()

	go s.runNucleiSync()
	writeJSON(w, 200, map[string]any{"started": true})
}

func (s *Server) pgNucleiSyncStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.pocSync.snapshot())
}

// bundledNucleiDir holds the nuclei-templates snapshot baked into the image at
// build time. It is a build-time snapshot and never contains CVEs disclosed
// after the image was built, so the sync button now prefers pulling the latest
// main branch online (via domestic mirrors) and only falls back to this copy
// when every download source fails.
const bundledNucleiDir = "/opt/nuclei-templates"

func (s *Server) runNucleiSync() {
	st := s.pocSync
	defer func() {
		st.mu.Lock()
		st.running = false
		if st.errMsg == "" {
			st.stage = "完成"
		}
		st.finishedAt = time.Now()
		st.mu.Unlock()
	}()

	// 优先在线拉最新 main 分支；加速源全失败且直连也失败时，才回退内置快照。
	root := ""
	cleanup := func() {}
	if tmp, err := tmpstore.Make(s.m.dir, tmpstore.KindWork, "nuclei-sync-*"); err != nil {
		st.fail(fmt.Errorf("创建临时目录失败: %w", err))
		return
	} else {
		cleanup = func() { _ = os.RemoveAll(tmp) }
		zipPath := filepath.Join(tmp, "nuclei-templates.zip")

		st.setStage("下载最新 nuclei 模板库")
		usedURL, err := downloadFirstOK(nucleiTemplatesSrcs(), zipPath)
		if err != nil {
			log.Printf("[pocsync] 所有在线模板源均失败，回退内置快照: %v", err)
			cleanup()
			cleanup = func() {}
			root = ""
		} else {
			log.Printf("[pocsync] 模板库下载源命中: %s", usedURL)
			st.setStage("解压模板库")
			extractDir := filepath.Join(tmp, "extract")
			if err := unzipTo(zipPath, extractDir); err != nil {
				log.Printf("[pocsync] 解压下载的模板库失败，回退内置快照: %v", err)
				cleanup()
				cleanup = func() {}
				root = ""
			} else if r, err := findNucleiRoot(extractDir); err != nil {
				log.Printf("[pocsync] 定位模板根目录失败，回退内置快照: %v", err)
				cleanup()
				cleanup = func() {}
				root = ""
			} else {
				root = r
			}
		}
	}

	if root == "" {
		if info, err := os.Stat(bundledNucleiDir); err == nil && info.IsDir() {
			root = bundledNucleiDir
			st.setStage("在线不可用，导入镜像内置模板库")
		} else {
			st.fail(fmt.Errorf("在线下载失败且镜像无内置模板库"))
			return
		}
	}
	defer cleanup()

	files, err := collectNucleiTemplates(root)
	if err != nil {
		st.fail(fmt.Errorf("遍历模板失败: %w", err))
		return
	}
	atomic.StoreInt64(&st.total, int64(len(files)))
	st.setStage(fmt.Sprintf("导入模板（共 %d 个）", len(files)))

	jobs := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < nucleiSyncWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range jobs {
				content, err := os.ReadFile(path)
				if err != nil {
					atomic.AddInt64(&st.failed, 1)
					log.Printf("[pocsync][failed][read] %s: %v", path, err)
					continue
				}
				rel, _ := filepath.Rel(root, path)
				fallback := strings.TrimSuffix(rel, filepath.Ext(rel))
				tpl, err := pocparse.Parse(content, fallback)
				if err != nil {
					// workflows/helpers 等非单模板文件本来就会被跳过，计入失败便于观察比例。
					atomic.AddInt64(&st.failed, 1)
					log.Printf("[pocsync][failed][parse] %s: %v", rel, err)
					continue
				}
				sourceURL := "https://github.com/projectdiscovery/nuclei-templates/blob/main/" + filepath.ToSlash(rel)
				_, err = s.m.pg.CreatePOCTemplate(tpl, nucleiSyncSource, sourceURL)
				switch {
				case err == nil:
					atomic.AddInt64(&st.imported, 1)
				case err == db.ErrPOCDuplicate:
					atomic.AddInt64(&st.dup, 1)
				default:
					atomic.AddInt64(&st.failed, 1)
					log.Printf("[pocsync][failed][insert] %s: %v", rel, err)
				}
			}
		}()
	}
	for _, f := range files {
		jobs <- f
	}
	close(jobs)
	wg.Wait()
}

// downloadFirstOK 依次尝试多个地址，第一个成功（HTTP 200 且完整写入）即返回其 URL。
// 每个源失败都会清理半截文件并继续下一个，避免把残缺 zip 当成功。
func downloadFirstOK(urls []string, dst string) (string, error) {
	var lastErr error
	for i, u := range urls {
		if i > 0 {
			_ = os.Remove(dst)
		}
		if err := downloadToFile(u, dst); err == nil {
			return u, nil
		} else {
			lastErr = err
			log.Printf("[pocsync] 模板源失败（%d/%d）%s: %v", i+1, len(urls), u, err)
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("无可用下载源")
	}
	return "", lastErr
}

func downloadToFile(url, dst string) error {
	// 单源限时 5 分钟：加速源若不可用要尽快失败、切下一个，而不是卡满 10 分钟。
	client := &http.Client{Timeout: 5 * time.Minute}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "jingwei-pocsync")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := io.Copy(f, resp.Body)
	if err != nil {
		return err
	}
	// 空文件或明显过小视为失败（正常模板库压缩包 >1MB）。
	if n < 1<<20 {
		return fmt.Errorf("下载内容过小（%d 字节），疑似被拦截或截断", n)
	}
	return nil
}

// 解压上限：模板包来自远端，条目数与体积都要设界，防止解压炸弹。
const (
	maxPocSyncEntries   = 20000
	maxPocSyncEntrySize = 64 << 20  // 单条目 64 MiB
	maxPocSyncTotalSize = 512 << 20 // 整包 512 MiB
)

func unzipTo(src, dst string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	if len(r.File) > maxPocSyncEntries {
		return fmt.Errorf("压缩包条目过多（%d > %d），拒绝解压", len(r.File), maxPocSyncEntries)
	}
	cleanDst := filepath.Clean(dst) + string(os.PathSeparator)
	var total int64
	for _, f := range r.File {
		target := filepath.Join(dst, f.Name)
		if !strings.HasPrefix(filepath.Clean(target)+string(os.PathSeparator), cleanDst) {
			continue // zip-slip 防护
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
			continue
		}
		if f.UncompressedSize64 > maxPocSyncEntrySize {
			return fmt.Errorf("条目 %s 声明体积过大（%d 字节），拒绝解压", f.Name, f.UncompressedSize64)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			rc.Close()
			return err
		}
		n, err := io.Copy(out, io.LimitReader(rc, maxPocSyncEntrySize+1))
		out.Close()
		rc.Close()
		if err != nil {
			return err
		}
		if n > maxPocSyncEntrySize {
			return fmt.Errorf("条目 %s 实际体积超过上限 %d 字节，拒绝解压", f.Name, int64(maxPocSyncEntrySize))
		}
		total += n
		if total > maxPocSyncTotalSize {
			return fmt.Errorf("解压总量超过上限 %d 字节，拒绝解压", int64(maxPocSyncTotalSize))
		}
	}
	return nil
}

func findNucleiRoot(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		candidate := filepath.Join(dir, e.Name())
		if st, err := os.Stat(filepath.Join(candidate, "http")); err == nil && st.IsDir() {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("压缩包里没找到 nuclei-templates 根目录")
}

func collectNucleiTemplates(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && nucleiSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		if nucleiSkipFiles[d.Name()] {
			return nil
		}
		out = append(out, path)
		return nil
	})
	return out, err
}
