package server

import (
	"archive/zip"
	"fmt"
	"io"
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

// nucleiSyncWorkers 与 cmd/pocsync 保持一致：解析是 CPU 活，写库是 IO 活，
// 8 路足够把一万多个模板压到一两分钟，又不会把容器内存打满。
const nucleiSyncWorkers = 8

var nucleiSkipDirs = map[string]bool{
	"workflows": true, // 多模板编排，YAML 结构与单模板不同
	"helpers":   true, // 片段包含，不是可执行模板
	".github":   true,
	".git":      true,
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
// build time. Runtime download from GitHub is often unusably slow on domestic
// links, so the sync button prefers this local copy and only falls back to the
// network when the image was built without it.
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

	root := bundledNucleiDir
	cleanup := func() {}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		tmp, err := tmpstore.Make(s.m.dir, tmpstore.KindWork, "nuclei-sync-*")
		if err != nil {
			st.fail(fmt.Errorf("创建临时目录失败: %w", err))
			return
		}
		cleanup = func() { _ = os.RemoveAll(tmp) }

		st.setStage("下载 nuclei 模板库")
		zipPath := filepath.Join(tmp, "nuclei-templates.zip")
		if err := downloadToFile(nucleiTemplatesZip, zipPath); err != nil {
			st.fail(fmt.Errorf("下载模板库失败: %w", err))
			return
		}

		st.setStage("解压模板库")
		extractDir := filepath.Join(tmp, "extract")
		if err := unzipTo(zipPath, extractDir); err != nil {
			st.fail(fmt.Errorf("解压模板库失败: %w", err))
			return
		}
		root, err = findNucleiRoot(extractDir)
		if err != nil {
			st.fail(err)
			return
		}
	} else {
		st.setStage("导入镜像内置模板库")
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
					continue
				}
				rel, _ := filepath.Rel(root, path)
				fallback := strings.TrimSuffix(rel, filepath.Ext(rel))
				tpl, err := pocparse.Parse(content, fallback)
				if err != nil {
					// workflows/helpers 等非单模板文件本来就会被跳过，计入失败便于观察比例。
					atomic.AddInt64(&st.failed, 1)
					continue
				}
				sourceURL := "https://github.com/projectdiscovery/nuclei-templates/blob/main/" + filepath.ToSlash(rel)
				_, err = s.m.pg.CreatePOCTemplate(tpl, "nuclei", sourceURL)
				switch {
				case err == nil:
					atomic.AddInt64(&st.imported, 1)
				case err == db.ErrPOCDuplicate:
					atomic.AddInt64(&st.dup, 1)
				default:
					atomic.AddInt64(&st.failed, 1)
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

func downloadToFile(url, dst string) error {
	client := &http.Client{Timeout: 10 * time.Minute}
	resp, err := client.Get(url)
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
	_, err = io.Copy(f, resp.Body)
	return err
}

func unzipTo(src, dst string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	cleanDst := filepath.Clean(dst) + string(os.PathSeparator)
	for _, f := range r.File {
		target := filepath.Join(dst, f.Name)
		if !strings.HasPrefix(filepath.Clean(target)+string(os.PathSeparator), cleanDst) {
			continue // zip-slip 防护
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.Create(target)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(out, rc)
		out.Close()
		rc.Close()
		if err != nil {
			return err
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
		out = append(out, path)
		return nil
	})
	return out, err
}
