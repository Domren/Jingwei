// Command pocsync imports nuclei templates from a local template directory into
// Jingwei's poc_templates library.
//
// Why this exists: the report's "known CVE" table prefers template facts over
// numbers mentioned in prose, but that path needs two things Jingwei cannot
// invent — a populated poc_templates table and scan results bound to a finding.
// cmd/pocimport only migrates the legacy `pocs` table, which is empty on a fresh
// deployment, so there was no way to seed the library from the templates that
// ship with nuclei. This tool closes that gap.
//
//	go run ./cmd/pocsync -dir /path/to/nuclei-templates \
//	  -dsn 'postgres://jingwei:***@127.0.0.1:55432/jingwei?sslmode=disable'
//
// Importing is idempotent: template_id is the conflict key, so re-running only
// adds templates that are new in the upstream repository.
package main

import (
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/pocparse"
)

// skipDirs 是模板仓库里不是单个可执行模板的目录：
// workflows 是多模板编排，YAML 结构与普通模板不同；helpers 是片段包含。
var skipDirs = map[string]bool{
	"workflows": true,
	"helpers":   true,
	".github":   true,
	".git":      true,
}

func main() {
	dir := flag.String("dir", "", "nuclei-templates 根目录（必填）")
	dsn := flag.String("dsn", strings.TrimSpace(os.Getenv("JINGWEI_PG_DSN")), "PostgreSQL DSN，缺省读 JINGWEI_PG_DSN")
	workers := flag.Int("workers", 8, "并发导入协程数")
	dryRun := flag.Bool("dry-run", false, "只解析统计，不写库")
	flag.Parse()

	if strings.TrimSpace(*dir) == "" {
		log.Fatal("必须用 -dir 指定 nuclei-templates 目录")
	}
	if !*dryRun && *dsn == "" {
		log.Fatal("必须用 -dsn 指定数据库，或设置环境变量 JINGWEI_PG_DSN")
	}

	files, err := collectTemplates(*dir)
	if err != nil {
		log.Fatalf("遍历模板目录失败: %v", err)
	}
	log.Printf("发现 %d 个候选 YAML 文件", len(files))

	var conn *db.DB
	if !*dryRun {
		conn, err = db.Open(*dsn)
		if err != nil {
			log.Fatalf("连接数据库失败: %v", err)
		}
		defer conn.Close()
	}

	type result struct {
		imported int64
		dup      int64
		failed   int64
		withCVE  int64
	}
	var res result
	var wg sync.WaitGroup
	jobs := make(chan string)

	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range jobs {
				content, err := os.ReadFile(path)
				if err != nil {
					atomic.AddInt64(&res.failed, 1)
					continue
				}
				rel, _ := filepath.Rel(*dir, path)
				fallback := strings.TrimSuffix(rel, filepath.Ext(rel))
				tpl, err := pocparse.Parse(content, fallback)
				if err != nil {
					// workflows/ 与片段文件结构不同，属预期跳过，不计入失败。
					atomic.AddInt64(&res.failed, 1)
					continue
				}
				if tpl.CVEID != "" {
					atomic.AddInt64(&res.withCVE, 1)
				}
				if *dryRun {
					atomic.AddInt64(&res.imported, 1)
					continue
				}
				sourceURL := "https://github.com/projectdiscovery/nuclei-templates/blob/main/" + filepath.ToSlash(rel)
				_, err = conn.CreatePOCTemplate(tpl, "nuclei", sourceURL)
				switch {
				case err == nil:
					atomic.AddInt64(&res.imported, 1)
				case err == db.ErrPOCDuplicate:
					atomic.AddInt64(&res.dup, 1)
				default:
					atomic.AddInt64(&res.failed, 1)
				}
			}
		}()
	}
	for _, f := range files {
		jobs <- f
	}
	close(jobs)
	wg.Wait()

	if *dryRun {
		log.Printf("dry-run：可解析 %d 个，含 CVE 编号 %d 个，解析失败/跳过 %d 个",
			res.imported, res.withCVE, res.failed)
		return
	}
	log.Printf("完成：新增 %d，已存在 %d，失败 %d；其中带 CVE 编号的模板 %d 个",
		res.imported, res.dup, res.failed, res.withCVE)
	fmt.Println("报告「已知漏洞编号核查」表从此刻起可优先采用模板事实。")
}

// collectTemplates 递归收集 .yaml/.yml，跳过编排与片段目录。
func collectTemplates(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // 单个条目不可读时继续，不因一个坏符号链接放弃整棵树
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return fs.SkipDir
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
