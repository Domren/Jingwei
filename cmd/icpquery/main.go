// icpquery CLI：工信部 ICP 备案查询（浏览器驱动）的端到端实测与批量工具。
//
// 用法:
//
//	icpquery query <企业名称>              # 单家查询（一个浏览器会话）
//	icpquery batch <名单文件> [结果文件]   # 批量：每行一个企业，结果 JSONL 逐行追加，
//	                                        # 断点续跑（结果文件里已有的企业跳过）
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Domren/jingwei/icpquery"
)

func main() {
	if len(os.Args) < 3 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "query":
		queryCmd(os.Args[2:])
	case "batch":
		batchCmd(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "用法: icpquery query <企业名称> | icpquery batch <名单文件> [结果文件]")
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "错误:", err)
	os.Exit(1)
}

func queryCmd(args []string) {
	fs := flag.NewFlagSet("query", flag.ExitOnError)
	_ = fs.Parse(args)
	company := fs.Arg(0)
	if company == "" {
		fatal(fmt.Errorf("缺少企业名称"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	run := icpquery.QueryByUnitBrowser(ctx, company)
	fmt.Fprintf(os.Stderr, "[icp] 浏览器栈: available=%v\n", icpquery.BrowserBeianAvailable())
	if run.Err != "" {
		fmt.Fprintf(os.Stderr, "[icp] 失败: %s\n日志: %s\n", run.Err, clipStr(run.Log, 500))
		os.Exit(1)
	}
	// 三种结果分开说清楚：查到备案 / 确认无备案 / （上面的）查询失败。
	if run.NoRecord {
		fmt.Fprintf(os.Stderr, "[icp] %s 未查询到 ICP 备案（确认无备案，不是查询失败）\n", company)
	}
	out, _ := json.MarshalIndent(run, "", "  ")
	fmt.Println(string(out))
}

func batchCmd(args []string) {
	fs := flag.NewFlagSet("batch", flag.ExitOnError)
	_ = fs.Parse(args)
	listPath := fs.Arg(0)
	if listPath == "" {
		fatal(fmt.Errorf("缺少名单文件"))
	}
	resultPath := fs.Arg(1)
	if resultPath == "" {
		resultPath = ".temp/beian-batch-result.jsonl"
	}
	// 读名单。
	companies, err := readLines(listPath)
	if err != nil {
		fatal(err)
	}
	// 断点续跑：剔除已完成的企业（结果文件里 ok=true 的）。
	doneSet := map[string]bool{}
	if f, err := os.Open(resultPath); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var rec struct {
				Company string `json:"company"`
				OK      bool   `json:"ok"`
			}
			if json.Unmarshal(sc.Bytes(), &rec) == nil && rec.OK {
				doneSet[rec.Company] = true
			}
		}
		f.Close()
	}
	pending := make([]string, 0, len(companies))
	for _, c := range companies {
		if !doneSet[c] {
			pending = append(pending, c)
		}
	}
	fmt.Fprintf(os.Stderr, "[batch] 名单 %d 家，已完成 %d，待查 %d，结果 → %s\n",
		len(companies), len(doneSet), len(pending), resultPath)
	if len(pending) == 0 {
		fmt.Fprintln(os.Stderr, "[batch] 全部已完成")
		return
	}
	outF, err := os.OpenFile(resultPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		fatal(err)
	}
	defer outF.Close()
	// 分段跑（每段 20 家一个浏览器会话）：段间重启浏览器，防会话状态劣化
	// （cookie 老化/内存累积），一段崩了也只影响一段。
	const seg = 20
	totalOK, totalFail := 0, 0
	for start := 0; start < len(pending); start += seg {
		end := start + seg
		if end > len(pending) {
			end = len(pending)
		}
		chunk := pending[start:end]
		fmt.Fprintf(os.Stderr, "[batch] 会话段 %d-%d / %d（一个浏览器跑完）\n", start+1, end, len(pending))
		ctx, cancel := context.WithTimeout(context.Background(),
			time.Duration(len(chunk))*100*time.Second+90*time.Second)
		res := icpquery.QueryBatchBrowser(ctx, chunk)
		cancel()
		for _, company := range chunk {
			run := res.Runs[company]
			if run.Err == "" {
				totalOK++
				domains := domainsOf(run.Records)
				line := map[string]any{
					"company":   company,
					"ok":        true,
					"total":     len(run.Records),
					"domains":   domains,
					"licenses":  licensesOf(run.Records),
					"no_record": run.NoRecord,
				}
				if run.NoRecord {
					line["note"] = "未查询到 ICP 备案（确认无备案，非失败）"
				}
				raw, _ := json.Marshal(line)
				fmt.Fprintln(outF, string(raw))
				if run.NoRecord {
					fmt.Fprintf(os.Stderr, "  ✓ %s: 无 ICP 备案（已确认，非失败）\n", company)
				} else {
					fmt.Fprintf(os.Stderr, "  ✓ %s: %d 条备案, 目标: %s\n", company, len(run.Records), strings.Join(domains, ", "))
				}
			} else {
				totalFail++
				line := map[string]any{"company": company, "ok": false, "error": run.Err}
				raw, _ := json.Marshal(line)
				fmt.Fprintln(outF, string(raw))
				fmt.Fprintf(os.Stderr, "  ✗ %s: %s\n", company, run.Err)
			}
		}
		_ = outF.Sync()
	}
	fmt.Fprintf(os.Stderr, "[batch] 完成: 成功 %d, 失败 %d → %s\n", totalOK, totalFail, resultPath)
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}

func domainsOf(records []icpquery.Record) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range records {
		for _, d := range strings.Split(r.SiteDomain, ";") {
			if d = strings.TrimSpace(d); d != "" && !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
	}
	return out
}

func licensesOf(records []icpquery.Record) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range records {
		if r.SiteLicense != "" && !seen[r.SiteLicense] {
			seen[r.SiteLicense] = true
			out = append(out, r.SiteLicense)
		}
	}
	return out
}

func clipStr(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
