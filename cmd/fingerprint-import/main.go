// Command fingerprint-import 把 finger.yaml（ARL/fofa 方言指纹规则）导入精卫指纹库。
//
// 用法：
//
//	DATABASE_URL=postgres://... fingerprint-import -yaml /path/finger.yaml
//
// 规则来源：Hephaestus (Apache-2.0) backend/pkg/webscan/static/finger.yaml。
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/fingerprint"
)

func main() {
	path := flag.String("yaml", "", "finger.yaml 路径")
	dsn := flag.String("dsn", os.Getenv("DATABASE_URL"), "PostgreSQL DSN（默认取 DATABASE_URL）")
	flag.Parse()
	if *path == "" || *dsn == "" {
		fmt.Fprintln(os.Stderr, "usage: fingerprint-import -yaml <finger.yaml> [-dsn postgres://...]")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "读取规则文件失败:", err)
		os.Exit(1)
	}
	rules, err := fingerprint.ParseYAML(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "解析规则失败:", err)
		os.Exit(1)
	}
	database, err := db.Open(*dsn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "连接数据库失败:", err)
		os.Exit(1)
	}
	defer database.Close()
	for _, r := range rules {
		if err := database.SaveFingerprintRule(r.ID, r.Family, r.Name, r.Vendor, "hephaestus", r.Rule); err != nil {
			fmt.Fprintln(os.Stderr, "写入规则失败:", r.ID, err)
			os.Exit(1)
		}
	}
	n, err := database.CountFingerprintRules()
	if err != nil {
		fmt.Fprintln(os.Stderr, "统计规则失败:", err)
		os.Exit(1)
	}
	fmt.Printf("导入完成：解析 %d 条，库内启用 %d 条\n", len(rules), n)
}
