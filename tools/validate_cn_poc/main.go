// 校验 JSONL 中每条 cn_poc 的 nuclei YAML 能否被精卫 pocparse 正常解析。
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"

	"github.com/Domren/jingwei/pocparse"
)

type rec struct {
	TemplateID string `json:"template_id"`
	Content    string `json:"content"`
}

func main() {
	f, err := os.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 4*1024*1024)
	total, bad := 0, 0
	for sc.Scan() {
		var r rec
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			bad++
			fmt.Println("JSON ERR:", err)
			continue
		}
		total++
		tpl, err := pocparse.Parse([]byte(r.Content), r.TemplateID)
		if err != nil || tpl.TemplateID == "" || tpl.Protocol == "" {
			bad++
			fmt.Printf("PARSE ERR %s: %v\n", r.TemplateID, err)
		}
	}
	fmt.Printf("VALIDATED total=%d bad=%d\n", total, bad)
	if bad > 0 {
		os.Exit(1)
	}
}
