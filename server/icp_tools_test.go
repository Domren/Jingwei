package server

import (
	"fmt"
	"sync"
	"testing"

	"github.com/Domren/jingwei/icpquery"
)

// 缓存查询在 icpQueryMu 之外读取，靠独立 RWMutex 保护；并发读写不得触发
// fatal error: concurrent map read and map write。
func TestICPCacheConcurrentAccess(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("测试企业%d", i%8)
			icpStoreCache(name, &icpquery.QueryResult{Company: name}, nil)
			_, _ = icpLookupCache(name)
		}(i)
	}
	wg.Wait()
}

func TestExtractCompanyNames(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"目标：浙江亚太药业股份有限公司，授权测试", []string{"浙江亚太药业股份有限公司"}},
		{"对绍兴淼汇能源科技有限公司与浙江医药股份有限公司做备案查询", []string{"绍兴淼汇能源科技有限公司", "浙江医药股份有限公司"}},
		{"没有企业名字，只有 172.24.31.92", nil},
	}
	for _, c := range cases {
		got := extractCompanyNames(c.in)
		if len(got) != len(c.want) {
			t.Fatalf("extractCompanyNames(%q) = %v, want %v", c.in, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("extractCompanyNames(%q)[%d] = %q, want %q", c.in, i, got[i], c.want[i])
			}
		}
	}
}
