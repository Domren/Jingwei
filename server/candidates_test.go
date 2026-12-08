package server

import (
	"testing"

	"github.com/Domren/jingwei/db"
)

// E1：反查目标必须取「这条漏洞真正打的那个接口」，优先级 POC → 第一步请求行 → 资产地址。
func TestFindingCandidateTarget(t *testing.T) {
	cases := []struct {
		name       string
		f          *db.DBFinding
		wantMethod string
		wantTarget string
	}{
		{
			name: "POC 优先",
			f: &db.DBFinding{AssetURL: "https://x.com/other", Reproduction: &db.Reproduction{
				Poc:   db.PocBlock{Method: "post", URL: "https://x.com/api/login"},
				Steps: []db.ReproStep{{Request: "GET /ignored HTTP/1.1\r\nHost: x.com\r\n\r\n"}},
			}},
			wantMethod: "POST", wantTarget: "https://x.com/api/login",
		},
		{
			name: "没有 POC 时取第一步请求行",
			f: &db.DBFinding{AssetURL: "https://x.com/other", Reproduction: &db.Reproduction{
				Steps: []db.ReproStep{{Request: "GET /product.php?id=1 HTTP/1.1\r\nHost: x.com\r\n\r\n"}},
			}},
			wantMethod: "GET", wantTarget: "/product.php?id=1",
		},
		{
			name:       "都没有时退回资产地址",
			f:          &db.DBFinding{AssetURL: "https://x.com/a"},
			wantMethod: "", wantTarget: "https://x.com/a",
		},
		{
			name: "非 HTTP 请求行不当成接口",
			f: &db.DBFinding{Reproduction: &db.Reproduction{
				Steps: []db.ReproStep{{Request: "info\r\nquit\r\n"}},
			}},
			wantMethod: "", wantTarget: "",
		},
		{name: "空漏洞", f: nil, wantMethod: "", wantTarget: ""},
	}
	for _, c := range cases {
		m, u := findingCandidateTarget(c.f)
		if m != c.wantMethod || u != c.wantTarget {
			t.Errorf("%s: (%q,%q) want (%q,%q)", c.name, m, u, c.wantMethod, c.wantTarget)
		}
	}
}
