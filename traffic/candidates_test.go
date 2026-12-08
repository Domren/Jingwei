package traffic

import "testing"

// 候选反查的吻合判定：方法不对一律不推荐；路径相同 exact、前缀 prefix。
func TestCandidateMatch(t *testing.T) {
	c := Candidate{Method: "POST", URL: "https://t.local/admin/upload?dir=file"}
	cases := []struct{ path, method, want string }{
		{"/admin/upload", "POST", "exact"},
		{"/admin", "POST", "prefix"},
		{"/admin/upload", "GET", ""},
		{"/admin/other", "POST", ""},
		{"", "POST", "url"},
	}
	for _, tc := range cases {
		if got := candidateMatch(c, tc.path, tc.method); got != tc.want {
			t.Errorf("path=%q method=%q: got %q want %q", tc.path, tc.method, got, tc.want)
		}
	}
}

func TestSortCandidatesPrefersExact(t *testing.T) {
	c := []Candidate{
		{ID: "url", Match: "url", TS: 100, Status: 200},
		{ID: "prefix", Match: "prefix", TS: 90, Status: 200},
		{ID: "exact-old", Match: "exact", TS: 10, Status: 200},
		{ID: "exact-5xx", Match: "exact", TS: 200, Status: 500},
	}
	sortCandidates(c)
	if c[0].ID != "exact-old" {
		t.Fatalf("exact 且非 5xx 的应排第一，got %s", c[0].ID)
	}
	if c[1].ID != "exact-5xx" {
		t.Fatalf("第二个应是另一条 exact，got %s", c[1].ID)
	}
}
