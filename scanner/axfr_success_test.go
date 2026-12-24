package scanner

import (
	"context"
	"net"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// AXFR 成功路径验证：本地自建 DNS 服务器开 zone transfer。
// miekg/dns 的 Transfer.In 会连 TCP 并收 AXFR 应答；我们起一个 TCP DNS server，
// 对 AXFR 查询返回多条 A 记录，验证 axfrFromServer 能完整拿到名字。
func TestAXFRSuccessPath(t *testing.T) {
	const zone = "axfr-test.local."
	wantNames := []string{"www." + zone, "api." + zone, "internal." + zone}

	handle := func(w dns.ResponseWriter, req *dns.Msg) {
		if len(req.Question) == 0 {
			return
		}
		q := req.Question[0]
		if q.Qtype != dns.TypeAXFR {
			return
		}
		// 构造多 envelope 的 AXFR 应答：SOA 开头、A 记录、SOA 结尾（标准 AXFR 格式）
		soa, _ := dns.NewRR(zone + " 300 IN SOA ns." + zone + " admin." + zone + " 1 3600 900 604800 300")
		reply := new(dns.Msg)
		reply.SetReply(req)
		reply.Authoritative = true
		reply.Answer = append(reply.Answer, soa)
		for _, n := range wantNames {
			rr, err := dns.NewRR(n + " 300 IN A 127.0.0.1")
			if err == nil {
				reply.Answer = append(reply.Answer, rr)
			}
		}
		reply.Answer = append(reply.Answer, soa)
		_ = w.WriteMsg(reply)
	}

	// 起 TCP DNS server（AXFR 必须 TCP），监听随机端口
	srv := &dns.Server{Addr: "127.0.0.1:0", Net: "tcp", Handler: dns.HandlerFunc(handle)}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = listener
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()
	addr := listener.Addr().String()

	got, err := axfrFromServer(context.Background(), strings.TrimSuffix(zone, "."), addr, 3*time.Second)
	if err != nil {
		t.Fatalf("axfrFromServer: %v", err)
	}
	// 名字会带 zone 本身和 ns./admin. 等；只断言我们要的三条都在。
	gotSet := map[string]bool{}
	for _, g := range got {
		gotSet[strings.TrimSuffix(g, ".")] = true
	}
	for _, w := range wantNames {
		if !gotSet[strings.TrimSuffix(w, ".")] {
			t.Errorf("AXFR missing name %q; got %v", w, got)
		}
	}
	if !sort.StringsAreSorted(got) {
		t.Error("AXFR names not sorted")
	}
	t.Logf("AXFR 成功路径验证通过：拿到 %d 个名字 %v", len(got), got)
}
