package honeydetect

import "testing"

// 端口维度单独命中永远到不了 likely_honeypot：这是「不误判大型真实主机」的核心保证。
func TestPortDimensionAloneNeverConfirms(t *testing.T) {
	cases := []PortProfile{
		{OpenPorts: rangePorts(1, 200), ScannedPorts: 200},    // 全端口开放
		{OpenPorts: rangePorts(1, 5000), ScannedPorts: 65535}, // 端口极多
		{OpenPorts: highRiskSet(), ScannedPorts: 65535},       // 高危组合
		{OpenPorts: append(rangePorts(1, 5000), highRiskSet()...), ScannedPorts: 65535},
	}
	for i, p := range cases {
		score := DetectPorts(p)
		if IsLikelyHoneypot(score) {
			t.Errorf("用例 %d：端口维度单独就判定了蜜罐（%.2f），违反设计约束", i, score.Value)
		}
		if score.Value > portDimensionCap {
			t.Errorf("用例 %d：端口维度得分 %.2f 超过上限 %.2f", i, score.Value, portDimensionCap)
		}
	}
}

// 全端口开放要给信号，但扫描端口太少时不算数。
func TestPortsAllOpen(t *testing.T) {
	if s := DetectPorts(PortProfile{OpenPorts: rangePorts(1, 100), ScannedPorts: 100}); s.Value == 0 {
		t.Fatal("全端口开放应当产出信号")
	}
	if s := DetectPorts(PortProfile{OpenPorts: rangePorts(1, 5), ScannedPorts: 5}); s.Value != 0 {
		t.Fatalf("只扫 5 个端口全开不应判定（%.2f）", s.Value)
	}
}

// 开放端口数超过阈值给信号，阈值可配置。
func TestPortsTooManyThreshold(t *testing.T) {
	// 默认阈值 100：开 50 个不算多。
	if s := DetectPorts(PortProfile{OpenPorts: rangePorts(1, 50), ScannedPorts: 65535}); s.Value != 0 {
		t.Fatalf("50 个端口不应触发「异常偏多」（%.2f）", s.Value)
	}
	// 调低阈值后同样 50 个就算多。
	if s := DetectPorts(PortProfile{OpenPorts: rangePorts(1, 50), ScannedPorts: 65535, TooManyThreshold: 20}); s.Value == 0 {
		t.Fatal("阈值调到 20 后，50 个端口应当触发「异常偏多」")
	}
	// 阈值调到极高后，5000 个也不触发。
	if s := DetectPorts(PortProfile{OpenPorts: rangePorts(1, 5000), ScannedPorts: 65535, TooManyThreshold: 100000}); s.Value != 0 {
		// 高危组合仍可能命中，这里只断言不出现 ports-too-many。
		for _, sig := range s.Signals {
			if sig.Rule == "ports-too-many" {
				t.Fatal("阈值 100000 时不应触发 ports-too-many")
			}
		}
	}
}

// 高危服务端口组合：种类数达标才给信号。
func TestPortsHighRiskCombo(t *testing.T) {
	// 只有 3 种高危端口，不达标。
	if s := DetectPorts(PortProfile{OpenPorts: []int{3306, 6379, 9200}, ScannedPorts: 65535}); s.Value != 0 {
		t.Fatalf("3 种高危端口不应触发组合信号（%.2f）", s.Value)
	}
	// 5 种达标。
	s := DetectPorts(PortProfile{OpenPorts: []int{3306, 6379, 9200, 2375, 6443}, ScannedPorts: 65535})
	found := false
	for _, sig := range s.Signals {
		if sig.Rule == "ports-highrisk-combo" {
			found = true
		}
	}
	if !found {
		t.Fatal("5 种高危端口应当触发组合信号")
	}
	// 重复端口不重复计数。
	dup := DetectPorts(PortProfile{OpenPorts: []int{3306, 3306, 3306, 3306, 3306}, ScannedPorts: 65535})
	for _, sig := range dup.Signals {
		if sig.Rule == "ports-highrisk-combo" {
			t.Fatal("同一端口重复出现不应算作多种")
		}
	}
}

// 关键反误判：端口很多，但服务特征完全正常 → 不能判蜜罐。
func TestManyPortsButCleanServiceNotHoneypot(t *testing.T) {
	portScore := DetectPorts(PortProfile{OpenPorts: rangePorts(1, 3000), ScannedPorts: 65535})
	staticScore := Detect(Input{
		Banner:  "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n",
		Headers: "Server: nginx/1.24.0\r\nContent-Type: text/html\r\n",
		Body:    "<html><head><title>Welcome</title></head><body>ok</body></html>",
	})
	merged := MergeScores(portScore, staticScore)
	if IsLikelyHoneypot(merged) {
		t.Fatalf("端口多但服务特征正常的目标被误判为蜜罐（%.2f：%s）", merged.Value, Summary(merged))
	}
}

// 反过来：端口数正常，但 banner 明确暴露蜜罐 → 必须判出来。
func TestFewPortsButHoneypotBannerDetected(t *testing.T) {
	portScore := DetectPorts(PortProfile{OpenPorts: []int{22}, ScannedPorts: 65535})
	staticScore := Detect(Input{Banner: "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2 cowrie\r\n"})
	merged := MergeScores(portScore, staticScore)
	if !IsLikelyHoneypot(merged) {
		t.Fatalf("banner 明确暴露 Cowrie 却没判出来（%.2f：%s）", merged.Value, Summary(merged))
	}
}

// 新增签名要能命中对应蜜罐产品。
func TestExtraSignatures(t *testing.T) {
	cases := []struct {
		name string
		in   Input
		want string
	}{
		{"HFish banner", Input{Banner: "SSH-2.0-OpenSSH_8.2p1 hfish\r\n"}, "hfish-banner"},
		{"HFish header", Input{Headers: "Server: HFish/1.0\r\n"}, "hfish-header"},
		{"T-Pot body", Input{Body: "T-Pot honeypot platform"}, "tpot-body"},
		{"OpenCanary", Input{Banner: "220 ProFTPD 1.3.5 OpenCanary\r\n"}, "opencanary-banner"},
		{"Conpot", Input{Body: "conpot ics honeypot"}, "conpot-body"},
		{"显式自述", Input{Body: "Warning: this is a honeypot"}, "self-declared-honeypot"},
		{"Canarytoken", Input{Body: "http://canarytokens.com/abc"}, "canarytoken"},
		{"Mailoney", Input{Banner: "220 mailoney ESMTP"}, "mailoney-banner"},
	}
	for _, c := range cases {
		score := Detect(c.in)
		found := false
		for _, sig := range score.Signals {
			if sig.Rule == c.want {
				found = true
			}
		}
		if !found {
			t.Errorf("%s：未命中规则 %s（实际信号：%v）", c.name, c.want, ruleIDs(score))
		}
	}
}

// 低权重签名不应单独把正常服务推到蜜罐。
func TestWeakSignaturesAlone(t *testing.T) {
	// 真实西门子 PLC 的 banner。
	score := Detect(Input{Banner: "SIMATIC S7-1500 CPU 1516-3 PN/DP"})
	if IsLikelyHoneypot(score) {
		t.Fatalf("真实工控设备 banner 被误判为蜜罐（%.2f：%s）", score.Value, Summary(score))
	}
	// 真实 aiohttp 服务。
	score = Detect(Input{Headers: "Server: Python/3.11 aiohttp/3.9.1\r\n"})
	if IsLikelyHoneypot(score) {
		t.Fatalf("真实 aiohttp 服务被误判为蜜罐（%.2f：%s）", score.Value, Summary(score))
	}
}

// 提到「蜜罐」但不是自述的页面不能被判成蜜罐——安全厂商官网/文章很常见。
func TestHoneypotMentionNotSelfDeclaration(t *testing.T) {
	bodies := []string{
		"本文介绍企业如何部署蜜罐来捕获攻击者",
		"蜜罐技术白皮书下载",
		"我们提供蜜罐与欺骗防御解决方案",
		"honeypot 部署最佳实践",
	}
	for _, body := range bodies {
		score := Detect(Input{Body: body})
		for _, sig := range score.Signals {
			if sig.Rule == "self-declared-honeypot" {
				t.Errorf("非自述内容被当成蜜罐自述：%q", body)
			}
		}
		if IsLikelyHoneypot(score) {
			t.Errorf("提及蜜罐的正常页面被误判（%.2f）：%q", score.Value, body)
		}
	}
	// 真正的自述仍要能命中。
	for _, body := range []string{"本系统为蜜罐", "这是一个蜜罐", "this is a honeypot"} {
		score := Detect(Input{Body: body})
		found := false
		for _, sig := range score.Signals {
			if sig.Rule == "self-declared-honeypot" {
				found = true
			}
		}
		if !found {
			t.Errorf("自述内容未命中：%q", body)
		}
	}
}

// DistinctPorts 去重排序。
func TestDistinctPorts(t *testing.T) {
	got := DistinctPorts([]int{443, 80, 443, 22, 80})
	want := []int{22, 80, 443}
	if len(got) != len(want) {
		t.Fatalf("去重后长度 %d，期望 %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("去重排序错误：%v，期望 %v", got, want)
		}
	}
	if DistinctPorts(nil) != nil {
		t.Fatal("空输入应返回 nil")
	}
}

func rangePorts(from, to int) []int {
	out := make([]int, 0, to-from+1)
	for p := from; p <= to; p++ {
		out = append(out, p)
	}
	return out
}

func highRiskSet() []int {
	return []int{3306, 6379, 9200, 2375, 6443, 5432, 27017}
}

func ruleIDs(s Score) []string {
	out := make([]string, 0, len(s.Signals))
	for _, sig := range s.Signals {
		out = append(out, sig.Rule)
	}
	return out
}
