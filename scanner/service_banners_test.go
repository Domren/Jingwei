package scanner

import (
	"strings"
	"testing"
	"time"
)

// 两个 Web 指纹库都要能加载，且合并后规则数应大于原 FLUX 库。
func TestExternalFingerprintLibrariesLoaded(t *testing.T) {
	fp := loadExternalFingerprints()
	if fp == nil {
		t.Fatal("指纹库未编译")
	}
	if len(fp.technologies) == 0 {
		t.Fatal("指纹库为空")
	}
	// FLUX 库单独约 25k 条，合并 FingerprintHub 后应更多。
	if len(fp.technologies) < 25000 {
		t.Fatalf("合并后规则数异常偏少：%d", len(fp.technologies))
	}
	t.Logf("合并后技术条目 %d，body 规则 %d，favicon MMH3 %d 个哈希",
		len(fp.technologies), len(fp.bodyRules), len(fp.faviconMMH3))
}

// FingerprintHub 独有的产品应能被识别（FLUX 库里没有的）。
func TestFingerprintHubRuleMatches(t *testing.T) {
	fp := loadExternalFingerprints()
	found := map[string]bool{}
	for _, tech := range fp.technologies {
		found[strings.ToLower(tech.Name)] = true
	}
	for _, want := range []string{"bird-lgproxy", "scoold"} {
		if !found[want] {
			t.Errorf("FingerprintHub 规则 %q 未进入编译后的库", want)
		}
	}
}

// 服务 banner 规则库要能编译，且规模符合转换结果。
func TestServiceBannerRulesLoaded(t *testing.T) {
	rules := loadServiceBannerRules()
	if len(rules) < 3000 {
		t.Fatalf("服务 banner 规则数异常偏少：%d", len(rules))
	}
	withLit := 0
	for _, r := range rules {
		if r.lit != "" {
			withLit++
		}
	}
	t.Logf("服务 banner 规则 %d 条，其中 %d 条带必需字面量预筛", len(rules), withLit)
	if withLit == 0 {
		t.Fatal("没有任何规则提取出必需字面量，预筛等于没做")
	}
}

// 文本型 banner 应识别出具体产品。
func TestIdentifyBannerProductText(t *testing.T) {
	cases := []struct {
		name   string
		banner string
	}{
		{"Eggdrop", "(Eggdrop v1.8.4 (C) 1997 Robey Pointer, all rights reserved. Eggheads"},
	}
	for _, c := range cases {
		if got := identifyBannerProduct([]byte(c.banner)); got == "" {
			t.Errorf("%s：应当识别出产品，实际为空", c.name)
		}
	}
}

// 二进制 banner 走 latin-1 映射后应能匹配 \xNN 形式的规则。
func TestLatin1StringMapping(t *testing.T) {
	got := latin1String([]byte{0x41, 0xff, 0x80})
	want := "Aÿ"
	if got != want {
		t.Fatalf("latin1 映射错误：得到 %q，期望 %q", got, want)
	}
	// 关键性质：\xff 正则应能匹配字节 0xFF。
	if !strings.Contains(got, "ÿ") {
		t.Fatal("字节 0xFF 未映射成 U+00FF")
	}
}

// 空 banner 与超长 banner 都要安全返回。
func TestIdentifyBannerProductEdgeCases(t *testing.T) {
	if got := identifyBannerProduct(nil); got != "" {
		t.Fatalf("空 banner 应返回空串，得到 %q", got)
	}
	long := make([]byte, serviceBannerMaxBytes*3)
	for i := range long {
		long[i] = 'A'
	}
	if got := identifyBannerProduct(long); got != "" {
		t.Fatalf("无特征超长 banner 应返回空串，得到 %q", got)
	}
}

// 预筛不能改变匹配结果：带字面量的规则，预筛通过与直接跑正则结论必须一致。
func TestRequiredLiteralIsSound(t *testing.T) {
	rules := loadServiceBannerRules()
	// 造一条能命中某条规则的 banner，验证预筛没有把它排除。
	sample := []byte("(Eggdrop v1.8.4 (C) 1997 Robey Pointer, all rights reserved. Eggheads")
	text := latin1String(sample)
	matchedDirect, matchedPrefilter := 0, 0
	for _, r := range rules {
		if !r.re.MatchString(text) {
			continue
		}
		matchedDirect++
		if r.lit == "" {
			matchedPrefilter++
			continue
		}
		ok := strings.Contains(text, r.lit)
		if r.fold {
			ok = strings.Contains(strings.ToLower(text), strings.ToLower(r.lit))
		}
		if ok {
			matchedPrefilter++
		}
	}
	if matchedDirect == 0 {
		t.Fatal("样例 banner 没有命中任何规则，测试失去意义")
	}
	if matchedPrefilter != matchedDirect {
		t.Fatalf("预筛漏掉了本该命中的规则：直接匹配 %d 条，预筛后 %d 条", matchedDirect, matchedPrefilter)
	}
}

// 预筛必须真的省时间：全量跑一遍的耗时要有上限。
func TestIdentifyBannerProductPerformance(t *testing.T) {
	banner := []byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n")
	start := time.Now()
	const rounds = 20
	for i := 0; i < rounds; i++ {
		identifyBannerProduct(banner)
	}
	elapsed := time.Since(start)
	per := elapsed / rounds
	t.Logf("单条 banner 识别耗时 %v", per)
	if per > 200*time.Millisecond {
		t.Fatalf("单条 banner 识别过慢：%v（预筛可能失效）", per)
	}
}
