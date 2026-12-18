package server

import (
	"testing"

	"github.com/Domren/jingwei/pocparse"
)

func TestParseNVDTimeAcceptsBothFormats(t *testing.T) {
	cases := []string{
		"2026-12-01T10:15:00.000",
		"2026-12-01T10:15:00",
		"2026-12-01T10:15:00Z",
		"2026-12-01T10:15:00.000+00:00",
	}
	for _, raw := range cases {
		if _, ok := parseNVDTime(raw); !ok {
			t.Fatalf("%q 应能解析", raw)
		}
	}
	if _, ok := parseNVDTime("不是时间"); ok {
		t.Fatal("非法时间不应解析成功")
	}
	if _, ok := parseNVDTime(""); ok {
		t.Fatal("空串不应解析成功")
	}
}

func TestCvePocClassifyVendorProductAndCategory(t *testing.T) {
	meta := cvePocMeta{
		CVEID:       "CVE-2021-44228",
		Description: "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP and RCE.",
	}
	tpl := &pocparse.Template{TemplateID: "cve-2021-44228-x", Name: "Apache Log4j2 RCE", Tags: []string{"cve", "rce"}}
	vendor, product, category, fingerprint, confidence := cvePocClassify(meta, tpl)
	if vendor != "Apache" {
		t.Fatalf("厂商应为 Apache，得到 %q", vendor)
	}
	if product == "" {
		t.Fatal("应推导出产品名")
	}
	if category != "RCE" {
		t.Fatalf("归类应为 RCE，得到 %q", category)
	}
	if fingerprint == "" {
		t.Fatal("应产出指纹词")
	}
	if confidence != "high" {
		t.Fatalf("厂商+归类都命中应为 high，得到 %q", confidence)
	}
}

func TestCvePocClassifyDomesticVendor(t *testing.T) {
	meta := cvePocMeta{CVEID: "CVE-2024-0001", Description: "泛微 OA e-cology 存在 SQL 注入漏洞"}
	tpl := &pocparse.Template{TemplateID: "x", Name: "泛微 OA SQL 注入"}
	vendor, _, category, fingerprint, _ := cvePocClassify(meta, tpl)
	if vendor != "泛微OA" {
		t.Fatalf("本土厂商应识别为 泛微OA，得到 %q", vendor)
	}
	if category != "SQL 注入" {
		t.Fatalf("归类应为 SQL 注入，得到 %q", category)
	}
	if fingerprint == "" {
		t.Fatal("应产出指纹词")
	}
}

func TestCvePocClassifyUnknownStaysConservative(t *testing.T) {
	meta := cvePocMeta{CVEID: "CVE-2020-0001", Description: "some unspecified issue"}
	tpl := &pocparse.Template{TemplateID: "x", Name: "unknown thing", Tags: []string{"cve"}}
	vendor, _, category, _, confidence := cvePocClassify(meta, tpl)
	if vendor != "" {
		t.Fatalf("无厂商线索时不应瞎填厂商，得到 %q", vendor)
	}
	if category != "其他" {
		t.Fatalf("无类型线索时应为 其他，得到 %q", category)
	}
	if confidence != "low" {
		t.Fatalf("应为 low，得到 %q", confidence)
	}
}
