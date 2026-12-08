package verdict

import "testing"

// C1/C2：三档判定与每类最小证实标准。

func TestAssessFindingNeedsProof(t *testing.T) {
	d := AssessFinding(FindingObservation{VulnClass: "SQL 注入", Severity: "high", StepCount: 1})
	if d.Verdict != FindingUnverified {
		t.Fatalf("无 proof 必须 unverified，got %s", d)
	}
	if len(d.Missing) == 0 {
		t.Fatal("必须写明缺什么")
	}
}

func TestAssessFindingRefuted(t *testing.T) {
	d := AssessFinding(FindingObservation{Confidence: "failed"})
	if d.Verdict != FindingRefuted {
		t.Fatalf("执行失败必须 refuted，got %s", d)
	}
	d = AssessFinding(FindingObservation{MarkedFalsePositive: true})
	if d.Verdict != FindingRefuted {
		t.Fatalf("误报必须 refuted，got %s", d)
	}
}

func TestAssessFindingTruncatedProofRejected(t *testing.T) {
	d := AssessFinding(FindingObservation{
		VulnClass: "SQL 注入", Severity: "high", HasProof: true, ProofTruncated: true,
		StepCount: 1, ProofResponse: "@@version 8.0.32",
	})
	if d.Verdict != FindingUnverified {
		t.Fatal("截断的证明不能进正文")
	}
}

// SQLi 必须拿到库名/版本串：只有状态码不算。
func TestSQLLevelStandard(t *testing.T) {
	base := FindingObservation{VulnClass: "SQL 注入", Severity: "high", HasProof: true, StepCount: 1}
	base.ProofResponse = "HTTP/1.1 500 Internal Server Error\r\n\r\nServer Error"
	if d := AssessFinding(base); d.Verdict != FindingUnverified {
		t.Fatalf("只有 500 没有库信息，不能 verified：%s", d)
	}
	base.ProofResponse = "HTTP/1.1 200 OK\r\n\r\nid: admin\nversion: 8.0.32 mysql"
	if d := AssessFinding(base); d.Verdict != FindingVerified {
		t.Fatalf("拿到版本串应 verified：%s", d)
	}
}

func TestUploadStandard(t *testing.T) {
	o := FindingObservation{VulnClass: "任意文件上传", Severity: "critical", HasProof: true, StepCount: 2,
		ProofResponse: "HTTP/1.1 200 OK\r\n\r\n{\"url\":\"/upload/2026/x.asp\"}"}
	if d := AssessFinding(o); d.Verdict != FindingVerified {
		t.Fatalf("上传给出落地路径应 verified：%s", d)
	}
	o.ProofResponse = "HTTP/1.1 200 OK\r\n\r\nok"
	if d := AssessFinding(o); d.Verdict != FindingUnverified {
		t.Fatalf("只说 ok 没有任何落地证据，不能 verified：%s", d)
	}
}

func TestLowSeverityNotInBody(t *testing.T) {
	o := FindingObservation{VulnClass: "信息泄露", Severity: "low", HasProof: true, StepCount: 1,
		ProofResponse: "HTTP/1.1 200 OK\r\n\r\n{\"api_key\":\"sk-x\"}"}
	d := AssessFinding(o)
	if d.Verdict != FindingUnverified {
		t.Fatalf("低危不进正文，got %s", d)
	}
}
