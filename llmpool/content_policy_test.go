package llmpool

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// 2026-12-01：内容审计命中是"请求内容"被拒，不是 provider 故障。
// 云端实测 139+68 次命中后仍逐条换链路，每条中转站都按同样规则拒绝，
// 最终 251 次链耗尽、642 次意图零写回。
func TestContentPolicyFailureDoesNotFailover(t *testing.T) {
	cases := []string{
		`openai-responses: status 403: {"error":{"message":"内容审计命中风险规则","type":"content_policy_violation"}}`,
		`anthropic: status 400: {"type":"error","error":{"type":"content_policy_violation"}}`,
		`upstream: Content Policy Violation on this request`,
	}
	for _, text := range cases {
		err := errors.New(text)
		if !isContentPolicyFailure(err) {
			t.Fatalf("应识别为内容审计命中：%s", text)
		}
		if shouldFailover(context.Background(), err) {
			t.Fatalf("内容审计命中不应换链路重试：%s", text)
		}
		if !isHardFailure(err) {
			t.Fatalf("内容审计命中应视为确定性失败：%s", text)
		}
	}
}

func TestNonContentPolicy403StillFailsOver(t *testing.T) {
	// 普通 403（key 失效）仍应 failover，不能误伤。
	err := fmt.Errorf("anthropic: status 403: SUBSCRIPTION_NOT_FOUND")
	if isContentPolicyFailure(err) {
		t.Fatal("普通 403 不应被判为内容审计命中")
	}
	if !shouldFailover(context.Background(), err) {
		t.Fatal("普通 403 仍应换链路")
	}
	if !isHardFailure(err) {
		t.Fatal("普通 403 仍是硬失败")
	}
}
