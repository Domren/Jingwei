package llmpool

import (
	"context"
	"iter"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// 动态质量排序：scorer 必须在每次调用时重新排序，且同分轮换。
func TestPoolDynamicScorerReordersEveryCall(t *testing.T) {
	mk := func(id int64, name string) *Member {
		return &Member{ID: id, Name: name, Rank: 1, Prov: stubProvider{name: name}}
	}
	p := New([]*Member{mk(1, "a"), mk(2, "b")}, NewRegistry(nil, nil))
	scores := map[int64]int{1: 100, 2: 900}
	p.SetScorer(func(id int64) int { return scores[id] })
	if got := p.order(llm.CompletionRequest{})[0].Name; got != "b" {
		t.Fatalf("higher score should lead, got %s", got)
	}
	scores[1], scores[2] = 900, 100
	if got := p.order(llm.CompletionRequest{})[0].Name; got != "a" {
		t.Fatalf("scorer change must reorder on next call, got %s", got)
	}
	// 冷却中的配置即使分数更高也不能被选中。
	p.health.Trip(1, "status 402", true)
	if got := p.order(llm.CompletionRequest{})[0].Name; got != "b" {
		t.Fatalf("tripped member must be skipped, got %s", got)
	}
}

type stubProvider struct{ name string }

func (p stubProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil) }
}
func (p stubProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, nil
}
