package server

import "testing"

func TestLLMRequeueCount(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"", 0},
		{"llm_requeue=1", 1},
		{"llm_requeue=3", 3},
		{"llm_requeue=abc", 0},
		{"别的文本 llm_requeue=2", 2},
	}
	for _, c := range cases {
		if got := llmRequeueCount(c.in); got != c.want {
			t.Fatalf("llmRequeueCount(%q)=%d want %d", c.in, got, c.want)
		}
	}
}
