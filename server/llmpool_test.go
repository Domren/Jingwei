package server

import "testing"

// The status list drives the "质量排序" strip in the UI, so it has to match the
// order the dynamic pool actually runs: excluded profiles last, then highest
// quality score first, then priority DESC, then profile id ASC. The old global
// default flag (is_default) no longer grants any precedence.
func TestSortPoolStatusMatchesQualityOrder(t *testing.T) {
	in := []LLMPoolMemberStatus{
		{ProfileID: "1", Name: "low", Priority: 0, Score: 100},
		{ProfileID: "2", Name: "default-flag", Priority: 0, Active: true, Score: 100},
		{ProfileID: "3", Name: "high", Priority: 10, Score: 400},
		{ProfileID: "4", Name: "mid-a", Priority: 5, Score: 400},
		{ProfileID: "5", Name: "mid-b", Priority: 5, Score: 400},
		{ProfileID: "6", Name: "excluded", Priority: 999, Score: 900, Excluded: true},
	}
	sortPoolStatus(in)

	want := []string{"high", "mid-a", "mid-b", "low", "default-flag", "excluded"}
	for i, w := range want {
		if in[i].Name != w {
			got := make([]string, len(in))
			for j, m := range in {
				got[j] = m.Name
			}
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
}

// The old default flag heads nothing now: ordering is by live quality score,
// so a higher-scoring member must sort above a member that still carries
// is_default=true regardless of priority.
func TestDefaultFlagNoLongerHeadsStatusList(t *testing.T) {
	in := []LLMPoolMemberStatus{
		{ProfileID: "1", Name: "loud", Priority: 999, Score: 700},
		{ProfileID: "2", Name: "default-flag", Priority: -5, Active: true, Score: 100},
	}
	sortPoolStatus(in)
	if in[0].Name != "loud" {
		t.Fatalf("head = %q, want the higher quality score regardless of is_default", in[0].Name)
	}
}
