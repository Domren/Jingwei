package server

import (
	"os"
	"strings"
	"testing"

	"github.com/Domren/jingwei/db"
)

// TestChatUnavailableReasonDistinguishesStates pins the operator-facing message
// to the actual configuration state under the dynamic LLM pool: nothing
// configured vs. configured-but-no-auto-assigned-model (pool off or auto-assign
// off) vs. a usable pool member (reason empty). The old "没有已激活" message is
// gone because is_default no longer decides anything.
func TestChatUnavailableReasonDistinguishesStates(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// Row cleanup below runs in t.Cleanup, which fires after every deferred call.
	// Closing through a defer would therefore shut the pool down first and every
	// delete would fail against a closed DB, leaving its fixtures in the schema.
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	s := newTestServer(t, m, td, td, td)

	// The "nothing configured" branch needs an empty llm_profiles, but on a shared
	// dev database that table holds the operator's live credentials — wiping it to
	// satisfy one assertion destroys their configuration, so require an opt-in.
	existing, _ := m.pg.ListProfiles()
	if len(existing) > 0 && os.Getenv("JINGWEI_TEST_ALLOW_DB_WIPE") != "1" {
		t.Skipf("llm_profiles 已有 %d 条配置（可能是使用者真实凭据），拒绝清空；在专用库上跑本测试请设 JINGWEI_TEST_ALLOW_DB_WIPE=1", len(existing))
	}
	for _, p := range existing {
		if p.IsDefault {
			// The active profile cannot be deleted directly; clear the flag first.
			_, _ = m.pg.Exec(`UPDATE llm_profiles SET is_default=false WHERE id=$1`, p.ID)
		}
		_ = m.pg.DeleteProfile(p.ID)
	}

	if reason := s.chatUnavailableReason(); !strings.Contains(reason, "尚未配置") {
		t.Fatalf("no-profile reason=%q, want 尚未配置", reason)
	}

	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "p1", Format: "anthropic", Model: "claude-x", APIKey: "sk-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`UPDATE llm_profiles SET is_default=false WHERE id=$1`, id)
		_ = m.pg.DeleteProfile(id)
	})

	// Profile exists but the dynamic pool is off: there is no auto-assigned
	// model, so the hint must be the generic unavailable message rather than
	// claiming "nothing configured".
	restorePoolSettings(t, m)
	if err := m.SetLLMPoolEnabled(false); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetBool(settingLLMPoolAutoAssign, true); err != nil {
		t.Fatal(err)
	}
	s.invalidateLLMPoolConfig()
	if reason := s.chatUnavailableReason(); reason == "" || strings.Contains(reason, "尚未配置") {
		t.Fatalf("pool-off reason=%q, want the generic unavailable hint", reason)
	}

	// Pool on but auto-assign off: unbound chats still get no model.
	if err := m.SetLLMPoolEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetBool(settingLLMPoolAutoAssign, false); err != nil {
		t.Fatal(err)
	}
	s.invalidateLLMPoolConfig()
	if reason := s.chatUnavailableReason(); reason == "" || strings.Contains(reason, "尚未配置") {
		t.Fatalf("auto-assign-off reason=%q, want the generic unavailable hint", reason)
	}

	// Pool on + auto-assign on with a usable member: a candidate exists, so the
	// reason is empty — no "default/activated" profile is required any more.
	if err := m.pg.SetBool(settingLLMPoolAutoAssign, true); err != nil {
		t.Fatal(err)
	}
	s.invalidateLLMPoolConfig()
	if reason := s.chatUnavailableReason(); reason != "" {
		t.Fatalf("pool-ready reason=%q, want empty", reason)
	}
}

// TestResolveChatAgentHonoursConversationProfile is the regression guard for the
// reported bug: a conversation that picked a valid profile must resolve a chat
// agent even when NO global profile is active, so the send precheck stops
// rejecting it with "LLM 未配置".
func TestResolveChatAgentHonoursConversationProfile(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// Registered before the profile's own cleanup so, running last (LIFO), it closes
	// the pool only after that delete has run.
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	s := newTestServer(t, m, td, td, td)

	// Force the global fallback to nil so a non-nil result can ONLY come from the
	// conversation's own profile — this is exactly the situation the user hit
	// (no usable global config) and isolates the fix from the test host's env.
	s.cfgMu.Lock()
	s.chatAgent = nil
	s.cfgMu.Unlock()

	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "conv-pick", Format: "anthropic", Model: "claude-x", APIKey: "sk-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })

	// A conversation that pinned this profile resolves a chat agent despite the
	// nil global fallback; without the fix the send precheck rejected it outright.
	conv := &db.Conversation{AgentKey: "mainagent", LLMProfileID: &id}
	if s.resolveChatAgent(conv) == nil {
		t.Fatalf("resolveChatAgent(conversation with valid profile) = nil; global fallback wrongly gates the pick")
	}

	// With neither a pick nor a global fallback there is genuinely nothing to run.
	if s.resolveChatAgent(&db.Conversation{AgentKey: "mainagent"}) != nil {
		t.Fatalf("resolveChatAgent with neither pick nor global config should be nil")
	}
}
