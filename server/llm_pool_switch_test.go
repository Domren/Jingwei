package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Domren/jingwei/db"
)

// TestPoolSwitchTakesEffectThroughSettingsAPI pins the runtime behaviour of the
// two pool switches as an operator actually flips them: through the settings
// API (PUT /api/settings), which is what the UI calls.
//
// Contract:
//   - auto-assign OFF  → the global (unbound) provider is torn down; unbound
//     tasks must fail loudly instead of silently reusing a provider built under
//     the old switch state.
//   - auto-assign ON   → the global provider is rebuilt from the live pool.
//
// The bug this pins: the settings path used to call applyLLM(cfg) with the
// previously captured config, which rebuilt the provider that reapplyActiveProfile
// had just torn down — so "关闭自动分配" had no runtime effect at all.
func TestPoolSwitchTakesEffectThroughSettingsAPI(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	s := newTestServer(t, m, td, td, td)
	restorePoolSettings(t, m)

	if err := m.SetLLMPoolEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetBool(settingLLMPoolAutoAssign, true); err != nil {
		t.Fatal(err)
	}
	s.invalidateLLMPoolConfig()

	// A usable pool member so the "on" branch has something to build from.
	prof := dbProfileForPoolTest(t)
	id, err := m.pg.SaveProfile(&prof)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader([]byte(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.putSettings(rec, req)
		return rec
	}
	globalUp := func() bool {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		return s.llmOn && s.llmProv != nil
	}

	// --- OFF: the global path must go down ---
	rec := put(`{"llm_pool_auto_assign":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT settings(auto_assign=false) = %d, body=%s", rec.Code, rec.Body.String())
	}
	if globalUp() {
		t.Fatal("auto-assign OFF must tear the global provider down")
	}
	// The unbound-task resolver reads the pool via bestPoolProfile and falls back
	// to the global provider. With auto-assign OFF both must report "nothing
	// available" so the task fails loudly instead of silently reusing a model.
	if p := s.bestPoolProfile(); p != nil {
		t.Fatalf("auto-assign OFF must yield no pool profile for unbound tasks (got %+v)", p)
	}
	s.cfgMu.Lock()
	llmOn := s.llmOn
	s.cfgMu.Unlock()
	if llmOn {
		t.Fatal("auto-assign OFF must leave the global fallback down, so unbound tasks fail loudly")
	}

	// --- OFF again: idempotent, still down ---
	if rec := put(`{"llm_pool_auto_assign":false}`); rec.Code != http.StatusOK {
		t.Fatalf("second PUT(auto_assign=false) = %d, body=%s", rec.Code, rec.Body.String())
	}
	if globalUp() {
		t.Fatal("auto-assign OFF must stay down when saved twice")
	}

	// --- ON: the global path must come back from the live pool ---
	rec = put(`{"llm_pool_auto_assign":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT settings(auto_assign=true) = %d, body=%s", rec.Code, rec.Body.String())
	}
	if !globalUp() {
		t.Fatal("auto-assign ON must rebuild the global provider from the pool")
	}
	// The unbound-task resolver must find the pool member again.
	if p := s.bestPoolProfile(); p == nil {
		t.Fatal("auto-assign ON must hand unbound tasks a pool profile")
	} else if p.Name != "pool-switch-probe" {
		t.Fatalf("pool profile = %q, want the probe member", p.Name)
	}

	// --- pool master switch OFF: the whole dynamic pool goes down ---
	if rec := put(`{"llm_pool_enabled":false}`); rec.Code != http.StatusOK {
		t.Fatalf("PUT settings(pool_enabled=false) = %d, body=%s", rec.Code, rec.Body.String())
	}
	if globalUp() {
		t.Fatal("pool master switch OFF must tear the global provider down")
	}

	// --- pool master switch back ON ---
	if rec := put(`{"llm_pool_enabled":true}`); rec.Code != http.StatusOK {
		t.Fatalf("PUT settings(pool_enabled=true) = %d, body=%s", rec.Code, rec.Body.String())
	}
	if !globalUp() {
		t.Fatal("pool master switch ON must restore the global provider")
	}
}

// dbProfileForPoolTest builds a minimal pool member with a syntactically valid
// key so the pool can produce a provider without contacting a real endpoint.
func dbProfileForPoolTest(t *testing.T) db.LLMProfile {
	t.Helper()
	return db.LLMProfile{
		Name:      "pool-switch-probe",
		Format:    "openai",
		Model:     "probe-model",
		BaseURL:   "http://127.0.0.1:1/v1",
		APIKey:    "sk-pool-switch-probe",
		Streaming: true,
	}
}
