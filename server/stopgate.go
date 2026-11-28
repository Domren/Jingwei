package server

import (
	"strconv"
	"strings"

	"github.com/Domren/jingwei/agent"
)

const (
	// settingStopGateEnabled controls the main-agent "continue until exhausted"
	// gate. Default on: without it, the chat agent wraps up as soon as the model
	// produces a plain-text answer, even with untested assets left in scope.
	settingStopGateEnabled = "mainagent_stop_gate_enabled"
	// settingStopGateMaxNudges caps how many times one chat turn may be pushed back
	// into continuing. 0 → default (8); negative → default. Hard cap avoids burning
	// budget when a target genuinely has nothing more to give.
	settingStopGateMaxNudges = "mainagent_stop_gate_max_nudges"
)

// stopGateConfig resolves the gate policy per chat turn so settings changes take
// effect without rebuilding agents. Unknown/missing settings → enabled with the
// default cap (fail open to the safer behaviour).
func (s *Server) stopGateConfig() agent.StopGateConfig {
	cfg := agent.DefaultStopGateConfig
	if s == nil || s.m == nil || s.m.pg == nil {
		return cfg
	}
	if v, ok, _ := s.m.pg.GetSetting(settingStopGateEnabled); ok {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "false", "0", "off", "no":
			cfg.Enabled = false
		}
	}
	if v, ok, _ := s.m.pg.GetSetting(settingStopGateMaxNudges); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			cfg.MaxNudges = n
		}
	}
	return cfg
}
