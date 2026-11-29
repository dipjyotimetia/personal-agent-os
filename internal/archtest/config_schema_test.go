package archtest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// TestW0_01d_ConfigSchemaDraftGuards keeps the DRAFT configuration schema
// (config/schema.draft.json, not loaded by code) consistent with the
// contracts: every permanently disabled gate is `const: false`, every gate
// defaults to false, secrets are references only, and the model slot default
// is 2.
func TestW0_01d_ConfigSchemaDraftGuards(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(moduleRoot(t), "config", "schema.draft.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Schema     string `json:"$schema"`
		Properties struct {
			FeatureGates struct {
				Properties map[string]struct {
					Const   *bool `json:"const"`
					Default *bool `json:"default"`
				} `json:"properties"`
			} `json:"feature_gates"`
			Model struct {
				Properties struct {
					Slots struct {
						Default int `json:"default"`
					} `json:"global_active_slots"`
				} `json:"properties"`
			} `json:"model"`
		} `json:"properties"`
		Defs map[string]json.RawMessage `json:"$defs"`
	}
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	if s.Schema != "https://json-schema.org/draft/2020-12/schema" {
		t.Errorf("unexpected $schema %q", s.Schema)
	}
	gates := s.Properties.FeatureGates.Properties
	for _, g := range contracts.PermanentlyDisabledGates() {
		p, ok := gates[g]
		if !ok || p.Const == nil || *p.Const {
			t.Errorf("permanent gate %q must be const false in config schema", g)
		}
	}
	for name, p := range gates {
		if p.Default == nil || *p.Default {
			t.Errorf("gate %q must default to false", name)
		}
	}
	if s.Properties.Model.Properties.Slots.Default != 2 {
		t.Errorf("model slot default must be 2")
	}
	if _, ok := s.Defs["secretRef"]; !ok {
		t.Errorf("secretRef definition missing")
	}
}
