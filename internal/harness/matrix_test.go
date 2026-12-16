package harness_test

import (
	"reflect"
	"testing"

	"github.com/dshakes/halos/internal/harness"
	_ "github.com/dshakes/halos/internal/harness/all"
)

func TestMatrix(t *testing.T) {
	m := harness.Matrix()
	want := map[string][]harness.Capability{
		"claude-code":  {harness.CapVersionPin, harness.CapModelLock, harness.CapMCPAllowlist, harness.CapHooksLock, harness.CapPermissions, harness.CapGateway, harness.CapTelemetry, harness.CapInstructions, harness.CapHeaders, harness.CapExtensions, harness.CapSandbox, harness.CapEgress},
		"codex":        {harness.CapModelLock, harness.CapGateway, harness.CapHeaders, harness.CapTelemetry, harness.CapMCPAllowlist, harness.CapPermissions, harness.CapExtensions, harness.CapSandbox, harness.CapEgress},
		"gemini-cli":   {harness.CapModelLock, harness.CapMCPAllowlist, harness.CapTelemetry, harness.CapGateway, harness.CapExtensions, harness.CapSandbox},
		"copilot-cli":  {harness.CapTelemetry, harness.CapMCPAllowlist, harness.CapPermissions, harness.CapExtensions, harness.CapSandbox, harness.CapEgress},
		"cursor-agent": {},
		"opencode":     {harness.CapModelLock, harness.CapPermissions, harness.CapGateway, harness.CapHeaders, harness.CapInstructions},
		"grok-build":   {harness.CapVersionPin, harness.CapModelLock, harness.CapGateway, harness.CapHeaders, harness.CapTelemetry, harness.CapMCPAllowlist, harness.CapHooksLock, harness.CapPermissions, harness.CapInstructions, harness.CapExtensions, harness.CapSandbox},
	}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("matrix = %v", m)
	}
	if got := harness.Names(); len(got) != 7 {
		t.Errorf("names = %v", got)
	}
}

func TestAllCapabilitiesCoversAdapters(t *testing.T) {
	all := map[harness.Capability]bool{}
	for _, c := range harness.AllCapabilities() {
		all[c] = true
	}
	for n, caps := range harness.Matrix() {
		for _, c := range caps {
			if !all[c] {
				t.Errorf("adapter %s declares %q, missing from AllCapabilities", n, c)
			}
		}
	}
}
