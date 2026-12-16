package harness

// Matrix returns the capability set of every registered adapter, keyed by
// adapter name. Adapters register from init(), so callers must import
// internal/harness/all (or the adapters they need) first.
func Matrix() map[string][]Capability {
	out := make(map[string][]Capability, len(registry))
	for n, a := range registry {
		out[n] = append([]Capability{}, a.Capabilities()...)
	}
	return out
}

// AllCapabilities lists every capability an adapter can declare, in display
// order. Matrix only reports what adapters support, so a capability no adapter
// supports yet would otherwise be invisible; TestAllCapabilitiesCoversAdapters
// keeps this list and the adapters in step.
func AllCapabilities() []Capability {
	return []Capability{
		CapVersionPin, CapModelLock, CapMCPAllowlist, CapHooksLock, CapPermissions, CapGateway,
		CapTelemetry, CapInstructions, CapHeaders, CapExtensions, CapSandbox, CapEgress,
	}
}
