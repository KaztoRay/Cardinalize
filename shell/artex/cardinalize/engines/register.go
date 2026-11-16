package engines

// RegisterBuiltinAdapters registers all five built-in engine adapters with the given
// registry (or DefaultRegistry when nil). Each adapter is constructed with a nil
// injected dependency, so it builds its real client/runner/server lazily on first use.
func RegisterBuiltinAdapters(r *Registry) {
	if r == nil {
		r = DefaultRegistry
	}
	r.Register(NewStrixAdapter(nil))
	r.Register(NewPentestGPTAdapter(nil))
	r.Register(NewPentagiAdapter(nil))
	r.Register(NewArtexAdapter(nil))
	r.Register(NewCyberStrikeAdapter(nil, "", ""))
}
