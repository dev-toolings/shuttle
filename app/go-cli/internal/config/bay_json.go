package config

import "encoding/json"

// Preserve the historical wire representation of existing projects. Bay
// rejects a dev key even when empty, including on a normalized round trip.
func (c Config) MarshalJSON() ([]byte, error) {
	type wire Config
	if c.Bay == nil {
		return json.Marshal(wire(c))
	}
	return json.Marshal(struct {
		wire
		Dev *Dev `json:"dev,omitempty"`
	}{wire: wire(c)})
}
