package config

import "sort"

// Deprecation records a key that is on its way out. The policy is fixed: a
// deprecated key keeps working and is removed no earlier than 2.0
// (docs/compatibility.md), so no removal version is stored per entry.
type Deprecation struct {
	// Key is the schema path, hcl tag names joined with "." and no block
	// labels (the form FileKeys uses).
	Key string
	// Since is the version that deprecated the key.
	Since string
	// Replacement names the key to use instead; empty when there is none.
	Replacement string
	// Reason says why the key is deprecated when Replacement is empty.
	Reason string
}

// Advice returns the replacement, or the reason when there is none.
func (d Deprecation) Advice() string {
	if d.Replacement != "" {
		return "use " + d.Replacement
	}
	return d.Reason
}

// deprecatedKeys is the single deprecation table: the startup WARN,
// `bongo config check` and the generated reference all read it. No key is
// deprecated today.
var deprecatedKeys []Deprecation

// DeprecatedKeys returns the shipped deprecation table.
func DeprecatedKeys() []Deprecation { return deprecatedKeys }

// DeprecatedIn returns the deprecated keys the file sets, sorted by key.
func DeprecatedIn(fk FileKeys) []Deprecation {
	return DeprecatedInTable(fk, deprecatedKeys)
}

// DeprecatedInTable is DeprecatedIn over an explicit table.
func DeprecatedInTable(fk FileKeys, table []Deprecation) []Deprecation {
	var out []Deprecation
	for _, d := range table {
		if fk.Has(d.Key) {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}
