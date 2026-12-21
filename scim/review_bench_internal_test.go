package scim

import (
	"encoding/json"
	"testing"
)

// This measures operation translation independently of transport or storage.
func BenchmarkReviewSCIMGroupSteps(b *testing.B) {
	add := patchOp{Op: "add", Path: "members", Value: json.RawMessage(`[{"value":"a2"}]`)}
	filtered := patchOp{Op: "remove", Path: `members[value sw "a"]`}
	cases := []struct {
		name string
		ops  []patchOp
	}{
		{"add_only", []patchOp{add}},
		{"filtered_only", []patchOp{filtered}},
		{"add_then_filtered", []patchOp{add, filtered}},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			pb := patchBody{Operations: tc.ops}
			g := &Group{ID: "group", GroupAttrs: GroupAttrs{DisplayName: "team", Members: []string{"a1", "b1", "a3", "b3"}}}
			q := new(req)
			read := func() (*Group, error) { return g, nil }
			b.ReportAllocs()
			for b.Loop() {
				if _, ok := q.groupSteps(pb.Operations, read); !ok {
					b.Fatal("valid group operations rejected")
				}
			}
		})
	}
}
