package scim

import (
	"encoding/json"
	"testing"
)

// This measures operation translation independently of transport or storage.
func BenchmarkReviewSCIMGroupSteps(b *testing.B) {
	cases := []struct{ name, body string }{
		{"add_only", `{"Operations":[{"op":"add","path":"members","value":[{"value":"a2"}]}]}`},
		{"filtered_only", `{"Operations":[{"op":"remove","path":"members[value sw \"a\"]"}]}`},
		{"add_then_filtered", `{"Operations":[{"op":"add","path":"members","value":[{"value":"a2"}]},{"op":"remove","path":"members[value sw \"a\"]"}]}`},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			var pb patchBody
			if err := json.Unmarshal([]byte(tc.body), &pb); err != nil {
				b.Fatal(err)
			}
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
