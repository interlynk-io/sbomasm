// Copyright 2026 Interlynk.io
//
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cdx

import (
	"context"
	"reflect"
	"testing"

	cydx "github.com/CycloneDX/cyclonedx-go"
)

const (
	iarVersion  = "9.70.1.475"
	zlibVersion = "1.3.1"
	sbom1Zlib   = "sbom1-zlib"
	sbom2Zlib   = "sbom2-zlib"
	zlibPURL    = "pkg:generic/zlib@" + zlibVersion
)

func zlib(ref string) *cydx.Component {
	return &cydx.Component{BOMRef: ref, Type: cydx.ComponentTypeLibrary, Name: "zlib", Version: zlibVersion, PackageURL: zlibPURL}
}

// A purl names a package, so distinct components can share one: for example
// two architecture builds of the same library. Reusing the purl as bom-ref
// must not give them the same reference.
func TestStoreAndCloneWithNewIDKeepsBomRefsUnique(t *testing.T) {
	const purl = "pkg:generic/iar-math-library@" + iarVersion
	inputs := []cydx.Component{
		{BOMRef: "a", Type: cydx.ComponentTypeLibrary, Name: "IAR Math Library", Version: iarVersion, PackageURL: purl},
		{BOMRef: "b", Type: cydx.ComponentTypeLibrary, Name: "m7M_tl", Version: iarVersion, PackageURL: purl},
		{BOMRef: "c", Type: cydx.ComponentTypeFile, Name: "m7M_tl", Version: iarVersion, PackageURL: purl},
		*zlib("d"),
	}
	want := map[string]string{
		"a": purl,
		"b": "m7M_tl@" + iarVersion,
		"c": "m7M_tl@" + iarVersion + "-2",
		"d": zlibPURL,
	}

	s := newUniqueComponentService(context.Background())
	for i := range inputs {
		got, dup := s.StoreAndCloneWithNewID(&inputs[i])
		if dup {
			t.Fatalf("%s reported as duplicate", inputs[i].BOMRef)
		}
		if got.BOMRef != want[inputs[i].BOMRef] {
			t.Errorf("%s bom-ref = %q, want %q", inputs[i].BOMRef, got.BOMRef, want[inputs[i].BOMRef])
		}
		if resolved, ok := s.ResolveDepID(inputs[i].BOMRef); !ok || resolved != want[inputs[i].BOMRef] {
			t.Errorf("%s resolves to %q, want %q", inputs[i].BOMRef, resolved, want[inputs[i].BOMRef])
		}
	}
}

// The same component from two input SBOMs still merges into one.
func TestStoreAndCloneWithNewIDMergesSameComponent(t *testing.T) {
	s := newUniqueComponentService(context.Background())
	first, _ := s.StoreAndCloneWithNewID(zlib(sbom1Zlib))
	second, dup := s.StoreAndCloneWithNewID(zlib(sbom2Zlib))
	if !dup || second.BOMRef != first.BOMRef || first.BOMRef != zlibPURL {
		t.Fatalf("first=%q second=%q dup=%v", first.BOMRef, second.BOMRef, dup)
	}
}

// Two input refs that merged into one component must not repeat that
// component in a dependsOn list; CycloneDX requires the items to be unique.
func TestResolveDepIDsDropsRepeats(t *testing.T) {
	s := newUniqueComponentService(context.Background())
	s.StoreAndCloneWithNewID(zlib(sbom1Zlib))
	s.StoreAndCloneWithNewID(zlib(sbom2Zlib))
	s.StoreAndCloneWithNewID(&cydx.Component{BOMRef: "sbom1-lua", Type: cydx.ComponentTypeLibrary, Name: "lua", Version: "5.3.5"})

	got := s.ResolveDepIDs([]string{sbom1Zlib, "sbom1-lua", sbom2Zlib, "unknown"})
	if want := []string{zlibPURL, "lua@5.3.5"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ResolveDepIDs = %v, want %v", got, want)
	}
}

// Issue #393: the edge from @jest/expect to expect must survive in either
// component order. Only reverse the inventory, never the dependency.
func TestNPMScopedDependency(t *testing.T) {
	scoped := cydx.Component{
		BOMRef: "s", Type: cydx.ComponentTypeLibrary, Group: "@jest", Name: "expect",
		Version: "1.0.0", PackageURL: "pkg:npm/%40jest/expect@1.0.0",
	}
	plain := cydx.Component{
		BOMRef: "u", Type: cydx.ComponentTypeLibrary, Name: "expect",
		Version: "1.0.0", PackageURL: "pkg:npm/expect@1.0.0",
	}
	for name, components := range map[string][]cydx.Component{
		"scoped first": {scoped, plain},
		"plain first":  {plain, scoped},
	} {
		t.Run(name, func(t *testing.T) {
			in := []*cydx.BOM{{
				Components: &components,
				Dependencies: &[]cydx.Dependency{
					{Ref: scoped.BOMRef, Dependencies: &[]string{plain.BOMRef}},
				},
			}}
			cs := newUniqueComponentService(context.Background())
			refs := make(map[string]string)
			for _, c := range buildComponentList(in, cs) {
				refs[c.PackageURL] = c.BOMRef
			}
			from, to := refs[scoped.PackageURL], refs[plain.PackageURL]
			if from == "" || to == "" || from == to {
				t.Fatalf("expected two distinct package refs, got %v", refs)
			}
			deps := buildDependencyList(in, cs)
			if len(deps) != 1 || deps[0].Ref != from || deps[0].Dependencies == nil {
				t.Fatalf("expected one dependency entry for %q, got %+v", from, deps)
			}
			if got := *deps[0].Dependencies; !reflect.DeepEqual(got, []string{to}) {
				t.Fatalf("%q depends on %v, want only %q", from, got, to)
			}
		})
	}
}

func TestStoreAndCloneWithNewIDGroups(t *testing.T) {
	const scoped = "pkg:npm/%40jest/expect@1.0.0"
	for _, tc := range []struct {
		name                         string
		groupA, purlA, groupB, purlB string
		duplicate                    bool
	}{
		{"different scopes without groups", "", scoped, "", "pkg:npm/%40other/expect@1.0.0", false},
		{"scope only in purl", "", scoped, "", "pkg:npm/expect@1.0.0", false},
		{"scope only in group", "@jest", "", "", "", false},
		{"invalid purl with group", "@jest", "pkg:npm/%ZZ/expect", "", "", false},
		{"same scope without group", "@jest", scoped, "", scoped, true},
		{"encoded and literal scope", "", scoped, "", "pkg:npm/@jest/expect@1.0.0", true},
		{"same scope without purl", "@jest", "", "", scoped, true},
		{"explicit group takes precedence", "@other", scoped, "@jest", scoped, false},
		{"different groups without purls", "com.example", "", "org.example", "", false},
		{"same group without purls", "com.example", "", "com.example", "", true},
		{"different Maven groups", "com.example", "pkg:maven/com.example/expect@1.0.0", "org.example", "pkg:maven/org.example/expect@1.0.0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := cydx.Component{BOMRef: "a", Type: cydx.ComponentTypeLibrary, Name: "expect", Version: "1.0.0"}
			b := a
			a.Group, a.PackageURL = tc.groupA, tc.purlA
			b.BOMRef, b.Group, b.PackageURL = "b", tc.groupB, tc.purlB
			cs := newUniqueComponentService(context.Background())
			first, _ := cs.StoreAndCloneWithNewID(&a)
			second, dup := cs.StoreAndCloneWithNewID(&b)
			if dup != tc.duplicate || (first.BOMRef == second.BOMRef) != tc.duplicate {
				t.Fatalf("refs %q and %q, duplicate = %v, want %v", first.BOMRef, second.BOMRef, dup, tc.duplicate)
			}
		})
	}
}
