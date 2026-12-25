// Copyright 2025 Interlynk.io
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
//

package cdx

import (
	"context"
	"fmt"
	"strings"

	cydx "github.com/CycloneDX/cyclonedx-go"
	"github.com/package-url/packageurl-go"
)

type componentKey struct {
	kind, name, version, group, purl string
}

// A PURL can distinguish otherwise identical components, but a library and
// a file may share a PURL. Keep the component fields in both cases.
func keyForComponent(c *cydx.Component) componentKey {
	k := componentKey{
		kind:    strings.ToLower(string(c.Type)),
		name:    strings.ToLower(c.Name),
		version: strings.ToLower(c.Version),
		group:   c.Group,
	}
	if c.PackageURL == "" {
		return k
	}
	if p, err := packageurl.FromString(c.PackageURL); err == nil {
		if k.group == "" {
			k.group = p.Namespace
		}
		k.purl = p.ToString()
	}
	return k
}

// A component without a usable PURL can match a single known PURL for its
// fields. Check all inputs first so an ambiguous match never depends on order.
func uniquePURLs(boms []*cydx.BOM) map[componentKey]string {
	index := make(map[componentKey]string)
	add := func(c *cydx.Component) {
		k := keyForComponent(c)
		if k.purl == "" {
			return
		}
		purl := k.purl
		k.purl = ""
		if previous, seen := index[k]; !seen {
			index[k] = purl
		} else if previous != purl {
			index[k] = "" // Multiple candidates. Keep unqualified components separate.
		}
	}
	for _, bom := range boms {
		if bom.Metadata != nil && bom.Metadata.Component != nil {
			add(bom.Metadata.Component)
		}
		if bom.Components != nil {
			for i := range *bom.Components {
				add(&(*bom.Components)[i])
			}
		}
	}
	return index
}

type uniqueComponentService struct {
	ctx          context.Context
	purlByFields map[componentKey]string
	// unique list of new components
	compMap map[componentKey]*cydx.Component

	// mapping from old component id to new component id
	idMap map[string]string

	// bom-refs already assigned to a component
	usedIDs map[string]bool
}

func newUniqueComponentService(ctx context.Context, boms ...*cydx.BOM) *uniqueComponentService {
	return &uniqueComponentService{
		ctx:          ctx,
		purlByFields: uniquePURLs(boms),
		compMap:      make(map[componentKey]*cydx.Component),
		idMap:        make(map[string]string),
		usedIDs:      make(map[string]bool),
	}
}

func (s *uniqueComponentService) StoreAndCloneWithNewID(c *cydx.Component) (*cydx.Component, bool) {
	if c == nil {
		return nil, false
	}

	lookupKey := keyForComponent(c)
	if lookupKey.purl == "" {
		lookupKey.purl = s.purlByFields[lookupKey]
	}

	if foundComp, ok := s.compMap[lookupKey]; ok {
		if c.BOMRef != foundComp.BOMRef {
			s.idMap[c.BOMRef] = foundComp.BOMRef
		}
		return foundComp, true
	}

	nc, err := cloneComp(c)
	if err != nil {
		panic(err)
	}

	newID := s.reserveID(nc)
	nc.BOMRef = newID

	s.compMap[lookupKey] = nc
	s.idMap[c.BOMRef] = newID
	return nc, false
}

// reserveID returns a bom-ref no other component holds. A purl names a package,
// not a component, so distinct components can share one; the later component
// then falls back to name@version, and finally to a numeric suffix.
func (s *uniqueComponentService) reserveID(c *cydx.Component) string {
	candidates := []string{generateComponentBomRef(c)}
	if c.Name != "" && c.Version != "" {
		candidates = append(candidates, fmt.Sprintf("%s@%s", c.Name, c.Version))
	}
	for _, id := range candidates {
		if !s.usedIDs[id] {
			s.usedIDs[id] = true
			return id
		}
	}
	base := candidates[len(candidates)-1]
	for n := 2; ; n++ {
		id := fmt.Sprintf("%s-%d", base, n)
		if !s.usedIDs[id] {
			s.usedIDs[id] = true
			return id
		}
	}
}

func (s *uniqueComponentService) ResolveDepID(depID string) (string, bool) {
	if newID, ok := s.idMap[depID]; ok {
		return newID, true
	}
	return "", false
}

func (s *uniqueComponentService) ResolveDepIDs(depIDs []string) []string {
	ids := make([]string, 0, len(depIDs))
	seen := make(map[string]bool, len(depIDs))
	for _, depID := range depIDs {
		// Refs from different inputs can resolve to one merged component.
		if newID, ok := s.idMap[depID]; ok && !seen[newID] {
			seen[newID] = true
			ids = append(ids, newID)
		}
	}
	return ids
}
