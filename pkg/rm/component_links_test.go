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

package rm

import (
	"bytes"
	"context"
	"slices"
	"testing"

	cydx "github.com/CycloneDX/cyclonedx-go"
	"github.com/interlynk-io/sbomasm/v2/pkg/rm/types"
	"github.com/interlynk-io/sbomasm/v2/pkg/sbom"
	"github.com/interlynk-io/spdx-zen/parse"
	"github.com/samber/lo"
	spdxjson "github.com/spdx/tools-golang/json"
	"github.com/spdx/tools-golang/spdx"
	"github.com/spdx/tools-golang/spdx/v2/common"
)

// The three fixtures below describe the same graph. ms has no dependencies.
//
//	app  -> debug, send
//	send -> debug, ms
//	debug -> ms

var cdxLinks = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "metadata": {"component": {"bom-ref": "app", "type": "application", "name": "app", "version": "1.0.0"}},
  "components": [
    {"bom-ref": "debug", "type": "library", "name": "debug", "version": "1.0.0"},
    {"bom-ref": "ms", "type": "library", "name": "ms", "version": "1.0.0"},
    {"bom-ref": "send", "type": "library", "name": "send", "version": "1.0.0"}
  ],
  "dependencies": [
    {"ref": "app", "dependsOn": ["debug", "send"]},
    {"ref": "send", "dependsOn": ["debug", "ms"]},
    {"ref": "debug", "dependsOn": ["ms"]}
  ]
}`)

var spdxLinks = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "dataLicense": "CC0-1.0",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "app",
  "documentNamespace": "https://example.org/app",
  "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: test-1.0"]},
  "packages": [
    {"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1.0.0", "downloadLocation": "NOASSERTION"},
    {"SPDXID": "SPDXRef-debug", "name": "debug", "versionInfo": "1.0.0", "downloadLocation": "NOASSERTION"},
    {"SPDXID": "SPDXRef-ms", "name": "ms", "versionInfo": "1.0.0", "downloadLocation": "NOASSERTION"},
    {"SPDXID": "SPDXRef-send", "name": "send", "versionInfo": "1.0.0", "downloadLocation": "NOASSERTION"}
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-debug"},
    {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-send"},
    {"spdxElementId": "SPDXRef-send", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-debug"},
    {"spdxElementId": "SPDXRef-send", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-ms"},
    {"spdxElementId": "SPDXRef-debug", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-ms"}
  ]
}`)

var spdx3Links = []byte(`{
  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
  "@graph": [
    {"type": "CreationInfo", "@id": "_:ci", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["person"]},
    {"type": "Person", "spdxId": "person", "name": "Alice", "creationInfo": "_:ci"},
    {"type": "SpdxDocument", "spdxId": "doc", "creationInfo": "_:ci", "rootElement": ["app"]},
    {"type": "software_Package", "spdxId": "app", "name": "app", "software_packageVersion": "1.0.0", "creationInfo": "_:ci"},
    {"type": "software_Package", "spdxId": "debug", "name": "debug", "software_packageVersion": "1.0.0", "creationInfo": "_:ci"},
    {"type": "software_Package", "spdxId": "ms", "name": "ms", "software_packageVersion": "1.0.0", "creationInfo": "_:ci"},
    {"type": "software_Package", "spdxId": "send", "name": "send", "software_packageVersion": "1.0.0", "creationInfo": "_:ci"},
    {"type": "Relationship", "spdxId": "r1", "from": "app", "relationshipType": "dependsOn", "to": ["debug", "send"], "creationInfo": "_:ci"},
    {"type": "Relationship", "spdxId": "r2", "from": "send", "relationshipType": "dependsOn", "to": ["debug", "ms"], "creationInfo": "_:ci"},
    {"type": "Relationship", "spdxId": "r3", "from": "debug", "relationshipType": "dependsOn", "to": ["ms"], "creationInfo": "_:ci"}
  ]
}`)

// links returns the dependency links of a document as sorted "from -> to" strings.
func links(t *testing.T, doc sbom.SBOMDocument) []string {
	t.Helper()
	var out []string
	switch d := doc.Document().(type) {
	case *cydx.BOM:
		for _, dep := range lo.FromPtr(d.Dependencies) {
			for _, ref := range lo.FromPtr(dep.Dependencies) {
				out = append(out, dep.Ref+" -> "+ref)
			}
		}
	case *spdx.Document:
		for _, rel := range d.Relationships {
			out = append(out, string(rel.RefA.ElementRefID)+" -> "+string(rel.RefB.ElementRefID))
		}
	case *parse.Document:
		for _, rel := range d.Relationships {
			for _, to := range rel.To {
				out = append(out, rel.From.GetSpdxID()+" -> "+to.GetSpdxID())
			}
		}
	default:
		t.Fatalf("unexpected document type %T", d)
	}
	slices.Sort(out)
	return out
}

func TestRemoveComponent_Links(t *testing.T) {
	formats := []struct {
		name    string
		specKey string
		parse   func(t *testing.T) sbom.SBOMDocument
	}{
		{"cyclonedx", "cdx", func(t *testing.T) sbom.SBOMDocument {
			return &cdxDoc{bom: parseCdxFromBytes(t, cdxLinks)}
		}},
		{"spdx 2.3", "spdx", func(t *testing.T) sbom.SBOMDocument {
			doc, err := spdxjson.Read(bytes.NewReader(spdxLinks))
			if err != nil {
				t.Fatalf("failed to parse SPDX 2.3: %v", err)
			}
			return &sbom.SPDXDocument{Doc: doc}
		}},
		{"spdx 3.0", "spdx3", func(t *testing.T) sbom.SBOMDocument {
			return &sbom.SPDX3Document{Doc: parseSpdx3FromBytes(t, spdx3Links)}
		}},
	}

	tests := []struct {
		remove string
		want   []string
	}{
		{"debug", []string{"app -> send", "send -> ms"}},
		{"ms", []string{"app -> debug", "app -> send", "send -> debug"}},
	}

	for _, format := range formats {
		for _, tt := range tests {
			t.Run(format.name+"/"+tt.remove, func(t *testing.T) {
				doc := format.parse(t)
				before := links(t, doc)

				params := newRmParams(t)
				params.SpecKey = format.specKey
				params.Kind = types.ComponentRemoval
				params.IsComponent = true
				params.ComponentName = tt.remove
				params.ComponentVersion = "1.0.0"

				engine := &ComponentsOperationEngine{doc: doc}

				selected, err := engine.selectComponents(*params.Ctx, params)
				if err != nil {
					t.Fatalf("selectComponents failed: %v", err)
				}
				listed, err := engine.findDependenciesForComponents(*params.Ctx, selected)
				if err != nil {
					t.Fatalf("findDependenciesForComponents failed: %v", err)
				}

				if err := engine.Execute(*params.Ctx, params); err != nil {
					t.Fatalf("Execute failed: %v", err)
				}

				if got := links(t, doc); !slices.Equal(got, tt.want) {
					t.Errorf("links after removing %s:\n got %q\nwant %q", tt.remove, got, tt.want)
				}
				// The dry run must announce exactly the links that disappear.
				if removed := len(before) - len(tt.want); len(listed) != removed {
					t.Errorf("listed %d links to remove, want %d: %q", len(listed), removed, listed)
				}
			})
		}
	}
}

// A package ID in another document is not the package with the same ID here.
func TestRemoveComponent_KeepsExternalDocumentLinks(t *testing.T) {
	doc, err := spdxjson.Read(bytes.NewReader(spdxLinks))
	if err != nil {
		t.Fatalf("failed to parse SPDX 2.3: %v", err)
	}
	doc.Relationships = []*spdx.Relationship{{
		RefA:         common.MakeDocElementID("", "app"),
		RefB:         common.MakeDocElementID("other", "debug"),
		Relationship: common.TypeRelationshipDependsOn,
	}}

	params := newRmParams(t)
	params.SpecKey = "spdx"
	params.Kind = types.ComponentRemoval
	params.ComponentName = "debug"
	params.ComponentVersion = "1.0.0"

	engine := &ComponentsOperationEngine{doc: &sbom.SPDXDocument{Doc: doc}}
	if err := engine.Execute(context.Background(), params); err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(doc.Relationships) != 1 {
		t.Fatalf("expected the link to the other document to stay, got %d relationships", len(doc.Relationships))
	}
}
