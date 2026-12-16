package enricher

import (
	"strings"
	"testing"
)

func TestParsePURL(t *testing.T) {
	cases := []struct {
		raw       string
		wantType  string
		wantNS    string
		wantName  string
		wantVer   string
		wantError bool
	}{
		{"pkg:golang/github.com/gin-gonic/gin@v1.9.1", "golang", "github.com/gin-gonic", "gin", "v1.9.1", false},
		{"pkg:npm/@babel/core@7.24.0", "npm", "@babel", "core", "7.24.0", false},
		{"pkg:npm/%40babel/core@7.24.0", "npm", "@babel", "core", "7.24.0", false},
		{"pkg:pypi/Django", "pypi", "", "Django", "", false},
		{"pkg:npm/next@14.2.3?vcs=git#packages/next", "npm", "", "next", "14.2.3", false},
		{"not-a-purl", "", "", "", "", true},
		{"pkg:npm", "", "", "", "", true},
		{"pkg:npm/@1.0.0", "", "", "", "", true},
	}
	for _, tc := range cases {
		got, err := ParsePURL(tc.raw)
		if (err != nil) != tc.wantError {
			t.Fatalf("ParsePURL(%q) err=%v, wantError=%v", tc.raw, err, tc.wantError)
		}
		if tc.wantError {
			continue
		}
		if got.Type != tc.wantType || got.Namespace != tc.wantNS || got.Name != tc.wantName || got.Version != tc.wantVer {
			t.Fatalf("ParsePURL(%q) = %+v, want type=%q ns=%q name=%q ver=%q",
				tc.raw, got, tc.wantType, tc.wantNS, tc.wantName, tc.wantVer)
		}
	}
}

func TestParseInputsFormats(t *testing.T) {
	text := "# comment\n\npkg:pypi/django@4.2.11\npkg:npm/next@14.2.3\n"
	purls, err := ParseInputs(strings.NewReader(text))
	if err != nil || len(purls) != 2 {
		t.Fatalf("text ParseInputs got (%d, %v), want 2", len(purls), err)
	}

	arr := `["pkg:golang/stdlib@1.22.1","pkg:cargo/serde@1.0.200"]`
	if purls, err = ParseInputs(strings.NewReader(arr)); err != nil || len(purls) != 2 {
		t.Fatalf("array ParseInputs got (%d, %v), want 2", len(purls), err)
	}

	cdx := `{"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/react@18.2.0"},{"name":"no-purl"}]}`
	if purls, err = ParseInputs(strings.NewReader(cdx)); err != nil || len(purls) != 1 || purls[0].Name != "react" {
		t.Fatalf("cdx ParseInputs got (%+v, %v)", purls, err)
	}

	spdx := `{"spdxVersion":"SPDX-2.3","packages":[{"externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/debian/openssl@1.1.1w"}]}]}`
	if purls, err = ParseInputs(strings.NewReader(spdx)); err != nil || len(purls) != 1 || purls[0].Type != "deb" {
		t.Fatalf("spdx ParseInputs got (%+v, %v)", purls, err)
	}
}
