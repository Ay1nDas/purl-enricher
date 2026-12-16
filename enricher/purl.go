package enricher

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
)

// PURL represents the parsed components of a Package URL.
type PURL struct{ Raw, Type, Namespace, Name, Version string }

// FullName returns namespace/name when a namespace is present, otherwise name.
func (p PURL) FullName() string {
	if p.Namespace != "" {
		return p.Namespace + "/" + p.Name
	}
	return p.Name
}

// ParsePURL parses a pkg:<type>/[namespace/]<name>[@<version>][?qualifiers][#subpath] string.
func ParsePURL(raw string) (PURL, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "pkg:") {
		return PURL{}, fmt.Errorf("invalid PURL %q: missing pkg: scheme", raw)
	}
	rest := strings.SplitN(strings.SplitN(strings.TrimPrefix(s, "pkg:"), "#", 2)[0], "?", 2)[0]
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 || slash == len(rest)-1 {
		return PURL{}, fmt.Errorf("invalid PURL %q: missing type or name", raw)
	}
	eco, pathPart := strings.ToLower(rest[:slash]), strings.Trim(rest[slash+1:], "/")
	var ver string
	if at := strings.LastIndexByte(pathPart, '@'); at >= 0 {
		ver, _ = url.PathUnescape(pathPart[at+1:])
		pathPart = pathPart[:at]
	}
	if pathPart == "" {
		return PURL{}, fmt.Errorf("invalid PURL %q: empty package name", raw)
	}
	ns, name := "", pathPart
	if last := strings.LastIndexByte(pathPart, '/'); last >= 0 {
		ns, name = pathPart[:last], pathPart[last+1:]
	}
	ns, _ = url.PathUnescape(ns)
	name, _ = url.PathUnescape(name)
	return PURL{Raw: s, Type: eco, Namespace: ns, Name: name, Version: ver}, nil
}

// ParseInputs reads PURLs from plain text lines or JSON (array, CycloneDX, or SPDX).
func ParseInputs(r io.Reader) ([]PURL, error) {
	data, err := io.ReadAll(io.LimitReader(r, 4<<20))
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var rawList []string
	switch trimmed[0] {
	case '[':
		if err := json.Unmarshal(trimmed, &rawList); err != nil {
			return nil, fmt.Errorf("parse JSON PURL array: %w", err)
		}
	case '{':
		type sbomPkg struct {
			PURL         string `json:"purl"`
			ExternalRefs []struct {
				ReferenceType    string `json:"referenceType"`
				ReferenceLocator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		}
		var env struct {
			PURLs      []string  `json:"purls"`
			Components []sbomPkg `json:"components"`
			Packages   []sbomPkg `json:"packages"`
		}
		if err := json.Unmarshal(trimmed, &env); err != nil {
			return nil, fmt.Errorf("parse JSON SBOM: %w", err)
		}
		rawList = append(rawList, env.PURLs...)
		for _, pkg := range append(env.Components, env.Packages...) {
			if pkg.PURL != "" {
				rawList = append(rawList, pkg.PURL)
			}
			for _, ref := range pkg.ExternalRefs {
				if ref.ReferenceType == "purl" && ref.ReferenceLocator != "" {
					rawList = append(rawList, ref.ReferenceLocator)
				}
			}
		}
	default:
		for sc := bufio.NewScanner(bytes.NewReader(trimmed)); sc.Scan(); {
			if line := strings.TrimSpace(sc.Text()); line != "" && !strings.HasPrefix(line, "#") {
				rawList = append(rawList, line)
			}
		}
	}
	out := make([]PURL, 0, len(rawList))
	for _, raw := range rawList {
		p, err := ParsePURL(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
