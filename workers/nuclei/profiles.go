package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// excludedTags mark templates that change state, guess credentials, flood,
// fuzz, call out of band or read local files. No profile runs them.
var excludedTags = []string{
	"intrusive", "dos", "fuzz", "fuzzing", "bruteforce", "brute-force",
	"default-login", "creds-stuffing", "token-spray", "oast", "oob",
	"interactsh", "time-based-sqli", "local", "txt-service", "osint",
	"fileupload", "file-upload", "upload", "headless", "authenticated", "dast",
}

// deviceTags select detect-profile templates that identify a device or the
// software it serves.
var deviceTags = map[string]bool{
	"iot": true, "router": true, "printer": true, "camera": true, "nas": true,
	"network": true, "firewall": true, "modem": true, "dvr": true, "nvr": true,
	"server": true, "webserver": true, "proxy": true, "storage": true,
	"scada": true, "ics": true, "solar": true, "energy": true, "embedded": true,
}

// fingerprinters match hundreds of products in one or two requests each.
var fingerprinters = map[string]bool{
	"tech-detect": true, "favicon-detect": true, "fingerprinthub-web-fingerprints": true,
}

// detectDirs hold detection templates; detect never reads http/cves.
var detectDirs = []string{"http/technologies", "http/exposed-panels", "http/iot"}

var (
	tagsRE     = regexp.MustCompile(`(?m)^\s*tags:\s*(.+)$`)
	severityRE = regexp.MustCompile(`(?m)^\s*severity:\s*(\w+)`)
	// A raw request's first line, or a method field, naming a writing verb.
	// Fields may open a list item ("- method: POST").
	writeRE = regexp.MustCompile(`(?m)^[\s-]*method:\s*["']?(POST|PUT|DELETE|PATCH)\b|^\s*(POST|PUT|DELETE|PATCH) /`)
	rawRE   = regexp.MustCompile(`(?m)^[\s-]*raw:\s*$`)
)

type template struct {
	path     string
	id       string
	tags     map[string]bool
	severity string
	writes   bool // sends POST, PUT, DELETE or PATCH
	raw      bool // has raw requests, whose method is free text
	oob      bool // needs an interactsh callback URL
}

func readTemplate(path string) (template, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return template{}, err
	}
	s := string(b)
	t := template{path: path, id: strings.TrimSuffix(filepath.Base(path), ".yaml"), tags: map[string]bool{}}
	if m := tagsRE.FindStringSubmatch(s); m != nil {
		for _, tag := range strings.Split(m[1], ",") {
			if tag = strings.ToLower(strings.TrimSpace(tag)); tag != "" {
				t.tags[tag] = true
			}
		}
	}
	if m := severityRE.FindStringSubmatch(s); m != nil {
		t.severity = strings.ToLower(m[1])
	}
	t.writes = writeRE.MatchString(s)
	t.raw = rawRE.MatchString(s)
	t.oob = strings.Contains(s, "{{interactsh-url}}")
	return t, nil
}

// safe reports whether any profile may run t.
func (t template) safe() bool {
	if t.oob || t.severity == "" || t.severity == "unknown" {
		return false
	}
	for _, tag := range excludedTags {
		if t.tags[tag] {
			return false
		}
	}
	return true
}

func (t template) detect() bool {
	if !t.safe() || t.writes || t.raw {
		return false
	}
	if fingerprinters[t.id] {
		return true
	}
	for tag := range t.tags {
		if deviceTags[tag] {
			return true
		}
	}
	return false
}

func (t template) kev() bool { return t.safe() && t.tags["kev"] }

// loadProfiles selects each profile's templates under root, the extracted
// nuclei-templates release, and returns sorted paths per profile.
func loadProfiles(root string) (map[string][]string, error) {
	profiles := map[string][]string{"detect": nil, "kev": nil}
	add := func(dir string, keep func(template) bool, name string) error {
		return filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yaml") {
				return err
			}
			t, err := readTemplate(p)
			if err != nil {
				return err
			}
			if keep(t) {
				profiles[name] = append(profiles[name], p)
			}
			return nil
		})
	}
	for _, dir := range detectDirs {
		if err := add(dir, template.detect, "detect"); err != nil {
			return nil, fmt.Errorf("load detect templates: %w", err)
		}
	}
	if err := add("http", template.kev, "kev"); err != nil {
		return nil, fmt.Errorf("load kev templates: %w", err)
	}
	for name, list := range profiles {
		if len(list) == 0 {
			return nil, fmt.Errorf("profile %s selects no templates under %s", name, root)
		}
		sort.Strings(list)
	}
	return profiles, nil
}
