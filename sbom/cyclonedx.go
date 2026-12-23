package sbom

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// The part of CycloneDX 1.6 this tool writes. 1.6 and not 1.7, because more
// scanners read it and nothing here needs 1.7.
type (
	cdxDoc struct {
		BOMFormat    string           `json:"bomFormat"`
		SpecVersion  string           `json:"specVersion"`
		SerialNumber string           `json:"serialNumber"`
		Version      int              `json:"version"`
		Metadata     cdxMetadata      `json:"metadata"`
		Components   []cdxComponent   `json:"components"`
		Dependencies []cdxDependency  `json:"dependencies"`
		Compositions []cdxComposition `json:"compositions"`

		Vulnerabilities []cdxVulnerability `json:"vulnerabilities,omitempty"`
	}
	cdxVulnerability struct {
		BOMRef     string        `json:"bom-ref"`
		ID         string        `json:"id"`
		Source     cdxSource     `json:"source"`
		References []cdxAlias    `json:"references,omitempty"`
		Ratings    []cdxRating   `json:"ratings"`
		Detail     string        `json:"description,omitempty"`
		Advice     string        `json:"recommendation,omitempty"`
		Affects    []cdxAffects  `json:"affects"`
		Properties []cdxProperty `json:"properties,omitempty"`
	}
	cdxSource struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	}
	cdxAlias struct {
		ID     string    `json:"id"`
		Source cdxSource `json:"source"`
	}
	cdxRating struct {
		Severity string  `json:"severity"`
		Score    float64 `json:"score,omitempty"`
		Method   string  `json:"method,omitempty"`
	}
	cdxAffects struct {
		Ref string `json:"ref"`
	}
	cdxMetadata struct {
		Timestamp string       `json:"timestamp"`
		Tools     cdxTools     `json:"tools"`
		Component cdxComponent `json:"component"`

		Properties []cdxProperty `json:"properties,omitempty"`
	}
	cdxTools struct {
		Components []cdxComponent `json:"components"`
	}
	cdxComponent struct {
		Type         string        `json:"type"`
		BOMRef       string        `json:"bom-ref,omitempty"`
		Name         string        `json:"name"`
		Version      string        `json:"version,omitempty"`
		Hashes       []cdxHash     `json:"hashes,omitempty"`
		PURL         string        `json:"purl,omitempty"`
		ExternalRefs []cdxExternal `json:"externalReferences,omitempty"`
		Properties   []cdxProperty `json:"properties,omitempty"`
	}
	cdxHash struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	}
	cdxExternal struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	}
	cdxProperty struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	cdxDependency struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn,omitempty"`
	}
	cdxComposition struct {
		Aggregate  string   `json:"aggregate"`
		Assemblies []string `json:"assemblies"`
	}
)

const prop = "agentsbom:"

var repoRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

var hubRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?$`)

// WriteCycloneDX writes the report as a CycloneDX JSON document. Servers are
// components of type application, as are plugins and extensions; packages are
// of type library and skills of type data. A server or add-on whose
// package list has gaps is marked incomplete, one that could not be resolved
// unknown. home is shortened to "~" in paths.
func (rep *Report) WriteCycloneDX(w io.Writer, now time.Time, home string) error {
	var id [16]byte
	rand.Read(id[:])
	id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80
	const root = "mcp-servers"
	doc := cdxDoc{
		BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1,
		SerialNumber: fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]),
		Metadata: cdxMetadata{
			Timestamp: now.UTC().Format(time.RFC3339),
			Tools:     cdxTools{[]cdxComponent{{Type: "application", Name: "agentsbom"}}},
			Component: cdxComponent{Type: "application", BOMRef: root, Name: "MCP servers and add-ons of AI agents"},
		},
		Components: []cdxComponent{},
	}
	short := func(p string) string {
		return shorten(p, home)
	}

	// The same package in several folders is one component. If the files
	// differ, so does the fingerprint, and it stays two.
	comps := map[string]*cdxComponent{}
	deps := map[string]map[string]bool{root: {}}
	link := func(from, to string) {
		if deps[from] == nil {
			deps[from] = map[string]bool{}
		}
		if to != "" {
			deps[from][to] = true
		}
	}
	code := map[string][]cdxProperty{}
	for _, f := range rep.Code {
		k := "code-look"
		if f.Strong {
			k = "code-warning"
		}
		code[f.Dir] = append(code[f.Dir], cdxProperty{prop + k, fmt.Sprintf("%s (%s:%d)", f.What, printable(f.File), f.Line)})
	}
	done := map[string]bool{}
	var servers []cdxComponent
	planners := map[string][]string{} // the servers that would download a package
	refs := map[string]string{}       // of the servers add-ons bring
	aggregates, aggregated := map[string][]string{}, map[string]bool{}
	for i, r := range rep.Results {
		ref := "server:" + r.Server.ID
		if r.Server.ID == "" || done[ref] {
			ref = fmt.Sprintf("server:%s#%d", r.Server.ID, i)
		}
		done[ref] = true
		c := cdxComponent{Type: "application", BOMRef: ref, Name: r.Server.Name}
		add := func(k string, vs ...string) {
			for _, v := range vs {
				c.Properties = append(c.Properties, cdxProperty{prop + k, v})
			}
		}
		add("kind", "mcp-server")
		add("agent", r.Server.Agents...)
		if r.Server.Addon != "" {
			add("addon", r.Server.Addon)
		}
		if r.Server.Off {
			add("turned-off", "true")
		}
		state := "complete"
		switch {
		case !r.Resolved:
			state = "unknown"
			add("unresolved", r.Reason)
		case len(r.Gaps) > 0:
			state = "incomplete"
		}
		add("gap", r.Gaps...)
		add("note", r.Notes...)
		for _, d := range r.Planned {
			if p := rep.Planned[d]; p.Name != "" {
				add("would-download", p.Type+" "+p.Label())
			}
			planners[d] = append(planners[d], ref)
		}
		aggregates[state] = append(aggregates[state], ref)
		servers = append(servers, c)
		link(root, ref)
		link(ref, "")
		if r.Server.Addon != "" {
			refs[r.Server.ID] = ref
		}
		for _, d := range r.Roots {
			link(ref, rep.Packages[d].ref())
		}
		for _, d := range r.Packages {
			p := rep.Packages[d]
			if done[d] {
				continue
			}
			done[d] = true
			link(p.ref(), "")
			for _, x := range p.Deps {
				link(p.ref(), rep.Packages[x].ref())
			}
			if comps[p.ref()] == nil {
				c := p.component()
				comps[p.ref()] = &c
			}
			c := comps[p.ref()]
			c.Properties = append(c.Properties, cdxProperty{prop + "path", short(d)})
			c.Properties = append(c.Properties, code[d]...)
		}
	}
	for _, a := range rep.Addons {
		for _, p := range append([]*Package{a.Package}, a.Parts...) {
			ref := p.ref()
			link(ref, "")
			if comps[ref] == nil {
				c := p.component()
				c.Properties = append([]cdxProperty{{prop + "kind", p.Type}}, c.Properties...)
				comps[ref] = &c
			}
			if !done[p.Dir] {
				done[p.Dir] = true
				comps[ref].Properties = append(comps[ref].Properties, cdxProperty{prop + "path", short(p.Dir)})
				comps[ref].Properties = append(comps[ref].Properties, code[p.Dir]...)
			}
		}
		ref := a.Package.ref()
		link(root, ref)
		for _, p := range a.Parts {
			link(ref, p.ref())
		}
		for _, v := range a.Servers {
			link(ref, refs[v.ID])
		}
		c := comps[ref]
		add := func(k string, vs ...string) {
			for _, v := range vs {
				c.Properties = append(c.Properties, cdxProperty{prop + k, v})
			}
		}
		add("agent", a.Agents...)
		if a.Off {
			add("turned-off", "true")
		}
		add("runs", a.Runs...)
		add("gap", a.Gaps...)
		add("note", a.Notes...)
		if !aggregated[ref] {
			aggregated[ref] = true
			state := "complete"
			if len(a.Gaps) > 0 {
				state = "incomplete"
			}
			aggregates[state] = append(aggregates[state], ref)
		}
	}
	doc.Components = append(doc.Components, servers...)
	for _, k := range sortedKeys(comps) {
		doc.Components = append(doc.Components, *comps[k])
	}
	for _, k := range sortedKeys(deps) {
		doc.Dependencies = append(doc.Dependencies, cdxDependency{k, keys(deps[k])})
	}
	for _, k := range sortedKeys(aggregates) {
		doc.Compositions = append(doc.Compositions, cdxComposition{k, aggregates[k]})
	}
	osv := func(id string) cdxSource { return cdxSource{"OSV", "https://osv.dev/vulnerability/" + id} }
	for i, v := range rep.Vulnerabilities {
		c := cdxVulnerability{BOMRef: fmt.Sprintf("vulnerability:%s#%d", v.ID, i), ID: v.ID, Source: osv(v.ID), Detail: v.Summary, Ratings: []cdxRating{{Severity: v.Severity}}}
		if v.Score > 0 {
			c.Ratings[0].Score, c.Ratings[0].Method = v.Score, "CVSSv31"
		}
		for _, a := range v.Aliases {
			c.References = append(c.References, cdxAlias{a, osv(a)})
		}
		if v.Malicious {
			c.Advice = "Remove the package: it is malware. Replace the secrets it could read."
			c.Properties = []cdxProperty{{prop + "malicious", "true"}}
			if v.Planned {
				c.Advice = "Remove the server before it starts: the package it would download is malware."
			}
		} else if v.Possible {
			c.Advice = "Before it starts, pin a version that this entry does not list: some versions were malware."
			c.Properties = []cdxProperty{{prop + "possibly-malicious", "true"}}
		} else if v.Fixed != "" {
			c.Advice = "Update to " + v.Fixed + " or later."
		}
		refs := map[string]bool{}
		for _, d := range v.Packages {
			if p := rep.Packages[d]; p != nil {
				refs[p.ref()] = true
			}
			for _, r := range planners[d] { // not a component: it is not here
				refs[r] = true
			}
		}
		for _, r := range keys(refs) {
			c.Affects = append(c.Affects, cdxAffects{r})
		}
		doc.Vulnerabilities = append(doc.Vulnerabilities, c)
	}
	if c := rep.Checked; c != nil {
		doc.Metadata.Properties = append(doc.Metadata.Properties, cdxProperty{prop + "vulnerability-data-from", c.Newest.UTC().Format(time.RFC3339)})
		for _, g := range c.Gaps {
			doc.Metadata.Properties = append(doc.Metadata.Properties, cdxProperty{prop + "vulnerability-gap", g})
		}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ref identifies a component by what it is, so it is the same on every scan.
func (p *Package) ref() string {
	where := ""
	if p.Fingerprint == "" {
		where = p.Dir + p.ImageID
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%q %q %q %t %t %q %q %q %q", p.Type, p.Name, p.Version, p.Local, p.Undeclared, p.Integrity, p.Resolved+p.Commit, p.Fingerprint, where))
	return p.Label() + "#" + hex.EncodeToString(sum[:8])
}

func (p *Package) component() cdxComponent {
	c := cdxComponent{Type: "library", BOMRef: p.ref(), Name: p.Name, Version: p.Version, PURL: p.PURL()}
	switch p.Type {
	case "oci":
		c.Type = "container"
	case "plugin", "extension":
		c.Type = "application"
	case "model":
		c.Type = "machine-learning-model"
	case "skill", "instructions", "command", "subagent", "settings", "script":
		c.Type = "data"
	}
	add := func(k, v string) { c.Properties = append(c.Properties, cdxProperty{prop + k, v}) }
	if alg, v, ok := strings.Cut(p.Integrity, "-"); ok {
		b, _ := base64.StdEncoding.DecodeString(v)
		c.Hashes = []cdxHash{{"SHA-" + strings.TrimPrefix(alg, "sha"), hex.EncodeToString(b)}}
	}
	if p.Resolved != "" {
		kind := "distribution"
		if p.Commit != "" || p.Type == "plugin" || p.Type == "extension" {
			kind = "vcs" // where a plugin or extension comes from
		}
		c.ExternalRefs = []cdxExternal{{kind, p.Resolved}}
	}
	if p.Fingerprint != "" {
		add("installed-files-sha256", p.Fingerprint)
	}
	if p.Commit != "" {
		add("commit", p.Commit)
	}
	if p.Local {
		add("local", "true")
	}
	if p.Undeclared {
		add("undeclared", "true")
	}
	for _, s := range p.InstallScripts {
		add("install-script", s)
	}
	for _, s := range p.StartupFiles {
		add("startup-file", s)
	}
	if p.ImageID != "" {
		add("image-id", "sha256:"+p.ImageID)
	}
	for _, g := range p.Gaps {
		add("gap", g)
	}
	return c
}

// PURL is the package URL vulnerability databases look packages up by. It is
// empty for local code, which is not the package of that name on npm.
func (p *Package) PURL() string {
	if p.Type == "oci" {
		return ociPURL(p)
	}
	if p.Local || p.Version == "" {
		return ""
	}
	name := strings.Replace(p.Name, "@", "%40", 1)
	version := strings.ReplaceAll(url.PathEscape(p.Version), "+", "%2B")
	switch p.Type {
	case "extension", "skill", "instructions", "command", "subagent", "settings", "script":
		return ""
	case "model":
		if p.Commit == "" || !hubRE.MatchString(p.Name) {
			return ""
		}
		return "pkg:huggingface/" + p.Name + "@" + p.Commit
	case "plugin":
		repo, ok := strings.CutPrefix(p.Resolved, "https://github.com/")
		if !ok || p.Commit == "" || !repoRE.MatchString(repo) {
			return ""
		}
		s := "pkg:github/" + strings.ToLower(repo) + "@" + p.Commit
		if p.subpath != "" {
			s += "#" + (&url.URL{Path: p.subpath}).EscapedPath()
		}
		return s
	case "deb", "apk":
		if p.distro == "" {
			return ""
		}
		return "pkg:" + p.Type + "/" + url.PathEscape(p.distro) + "/" + url.PathEscape(p.Name) + "@" + version + "?" + p.qualifiers
	case "pypi":
		if !pyNameRE.MatchString(p.Name) {
			return ""
		}
	default:
		if !packageNameRE.MatchString(p.Name) {
			return ""
		}
	}
	s := "pkg:" + p.Type + "/" + name + "@" + version
	if u, err := url.Parse(p.Resolved); err == nil && p.Resolved != "" && u.Host != "registry.npmjs.org" && u.Host != "registry.yarnpkg.com" {
		kind := "download_url"
		if strings.HasPrefix(u.Scheme, "git") || u.Scheme == "ssh" || path.Ext(u.Path) == ".git" {
			kind = "vcs_url"
		}
		s += "?" + kind + "=" + url.QueryEscape(p.Resolved)
	}
	return s
}
