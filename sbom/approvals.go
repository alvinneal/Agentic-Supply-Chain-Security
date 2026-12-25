package sbom

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"
)

// Approvals records what the user accepted: for each server and add-on, the
// hashes of everything it consists of.
type Approvals struct {
	Version int                  `json:"version"`
	Salt    string               `json:"salt"` // for the hashes of command lines, which can hold a password
	Items   map[string]*Approval `json:"items"`
	// Kept are the SHA-256 of agentguard's notes about versions it has copies
	// of. A signature on the approvals covers them too.
	Kept []string `json:"kept,omitempty"`
}

// Approval is one approved server or add-on.
type Approval struct {
	Name     string    `json:"name"`
	Kind     string    `json:"kind"`
	Approved time.Time `json:"approved"`
	// Parts maps "npm lodash@4.17.21" to the hashes of its files. It is ""
	// if there is no hash, so that only the version can be compared.
	Parts map[string][]string `json:"parts"`
	// Findings are the warnings and gaps the user knew about.
	Findings []string `json:"findings,omitempty"`
	// Publishers maps "npm lodash" to the repositories its versions here were
	// built from, as signed records prove. "" stands for one without a record.
	Publishers map[string][]string `json:"publishers,omitempty"`
	// Allow is what agentguard lets a server do that it starts.
	Allow *Permissions `json:"allow,omitempty"`
}

// Permissions of a server in the sandbox. Without any it can read its own
// files and the system's, write to a folder of its own, and has no network.
type Permissions struct {
	Net   bool     `json:"net,omitempty"`
	Read  []string `json:"read,omitempty"`
	Write []string `json:"write,omitempty"`
	Env   []string `json:"env,omitempty"` // names of variables it gets
}

// Status compares one server or add-on with its approval.
type Status struct {
	Key      string // of Approvals.Items
	Name     string
	Kind     string
	Agents   []string
	State    string   // approved, new or changed
	Changes  []string // since the approval
	Unsure   []string // what cannot be compared
	Findings []string // all warnings and gaps, for one that is new
	Malware  []string // IDs, if CheckVulnerabilities found it to be malware

	Allow *Permissions // recorded with the approval
	Addon *Addon       // nil for a server

	now *Approval
}

const (
	commandPart  = "command"
	wholeModel   = "all files of model "
	maxApprovals = 64 << 20
)

// NewApprovals returns an empty record.
func NewApprovals() *Approvals {
	b := make([]byte, 32)
	rand.Read(b) // never fails
	return &Approvals{Version: 1, Salt: hex.EncodeToString(b), Items: map[string]*Approval{}}
}

// ReadApprovals reads what Write wrote. Anything odd is an error: a damaged
// record must not be taken for one in which nothing is approved.
func ReadApprovals(r io.Reader) (*Approvals, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxApprovals+1))
	if err != nil {
		return nil, err
	}
	a := &Approvals{}
	if len(b) > maxApprovals || json.Unmarshal(b, a) != nil {
		return nil, errors.New("the file with the approvals is damaged")
	}
	if a.Version != 1 {
		return nil, errors.New("the file with the approvals was made by another version of this tool")
	}
	if len(a.Salt) != 64 || a.Items == nil {
		return nil, errors.New("the file with the approvals is damaged")
	}
	for _, i := range a.Items {
		if i == nil || i.Parts == nil {
			return nil, errors.New("the file with the approvals is damaged")
		}
	}
	return a, nil
}

// Keep adds a version to Kept.
// ponytail: never shortened; 65 bytes for each approval.
func (a *Approvals) Keep(sum string) {
	if !slices.Contains(a.Kept, sum) {
		a.Kept = append(a.Kept, sum)
	}
}

// Write saves the record as JSON.
func (a *Approvals) Write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", " ")
	return enc.Encode(a)
}

// Approve accepts what the given statuses describe, as it was scanned.
func (a *Approvals) Approve(l []Status, now time.Time) error {
	for _, s := range l {
		if len(s.Malware) > 0 {
			return fmt.Errorf("%s contains known malware (%s) and cannot be approved", s.Name, strings.Join(s.Malware, ", "))
		}
	}
	for _, s := range l {
		s.now.Approved = now.UTC().Truncate(time.Second)
		s.now.Allow = s.Allow
		if old := a.Items[s.Key]; old != nil { // agentguard finds them out, agentsbom has no network
			s.now.Publishers = old.Publishers
		}
		a.Items[s.Key] = s.now
	}
	return nil
}

// Compare says for every server and add-on of the report whether it is still
// what was approved.
func (a *Approvals) Compare(rep *Report) []Status {
	malware := map[string][]string{} // by Dir
	for _, v := range rep.Vulnerabilities {
		if v.Malicious {
			for _, d := range v.Packages {
				malware[d] = append(malware[d], v.ID)
			}
		}
	}
	var out []Status
	code := rep.codeNotes()
	used := map[string]bool{}
	add := func(key, name, kind string, agents []string, now *Approval, dirs []string) {
		// Two with the same name must not share one approval.
		for base, n := key, 2; used[key]; n++ {
			key = fmt.Sprintf("%s#%d", base, n)
		}
		used[key] = true
		now.Name, now.Kind = name, kind
		s := Status{Key: key, Name: name, Kind: kind, Agents: agents, State: "new", now: now}
		if a.Items[key] == nil {
			s.Findings = now.Findings
		}
		for _, d := range dirs {
			s.Malware = append(s.Malware, malware[d]...)
		}
		s.Malware = uniq(s.Malware)
		if old := a.Items[key]; old != nil {
			s.Changes, s.Allow = old.changes(now), old.Allow
			for _, k := range sortedKeys(old.Parts) {
				if strings.HasPrefix(k, wholeModel) && now.Parts[k] == nil {
					s.Unsure = append(s.Unsure, "large model files not compared; --hash-models does that")
				}
			}
			if s.State = "approved"; len(s.Changes) > 0 {
				s.State = "changed"
			}
		}
		blind := 0
		for _, h := range now.Parts {
			if slices.Contains(h, "") {
				blind++
			}
		}
		if blind > 0 {
			s.Unsure = append(s.Unsure, count(blind, "part")+" without a hash of the files: only name and version are compared")
		}
		out = append(out, s)
	}

	for _, r := range rep.Results {
		v := r.Server
		now := &Approval{Parts: map[string][]string{}}
		if v.AnyCwd {
			v.Cwd = ""
		}
		line := sha256.New()
		fmt.Fprintf(line, "%s %q %q %q %q %q", a.Salt, v.Command, v.Args, v.Cwd, v.URL, v.Dir)
		now.Parts[commandPart] = []string{hex.EncodeToString(line.Sum(nil))}
		for _, d := range r.Packages {
			now.pin(rep.Packages[d], "")
		}
		for _, d := range r.Planned {
			now.pin(rep.Planned[d], "not downloaded yet: ")
		}
		now.Findings = uniq(append(append([]string{}, r.Notes...), r.Gaps...))
		if !r.Resolved {
			now.Findings = append(now.Findings, "not resolved: "+r.Reason)
		}
		for _, d := range r.Packages {
			now.Findings = append(now.Findings, code[d]...)
		}
		for _, d := range r.Roots {
			now.Findings = append(now.Findings, rep.abilities(d)...)
		}
		now.Findings = uniq(now.Findings)
		key := v.ID
		if key == "" {
			key = v.Name
		}
		add("server:"+key, v.Name, "mcp-server", v.Agents, now, append(append([]string{}, r.Packages...), r.Planned...))
		s := &out[len(out)-1]
		switch {
		case v.URL != "":
			s.Unsure = append(s.Unsure, "a remote server: what it does can change at any time without a trace here")
		case !r.Resolved:
			s.Unsure = append(s.Unsure, "its files are not known, so only the command that starts it is compared")
		}
	}
	for _, x := range rep.Addons {
		now := &Approval{Parts: map[string][]string{}}
		for _, p := range append([]*Package{x.Package}, x.Parts...) {
			now.pin(p, "")
			now.Findings = append(now.Findings, code[p.Dir]...)
		}
		for _, r := range x.Runs {
			now.Findings = append(now.Findings, "runs on its own, "+r)
		}
		for _, n := range x.Notes {
			if strings.Contains(n, "WARNING") {
				now.Findings = append(now.Findings, n)
			}
		}
		now.Findings = uniq(now.Findings)
		add(x.Kind+":"+x.Name, x.Name, x.Kind, x.Agents, now, nil)
		out[len(out)-1].Addon = x
	}
	return out
}

func (a *Approval) pin(p *Package, prefix string) {
	hash := p.Fingerprint
	if p.Type == "model" { // hashed as a whole only if the user asks for it
		if hash != "" {
			a.Parts[wholeModel+p.Label()] = []string{hash}
		}
		hash = ""
	}
	for _, h := range [][2]string{{"image:", p.ImageID}, {"commit:", p.Commit}, {"archive:", p.Integrity}} {
		if hash == "" && h[1] != "" {
			hash = h[0] + h[1]
		}
	}
	k := prefix + p.Type + " " + p.Label()
	if !slices.Contains(a.Parts[k], hash) {
		a.Parts[k] = append(a.Parts[k], hash)
		sort.Strings(a.Parts[k])
	}
}

// SameCommand reports whether both were approved with the same command.
func (a *Approval) SameCommand(b *Approval) bool {
	return slices.Equal(a.Parts[commandPart], b.Parts[commandPart])
}

// partName splits "npm @a/b@1.0" into "npm @a/b" and "1.0".
func partName(k string) (name, version string) {
	if i := strings.LastIndex(k, "@"); i > strings.LastIndex(k, " ")+1 {
		return k[:i], k[i+1:]
	}
	return k, ""
}

func (a *Approval) changes(now *Approval) []string {
	var edited, moved, added, gone, out []string
	before, after := map[string][]string{}, map[string][]string{}
	for _, k := range sortedKeys(now.Parts) {
		old, ok := a.Parts[k]
		_, version := partName(k)
		switch {
		case !ok && strings.HasPrefix(k, wholeModel): // not hashed when it was approved
		case !ok:
			n, v := partName(k)
			after[n] = append(after[n], v)
		case slices.Equal(old, now.Parts[k]):
		case k == commandPart:
			out = append(out, "it is started with another command, options, folder or address")
		case version != "":
			edited = append(edited, "WARNING: the files changed, but not the version: "+k)
		default:
			edited = append(edited, "the contents changed: "+k)
		}
	}
	for _, k := range sortedKeys(a.Parts) {
		if now.Parts[k] == nil && !strings.HasPrefix(k, wholeModel) {
			n, v := partName(k)
			before[n] = append(before[n], v)
		}
	}
	for _, n := range sortedKeys(after) {
		if before[n] != nil {
			moved = append(moved, fmt.Sprintf("another version: %s, %s before, %s now", n, strings.Join(before[n], " and "), strings.Join(after[n], " and ")))
		} else {
			added = append(added, "added: "+n+"@"+strings.Join(after[n], " and "))
		}
	}
	for _, n := range sortedKeys(before) {
		if after[n] == nil {
			gone = append(gone, "removed: "+n+"@"+strings.Join(before[n], " and "))
		}
	}
	for _, l := range [][]string{edited, moved, added, gone} {
		for _, s := range l {
			out = append(out, strings.TrimSuffix(s, "@"))
		}
	}
	// A warning that went away needs no approval.
	for _, f := range now.Findings {
		if !slices.Contains(a.Findings, f) {
			out = append(out, "new finding: "+f)
		}
	}
	return out
}
