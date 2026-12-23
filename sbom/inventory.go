package sbom

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
)

// ReadInventory reads the MCP servers from a Thrianta inventory
// ("thrianta inventory export").
func ReadInventory(r io.Reader) ([]Server, error) {
	var inv struct {
		SchemaVersion string `json:"schema_version"`
		Entities      []struct {
			ID, Kind, Name string
			Attributes     struct {
				Command, Cwd, URL string
				Args              []string
				ProjectPath       string `json:"project_path"`
			}
		}
		Edges []struct{ From, To string }
	}
	if err := json.NewDecoder(io.LimitReader(r, 256<<20)).Decode(&inv); err != nil {
		return nil, fmt.Errorf("not a Thrianta inventory: %w", err)
	}
	if inv.SchemaVersion != "1" {
		return nil, errors.New("not a Thrianta inventory, or a version this tool does not know")
	}
	agent := map[string]string{}
	for _, e := range inv.Entities {
		if e.Kind == "agent" || e.Kind == "extension" {
			agent[e.ID] = e.Name
		}
	}
	users := map[string][]string{}
	for _, e := range inv.Edges {
		if n := agent[e.From]; n != "" {
			users[e.To] = append(users[e.To], n)
		}
	}
	var out []Server
	for _, e := range inv.Entities {
		if e.Kind != "mcp_server" {
			continue
		}
		a := e.Attributes
		v := Server{ID: e.ID, Name: e.Name, Agents: uniq(users[e.ID]), Command: a.Command, Args: a.Args, Cwd: a.Cwd, URL: a.URL}
		if v.Cwd == "" {
			v.Cwd = a.ProjectPath // agents start project servers there
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
