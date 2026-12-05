package bay

import (
	"fmt"
)

type Request struct {
	Action  string            `json:"action"`
	Project string            `json:"project"`
	Branch  string            `json:"branch,omitempty"`
	Profile string            `json:"profile,omitempty"`
	Refs    map[string]string `json:"refs,omitempty"`
}

func (r Request) Validate() error {
	if !ValidProjectName(r.Project) {
		return fmt.Errorf("invalid bay project")
	}
	switch r.Action {
	case "ls", "gc":
		if r.Branch != "" {
			return fmt.Errorf("%s does not accept a branch", r.Action)
		}
	case "up", "down", "logs":
		if !ValidBranch(r.Branch) {
			return fmt.Errorf("invalid bay branch")
		}
	default:
		return fmt.Errorf("invalid bay action")
	}
	if r.Action == "up" {
		if r.Profile != "api" && r.Profile != "web" && r.Profile != "full" {
			return fmt.Errorf("profile must be api, web or full")
		}
	} else if r.Profile != "" || len(r.Refs) > 0 {
		return fmt.Errorf("%s does not accept build settings", r.Action)
	}
	for k, v := range r.Refs {
		if !ValidName(k) || !ValidBranch(v) {
			return fmt.Errorf("invalid repository ref binding")
		}
	}
	return nil
}
