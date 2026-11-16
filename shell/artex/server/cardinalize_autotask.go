package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Cardinalize auto-task: given a target site, derive the scope automatically and
// create a ready-to-run task pinned to it. One step from "here's the site" to "a
// scoped engagement" — the operator (or an auto-start flag) then launches it.

var domainRe = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$`)

type scopeEntry struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// classifyTarget turns a raw target (URL, domain, IP or CIDR) into a scope entry.
func classifyTarget(raw string) (scopeEntry, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return scopeEntry{}, fmt.Errorf("대상이 비어 있습니다")
	}
	// CIDR (e.g. 10.0.0.0/24) — only when it isn't a URL.
	if !strings.Contains(raw, "://") {
		if _, _, err := net.ParseCIDR(raw); err == nil {
			return scopeEntry{Kind: "cidr", Value: raw}, nil
		}
	}
	host := raw
	if strings.Contains(host, "://") {
		u, err := url.Parse(host)
		if err != nil || u.Hostname() == "" {
			return scopeEntry{}, fmt.Errorf("대상 URL을 해석할 수 없습니다")
		}
		host = u.Hostname()
	} else {
		host = strings.SplitN(host, "/", 2)[0]
		// strip a :port only for host:port (not IPv6 with multiple colons)
		if strings.Count(host, ":") == 1 {
			host = strings.SplitN(host, ":", 2)[0]
		}
	}
	host = strings.Trim(host, "[]")
	host = strings.TrimSuffix(strings.ToLower(host), ".")

	if ip := net.ParseIP(host); ip != nil {
		return scopeEntry{Kind: "ip", Value: host}, nil
	}
	if domainRe.MatchString(host) {
		// An apex domain scopes the whole registrable domain (covers subdomains);
		// a subdomain is scoped exactly, to avoid widening beyond the given host.
		if _, isApex := db.RootDomain(host); isApex {
			return scopeEntry{Kind: "root_domain", Value: host}, nil
		}
		return scopeEntry{Kind: "subdomain", Value: host}, nil
	}
	return scopeEntry{}, fmt.Errorf("대상이 유효한 URL/도메인/IP/CIDR 형식이 아닙니다: %s", raw)
}

// cardinalizeAutoTask creates a scoped task from a target in one call.
// Body: {target, goal?, name?, start?, resolve_ips?}.
func (s *Server) cardinalizeAutoTask(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Target     string `json:"target"`
		Goal       string `json:"goal"`
		Name       string `json:"name"`
		Start      bool   `json:"start"`
		ResolveIPs bool   `json:"resolve_ips"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}

	primary, err := classifyTarget(body.Target)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	// derive the scope: the primary entry, plus (optionally) resolved IPs for a domain.
	scope := []scopeEntry{primary}
	if body.ResolveIPs && (primary.Kind == "root_domain" || primary.Kind == "subdomain") {
		if ips, err := net.LookupIP(primary.Value); err == nil {
			seen := map[string]bool{}
			for _, ip := range ips {
				v := ip.String()
				if !seen[v] {
					seen[v] = true
					scope = append(scope, scopeEntry{Kind: "ip", Value: v})
				}
				if len(scope) >= 6 { // bound it
					break
				}
			}
		}
	}

	goal := strings.TrimSpace(body.Goal)
	if goal == "" {
		goal = fmt.Sprintf("%s 에 대한 인가된 보안 평가: 범위 내에서 취약점을 발견하고 증거로 입증한다.", primary.Value)
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "auto:" + primary.Value
	}
	description := fmt.Sprintf("Cardinalize 자동 작업 — 대상 %s", primary.Value)

	t, err := s.m.CreateTaskWithOptions(description, goal, db.TaskCreateOptions{Name: name})
	if err != nil {
		writeErr(w, 500, "작업 생성 실패: "+err.Error())
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)

	var added []scopeEntry
	var scopeWarnings []string
	for _, e := range scope {
		if _, err := s.m.Assets().AddAgentScope(taskID, e.Kind, e.Value, "대상에서 자동 도출한 범위", "auto"); err != nil {
			scopeWarnings = append(scopeWarnings, fmt.Sprintf("%s %s: %v", e.Kind, e.Value, err))
			continue
		}
		added = append(added, e)
	}
	if len(added) == 0 {
		scopeWarnings = append(scopeWarnings, "범위를 하나도 추가하지 못했습니다 — 수동으로 범위를 지정해 주세요")
	}

	log.Printf("[autotask] #%s 대상 %s, 범위 %d개%s", t.ID, primary.Value, len(added),
		func() string {
			if body.Start {
				return " (시작)"
			}
			return ""
		}())

	if body.Start && len(added) > 0 {
		s.launchTask(t, description+" "+goal, false)
	}

	writeJSON(w, 201, map[string]any{
		"task":           taskDTO(t, s.resolvedTaskStatus(t)),
		"scope":          added,
		"scope_warnings": scopeWarnings,
		"started":        body.Start && len(added) > 0,
	})
}
