package federation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"time"
)

const (
	messagePrefix     = "urn:ietf:params:scim:api:messages:2.0:"
	maxBulkOperations = 100
	maxSCIMBytes      = 512 << 10
)

type bulkOperation struct {
	Method  string         `json:"method"`
	BulkID  string         `json:"bulkId"`
	Path    string         `json:"path"`
	Version string         `json:"version"`
	Data    map[string]any `json:"data"`
}
type bulkRequest struct {
	Schemas      []string        `json:"schemas"`
	FailOnErrors int             `json:"failOnErrors"`
	Operations   []bulkOperation `json:"Operations"`
}
type bulkResult struct {
	Method   string     `json:"method"`
	BulkID   string     `json:"bulkId,omitempty"`
	Location string     `json:"location,omitempty"`
	Status   string     `json:"status"`
	Response *bulkError `json:"response,omitempty"`
}
type bulkError struct {
	Schemas []string `json:"schemas"`
	Status  string   `json:"status"`
	Detail  string   `json:"detail"`
	Type    string   `json:"scimType,omitempty"`
}

func scimFailure(code int, detail string) *bulkError {
	return &bulkError{Schemas: []string{messagePrefix + "Error"}, Status: strconv.Itoa(code), Detail: detail}
}

func advertiseBulk(w http.ResponseWriter, r *http.Request, route http.Handler, limit int) {
	capture := httptest.NewRecorder()
	route.ServeHTTP(capture, r)
	var config map[string]any
	if capture.Code != 200 || json.Unmarshal(capture.Body.Bytes(), &config) != nil || config == nil {
		w.WriteHeader(500)
		_ = json.NewEncoder(w).Encode(scimFailure(500, "Cannot load SCIM capabilities"))
		return
	}
	config["bulk"] = map[string]any{"supported": limit > 0, "maxOperations": limit, "maxPayloadSize": maxSCIMBytes}
	_ = json.NewEncoder(w).Encode(config)
}

// A batch belongs to exactly one authenticated target. Dispatch only to that
// target's in-process SCIM handler. No operation controls an outbound URL.
type batch struct {
	bulkRequest
	base     string
	handler  http.Handler
	request  *http.Request
	creates  map[string]int
	results  []bulkResult
	failures int
}

func serveBulk(w http.ResponseWriter, r *http.Request, base string, handler http.Handler, limit int) {
	reject := func(code int, detail string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(scimFailure(code, detail))
	}
	if limit == 0 {
		reject(501, "Bulk provisioning is disabled")
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		reject(405, "Use POST for Bulk")
		return
	}
	raw, err := io.ReadAll(r.Body)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		reject(413, fmt.Sprintf("Maximum bulk payload size is %d bytes", maxSCIMBytes))
		return
	}
	// Reserve time for the response if a large batch encounters slow storage.
	deadline := time.Now().Add(90 * time.Second)
	_ = http.NewResponseController(w).SetWriteDeadline(deadline.Add(5 * time.Second))
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	b := batch{base: base, request: r.WithContext(ctx), handler: handler, creates: map[string]int{}}
	if err != nil || json.Unmarshal(raw, &b.bulkRequest) != nil || len(b.Schemas) != 1 || b.Schemas[0] != messagePrefix+"BulkRequest" || len(b.Operations) == 0 || b.FailOnErrors < 0 {
		reject(400, "Expected a SCIM BulkRequest with operations and a nonnegative error limit")
		return
	}
	if len(b.Operations) > limit {
		reject(413, fmt.Sprintf("Maximum operation count is %d", limit))
		return
	}
	for i, op := range b.Operations {
		if op.Method == "POST" {
			if _, ok := b.creates[op.BulkID]; ok || !validName(op.BulkID) {
				reject(400, "Every POST requires a unique bulkId")
				return
			}
			b.creates[op.BulkID] = i
		} else if op.BulkID != "" {
			reject(400, "Only POST can declare a bulkId")
			return
		}
	}
	b.results = make([]bulkResult, len(b.Operations))
	for i := range b.Operations {
		if b.stopped() {
			break
		}
		b.run(i)
	}
	// A forward reference may have required a later user creation first.
	// Return only attempted operations, in the original client order.
	results := make([]bulkResult, 0, len(b.results))
	for i, res := range b.results {
		if res.Status == "" && ctx.Err() != nil {
			op := b.Operations[i]
			res = bulkResult{Method: op.Method, BulkID: op.BulkID, Status: "503", Response: scimFailure(503, "Batch deadline reached")}
		}
		if res.Status != "" {
			results = append(results, res)
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"schemas": []string{messagePrefix + "BulkResponse"}, "Operations": results})
}
func (b *batch) stopped() bool {
	return b.request.Context().Err() != nil || (b.FailOnErrors > 0 && b.failures >= b.FailOnErrors)
}

func (b *batch) resolve(value, collection string) (string, bool) {
	alias, ref := strings.CutPrefix(value, "bulkId:")
	if !ref {
		return value, validID(value)
	}
	i, found := b.creates[alias]
	if !found || b.Operations[i].Path != collection || b.stopped() {
		return "", false
	}
	// This directory supports only direct user members. Dependencies are
	// creates of Users or the pinned Group, never nested group membership.
	b.run(i)
	result := b.results[i]
	if result.Status != "201" {
		return "", false
	}
	id := strings.TrimPrefix(result.Location, b.base+collection+"/")
	return id, validID(id)
}

func (b *batch) members(value any) bool {
	list, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range list {
		member, _ := item.(map[string]any)
		raw, _ := member["value"].(string)
		id, ok := b.resolve(raw, "/Users")
		if !ok {
			return false
		}
		member["value"] = id
	}
	return true
}
func (b *batch) groupReferences(data map[string]any, patch bool) bool {
	if !patch {
		members, ok := data["members"]
		return !ok || b.members(members)
	}
	// Resolve only membership fields, never free text such as displayName.
	for key, raw := range data {
		if !strings.EqualFold(key, "operations") {
			continue
		}
		ops, _ := raw.([]any)
		for _, item := range ops {
			op, _ := item.(map[string]any)
			path, _ := op["path"].(string)
			switch {
			case path == "":
				obj, _ := op["value"].(map[string]any)
				if !b.groupReferences(obj, false) {
					return false
				}
			case strings.EqualFold(path, "members"):
				if v := op["value"]; v != nil && !b.members(v) {
					return false
				}
			case strings.HasPrefix(path, `members[value eq "bulkId:`) && strings.HasSuffix(path, `"]`):
				ref := strings.TrimSuffix(strings.TrimPrefix(path, `members[value eq "`), `"]`)
				id, ok := b.resolve(ref, "/Users")
				if !ok {
					return false
				}
				op["path"] = `members[value eq "` + id + `"]`
			}
		}
	}
	return true
}

func (b *batch) run(i int) {
	if b.results[i].Status != "" || b.stopped() {
		return
	}
	op := b.Operations[i]
	res := bulkResult{Method: op.Method, BulkID: op.BulkID}
	fail := func(status int, detail string) {
		res.Response = scimFailure(status, detail)
		res.Status = res.Response.Status
		b.results[i] = res
		b.failures++
	}
	collection, id, hasID := strings.Cut(strings.TrimPrefix(op.Path, "/"), "/")
	if !strings.HasPrefix(op.Path, "/") || (collection != "Users" && collection != "Groups") || (op.Method == "POST") == hasID {
		fail(400, "Invalid SCIM resource path")
		return
	}
	path := "/" + collection
	if op.Method != "POST" && op.Method != "PUT" && op.Method != "PATCH" && op.Method != "DELETE" {
		fail(400, "Invalid bulk method")
		return
	}

	if (op.Method == "DELETE") != (op.Data == nil) {
		fail(400, "Invalid operation data")
		return
	}
	if hasID {
		resolved, ok := b.resolve(id, path)
		if b.stopped() {
			return
		}
		if !ok {
			fail(400, "Invalid or unresolved resource identifier")
			return
		}
		path += "/" + resolved
		res.Location = b.base + path
	}
	if op.Version != "" {
		fail(412, "Resource versions are not supported")
		return
	}
	if collection == "Groups" && !b.groupReferences(op.Data, op.Method == "PATCH") {
		if !b.stopped() {
			fail(400, "Group members must reference provisioned users")
		}
		return
	}
	payload, err := json.Marshal(op.Data)
	if err != nil {
		fail(400, "Invalid resource data")
		return
	}
	req, err := http.NewRequestWithContext(b.request.Context(), op.Method, path, bytes.NewReader(payload))
	if err != nil {
		fail(400, "Invalid resource request")
		return
	}
	req.Header.Set("Content-Type", "application/scim+json")
	out := httptest.NewRecorder()
	b.handler.ServeHTTP(out, req)
	if out.Code < 200 || out.Code >= 300 {
		fail(out.Code, http.StatusText(out.Code))
		if out.Code < 500 {
			var problem bulkError
			if json.Unmarshal(out.Body.Bytes(), &problem) == nil {
				res.Response.Type = problem.Type
				if problem.Detail != "" && len(problem.Detail) <= 512 {
					res.Response.Detail = problem.Detail
				}
			}
		}
		return
	}
	if op.Method == "POST" {
		res.Location = out.Header().Get("Location")
	}
	res.Status = strconv.Itoa(out.Code)
	b.results[i] = res
}
