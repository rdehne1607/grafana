/*
Copyright 2026 Headlamp contributors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Adapted for Grafana from rdehne1607/headlamp feature/native-scim.
package federation

import (
	"fmt"
	"maps"
	"strings"

	"github.com/elimity-com/scim"
	se "github.com/elimity-com/scim/errors"
	"github.com/elimity-com/scim/filter"
	"github.com/elimity-com/scim/schema"
)

// Apply operations only to the uncommitted snapshot. Validate all changes before commit.
func apply(a attrs, op scim.PatchOperation, group bool) error {
	if op.Path == nil {
		values, ok := op.Value.(map[string]any)
		if !ok || op.Op == "remove" {
			return se.ScimErrorInvalidValue
		}
		for k, v := range values {
			if err := field(a, k, op.Op, v, group); err != nil {
				return err
			}
		}
		return nil
	}
	path := op.Path
	key := path.AttributePath.AttributeName
	if path.ValueExpression != nil {
		if key != "members" && key != "emails" {
			return se.ScimErrorInvalidPath
		}
		schemaType := schema.CoreUserSchema()
		if group {
			schemaType = schema.CoreGroupSchema()
		}
		matcher, err := filter.NewValidator(key+"["+fmt.Sprint(path.ValueExpression)+"]", schemaType)
		if err != nil || matcher.Validate() != nil {
			return se.ScimErrorInvalidFilter
		}
		list, _ := a[key].([]any)
		kept := []any{}
		found := false
		for _, x := range list {
			if matcher.PassesFilter(map[string]any{key: []any{x}}) != nil {
				kept = append(kept, x)
				continue
			}
			found = true
			if path.SubAttributeName() != "" {
				if group {
					return se.ScimErrorMutability
				}
				row, ok := x.(map[string]any)
				if !ok {
					return se.ScimErrorInvalidValue
				}
				if op.Op == "remove" {
					delete(row, path.SubAttributeName())
				} else {
					row[path.SubAttributeName()] = op.Value
				}
				kept = append(kept, row)
			} else if op.Op != "remove" {
				kept = append(kept, op.Value)
			}
		}
		if !found && op.Op != "remove" {
			return se.ScimErrorNoTarget
		}
		a[key] = kept
		return nil
	}
	sub := path.AttributePath.SubAttributeName()
	if path.SubAttributeName() != "" {
		sub = path.SubAttributeName()
	}
	if sub != "" {
		if key != "name" {
			return se.ScimErrorInvalidPath
		}
		fields, _ := a[key].(map[string]any)
		if fields == nil {
			fields = map[string]any{}
		}
		if op.Op == "remove" {
			delete(fields, sub)
		} else {
			fields[sub] = op.Value
		}
		a[key] = fields
		return nil
	}
	return field(a, key, op.Op, op.Value, group)
}

func field(a attrs, key, operation string, v any, group bool) error {
	switch strings.ToLower(key) {
	case "id", "groups", "password", "meta", "schemas":
		return se.ScimErrorMutability
	case "externalid":
		if operation == "remove" || v != a["externalId"] {
			return se.ScimErrorMutability
		}
		return nil
	}
	if group && key != "members" && key != "displayName" {
		return se.ScimErrorInvalidPath
	}
	switch operation {
	case "remove":
		if key == "members" && v != nil {
			remove, ok := v.([]any)
			if !ok {
				return se.ScimErrorInvalidValue
			}
			list, _ := a[key].([]any)
			left := []any{}
			for _, m := range list {
				item, _ := m.(map[string]any)
				id, _ := item["value"].(string)
				if !contains(remove, id) {
					left = append(left, m)
				}
			}
			a[key] = left
		} else {
			delete(a, key)
		}
	case "add", "replace":
		if operation == "add" {
			switch value := v.(type) {
			case []any:
				existing, _ := a[key].([]any)
				v = append(existing, value...)
			case map[string]any:
				if current, ok := a[key].(map[string]any); ok {
					maps.Copy(current, value)
					v = current
				}
			}
		}
		a[key] = v
	default:
		return se.ScimErrorInvalidSyntax
	}
	return nil
}
