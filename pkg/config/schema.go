package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
	"golang.org/x/text/language"
	"golang.org/x/text/message"

	plat5schema "github.com/plat5dev/plat5/schema"
)

const (
	schemaBase = "https://plat5.com/schema/"
	maxErrors  = 50
)

var (
	schemaOnce       sync.Once
	configSch        *jsonschema.Schema
	fileSch          *jsonschema.Schema
	cpAuthSch        *jsonschema.Schema
	idpAuthSch       *jsonschema.Schema
	schemaCompileErr error
	bundleOnce       sync.Once
	cachedBundleJSON []byte
	cachedBundleErr  error
)

func compileSchemas() error {
	schemaOnce.Do(func() {
		c := jsonschema.NewCompiler()
		entries, err := plat5schema.FS.ReadDir(".")
		if err != nil {
			schemaCompileErr = err
			return
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			data, err := plat5schema.FS.ReadFile(e.Name())
			if err != nil {
				schemaCompileErr = err
				return
			}
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
			if err != nil {
				schemaCompileErr = fmt.Errorf("schema/%s: %w", e.Name(), err)
				return
			}
			if err := c.AddResource(schemaBase+e.Name(), doc); err != nil {
				schemaCompileErr = fmt.Errorf("schema/%s: %w", e.Name(), err)
				return
			}
		}
		configSch, schemaCompileErr = c.Compile(schemaBase + "config.json")
		if schemaCompileErr != nil {
			return
		}
		fileSch, schemaCompileErr = c.Compile(schemaBase + "plat5-file.json")
		if schemaCompileErr != nil {
			return
		}
		cpAuthSch, schemaCompileErr = c.Compile(schemaBase + "control_plane_auth.json")
		if schemaCompileErr != nil {
			return
		}
		idpAuthSch, schemaCompileErr = c.Compile(schemaBase + "idp_auth.json")
	})
	return schemaCompileErr
}

// SchemaFiles returns every embedded schema file's raw JSON bytes keyed by filename.
func SchemaFiles() (map[string][]byte, error) {
	entries, err := plat5schema.FS.ReadDir(".")
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := plat5schema.FS.ReadFile(e.Name())
		if err != nil {
			return nil, err
		}
		out[e.Name()] = data
	}
	return out, nil
}

// SchemaBundle returns a fresh copy of every schema file parsed as JSON with
// repo-relative Markdown links stripped from description fields, ready for `GET /schema`.
func SchemaBundle() (map[string]any, error) {
	bundleOnce.Do(func() {
		files, err := SchemaFiles()
		if err != nil {
			cachedBundleErr = err
			return
		}
		out := make(map[string]any, len(files))
		for name, raw := range files {
			var doc any
			if err := json.Unmarshal(raw, &doc); err != nil {
				cachedBundleErr = fmt.Errorf("schema/%s: %w", name, err)
				return
			}
			sanitizeSchemaDescriptions(doc)
			out[name] = doc
		}
		cachedBundleJSON, cachedBundleErr = json.Marshal(out)
	})
	if cachedBundleErr != nil {
		return nil, cachedBundleErr
	}
	var copyMap map[string]any
	if err := json.Unmarshal(cachedBundleJSON, &copyMap); err != nil {
		return nil, err
	}
	return copyMap, nil
}

func sanitizeSchemaDescriptions(v any) {
	switch t := v.(type) {
	case map[string]any:
		if desc, ok := t["description"].(string); ok {
			t["description"] = stripRelativeMDLinks(desc)
		}
		for _, child := range t {
			sanitizeSchemaDescriptions(child)
		}
	case []any:
		for _, item := range t {
			sanitizeSchemaDescriptions(item)
		}
	}
}

func stripRelativeMDLinks(text string) string {
	var out strings.Builder
	out.Grow(len(text))
	rest := text
	for {
		open := strings.IndexByte(rest, '[')
		if open < 0 {
			out.WriteString(rest)
			return out.String()
		}
		out.WriteString(rest[:open])
		afterOpen := rest[open+1:]
		closeBracket := strings.Index(afterOpen, "](")
		if closeBracket < 0 {
			out.WriteByte('[')
			rest = afterOpen
			continue
		}
		label := afterOpen[:closeBracket]
		afterParen := afterOpen[closeBracket+2:]
		closeParen := strings.IndexByte(afterParen, ')')
		if closeParen < 0 {
			out.WriteByte('[')
			rest = afterOpen
			continue
		}
		target := afterParen[:closeParen]
		if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
			out.WriteByte('[')
			out.WriteString(label)
			out.WriteString("](")
			out.WriteString(target)
			out.WriteByte(')')
		} else {
			out.WriteString(label)
		}
		rest = afterParen[closeParen+1:]
	}
}

// ValidateConfigSchema checks a JSON-shaped flat config against `config.json`.
func ValidateConfigSchema(instance any) ([]FieldError, error) {
	if err := compileSchemas(); err != nil {
		return nil, err
	}
	return validateAgainst(configSch, instance)
}

// ValidateFileSchema checks an on-disk `plat5.yml` document against `plat5-file.json`.
func ValidateFileSchema(instance any) ([]FieldError, error) {
	if err := compileSchemas(); err != nil {
		return nil, err
	}
	return validateAgainst(fileSch, instance)
}

// ValidateControlPlaneAuthSchema checks an `AUTH_CONFIG_FILE` document against `control_plane_auth.json`.
func ValidateControlPlaneAuthSchema(instance any) ([]FieldError, error) {
	if err := compileSchemas(); err != nil {
		return nil, err
	}
	return validateAgainst(cpAuthSch, instance)
}

// ValidateIDPAuthSchema checks an `IDP_CONFIG_FILE` document against `idp_auth.json`.
func ValidateIDPAuthSchema(instance any) ([]FieldError, error) {
	if err := compileSchemas(); err != nil {
		return nil, err
	}
	return validateAgainst(idpAuthSch, instance)
}

func hasDeeperCause(e *jsonschema.ValidationError, baseDepth int) bool {
	if len(e.InstanceLocation) > baseDepth {
		return true
	}
	for _, c := range e.Causes {
		if hasDeeperCause(c, baseDepth) {
			return true
		}
	}
	return false
}

func validateAgainst(sch *jsonschema.Schema, instance any) ([]FieldError, error) {
	err := sch.Validate(instance)
	if err == nil {
		return nil, nil
	}
	ve, ok := err.(*jsonschema.ValidationError)
	if !ok {
		return nil, err
	}
	p := message.NewPrinter(language.English)
	seen := map[string]bool{}
	var out []FieldError
	add := func(fe FieldError) {
		key := fe.Path + "\x00" + fe.Message
		if !seen[key] {
			seen[key] = true
			out = append(out, fe)
		}
	}
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if isUnionKind(e.ErrorKind) && len(e.Causes) > 0 {
			depth := len(e.InstanceLocation)
			var deeper []*jsonschema.ValidationError
			for _, c := range e.Causes {
				if hasDeeperCause(c, depth) {
					deeper = append(deeper, c)
				}
			}
			if len(deeper) > 0 {
				for _, c := range deeper {
					walk(c)
				}
				return
			}
			// Every union branch failed at the same path; emit one clean hint instead of noisy leaves.
			if hint := unionHintFor(e.SchemaURL); hint != "" {
				add(FieldError{
					Path:    FieldPath(instance, e.InstanceLocation),
					Message: hint,
				})
				return
			}
			add(FieldError{
				Path:    FieldPath(instance, e.InstanceLocation),
				Message: e.ErrorKind.LocalizedString(p),
			})
			return
		}
		if len(e.Causes) > 0 {
			for _, c := range e.Causes {
				walk(c)
			}
			return
		}
		add(FieldError{
			Path:    FieldPath(instance, e.InstanceLocation),
			Message: formatSchemaError(e, p),
		})
	}
	walk(ve)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Message < out[j].Message
	})
	if len(out) > maxErrors {
		out = out[:maxErrors]
	}
	return out, nil
}

func isUnionKind(k jsonschema.ErrorKind) bool {
	switch k.(type) {
	case *kind.OneOf, *kind.AnyOf:
		return true
	default:
		return false
	}
}

var unionHints = map[string]string{
	"services.json#/$defs/builtin_service":                               "must be a boolean or a built-in service object",
	"services.json#/$defs/route/properties/methods":                      "must be a non-empty list of HTTP methods or a map of method -> config",
	"services.json#/$defs/permissions":                                   "must be a permission string, a non-empty list of permissions, or \"any_member\"",
	"services.json#/$defs/rate_limit":                                    "must be a policy name, a non-empty list of policy names, or false",
	"settings.json#/$defs/defaults/properties/rate_limit":                "must be a policy name or a non-empty list of policy names",
	"roles.json#/$defs/role/properties/permissions":                      "must be [\"*\"] or a list of up to 64 unique permissions",
	"plat5-file.json#/properties/services":                               "must be a list of service YAML file paths or a map of services",
	"services.json#/$defs/route/properties/methods/additionalProperties": "must be null or a method override object",
}

func unionHintFor(schemaURL string) string {
	for suffix, hint := range unionHints {
		if strings.HasSuffix(schemaURL, suffix) {
			return hint
		}
	}
	return ""
}

var patternHints = map[string]string{
	"services.json#/$defs/service/properties/url":                                 "must be http://host[:port] or https://host[:port] (no path, query, or credentials; port 1–65535)",
	"services.json#/$defs/service_name":                                           "must start with a lowercase letter and use only lowercase letters, digits, and - (max 64 chars)",
	"services.json#/$defs/scope_name":                                             "must start with a lowercase letter and use only lowercase letters, digits, and _ (max 32 chars)",
	"services.json#/$defs/path":                                                   "must start with / and contain only visible ASCII characters",
	"services.json#/$defs/upstream":                                               "must be an absolute path starting with / (no ? or #)",
	"services.json#/$defs/route_selector":                                         "must be \"<METHOD> /path\" (e.g. \"POST /orgs\")",
	"kinds.json#/$defs/kind_name":                                                 "must start with a lowercase letter and use only lowercase letters, digits, and _ (max 32 chars)",
	"kinds.json#/$defs/kind/properties/path":                                      "must be a canonical path like /orgs/{organization}",
	"roles.json#/$defs/role_slug":                                                 "must start with a lowercase letter and use only lowercase letters, digits, :, ., _, and - (max 64 chars)",
	"roles.json#/$defs/permission":                                                "must be 1–64 characters of [a-z0-9:._-]",
	"rate_limits.json#/$defs/policy_name":                                         "must be 1–64 characters of [a-z0-9:._-]",
	"authorizer.json#/$defs/authorizer/properties/roles_property":                 "must be dot-separated property segments of [A-Za-z_][A-Za-z0-9_-]* (e.g. roles or cerbos.roles)",
	"authorizer.json#/$defs/resource/properties/type":                             "must be 1–64 characters of [A-Za-z0-9:._-]",
	"settings.json#/$defs/claim_key":                                              "must be 1–256 printable non-whitespace ASCII characters",
	"settings.json#/$defs/duration":                                               "must be a positive duration like 10s, 5m, 24h, or 30d",
	"settings.json#/$defs/slug":                                                   "must be a lowercase slug (letters, digits, hyphens, 3–63 chars)",
	"idp_auth.json#/$defs/issuer/properties/name":                                 "must start with a lowercase letter and use only lowercase letters, digits, _, and - (max 64 chars)",
	"idp_auth.json#/$defs/issuer/properties/issuer":                               "must be an http:// or https:// URL without spaces",
	"idp_auth.json#/$defs/issuer/properties/jwks_uri":                             "must be an http:// or https:// URL without spaces",
	"idp_auth.json#/$defs/issuer/properties/email_claim":                          "must be empty (to disable) or 1–256 printable non-whitespace ASCII characters",
	"idp_auth.json#/$defs/issuer/properties/scope_claim":                          "must be empty (to disable) or 1–256 printable non-whitespace ASCII characters",
	"control_plane_auth.json#/$defs/issuer/properties/name":                       "must start with a lowercase letter and use only lowercase letters, digits, _, and - (max 64 chars)",
	"control_plane_auth.json#/$defs/issuer/properties/issuer":                     "must be an http:// or https:// URL without spaces",
	"control_plane_auth.json#/$defs/issuer/properties/jwks_uri":                   "must be an http:// or https:// URL without spaces",
	"control_plane_auth.json#/$defs/cli/properties/authorization_endpoint":        "must be an http:// or https:// URL without spaces",
	"control_plane_auth.json#/$defs/cli/properties/token_endpoint":                "must be an http:// or https:// URL without spaces",
	"control_plane_auth.json#/$defs/cli/properties/device_authorization_endpoint": "must be an http:// or https:// URL without spaces",
}

func formatSchemaError(e *jsonschema.ValidationError, p *message.Printer) string {
	if pk, ok := e.ErrorKind.(*kind.Pattern); ok {
		for suffix, hint := range patternHints {
			if strings.HasSuffix(e.SchemaURL, suffix) {
				return fmt.Sprintf("%q %s", pk.Got, hint)
			}
		}
	}
	return e.ErrorKind.LocalizedString(p)
}

// FieldPath formats an instance location slice as a dotted field path with `[i]` array indices.
func FieldPath(instance any, location []string) string {
	var b strings.Builder
	at := instance
	for _, seg := range location {
		switch v := at.(type) {
		case []any:
			fmt.Fprintf(&b, "[%s]", seg)
			if i, err := strconv.Atoi(seg); err == nil && i >= 0 && i < len(v) {
				at = v[i]
			} else {
				at = nil
			}
		default:
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(seg)
			if m, ok := v.(map[string]any); ok {
				at = m[seg]
			} else {
				at = nil
			}
		}
	}
	return b.String()
}

// NormalizeJSON round-trips a Go value (e.g. from YAML unmarshaling) through
// JSON with UseNumber() so schema validation and struct decoding see canonical JSON types.
func NormalizeJSON(v any) (any, []byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return nil, nil, err
	}
	return out, raw, nil
}
