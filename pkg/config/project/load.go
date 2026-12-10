// Package project loads, overlays, validates, and writes Plat5 project files
// (`plat5.yml`, overlays, and `services/*.yml`).
package project

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/plat5dev/plat5/pkg/config"
)

const (
	maxConfigFileBytes = 10 << 20 // 10 MiB
	maxExactFloatInt   = float64(int64(1) << 53)
)

// LoadedConfig is a `plat5.yml` (plus optional overlays) and its referenced
// `services/*.yml` files, assembled into a flat map ready for validation or
// submission to `POST /apply`, while tracking which source file owns each field.
type LoadedConfig struct {
	Path    string
	Paths   []string
	Flat    map[string]any
	Files   map[string]string
	sources map[string]string
}

// Load reads a single `plat5.yml` and any service files listed under `services:`.
func Load(path string) (*LoadedConfig, error) {
	return LoadMany(path)
}

// LoadMany reads a base `plat5.yml` and merges zero or more overlay files on top
// of it using RFC 7396 merge-patch semantics: maps merge recursively, scalars
// and lists replace, and null deletes a key.
//
// In `plat5.yml`, `services:` may be omitted, a list of service YAML file paths
// (resolved relative to the file's directory and confined within it), or a
// mapping of service name -> service. Empty or comment-only overlay files are
// treated as no-op patches.
func LoadMany(paths ...string) (*LoadedConfig, error) {
	if len(paths) == 0 {
		return nil, errors.New("config: at least one config file is required")
	}
	basePath := paths[0]
	top, err := readYAMLMap(basePath, false)
	if err != nil {
		return nil, err
	}
	baseDir := filepath.Dir(basePath)
	baseLabel := filepath.Base(basePath)
	lc := &LoadedConfig{
		Path:    basePath,
		Paths:   append([]string(nil), paths...),
		Flat:    top,
		Files:   map[string]string{},
		sources: map[string]string{},
	}

	rawSvc, hasSvc := top["services"]
	for k, v := range top {
		if k == "services" {
			continue
		}
		recordSources(lc.sources, k, v, baseLabel)
	}

	if hasSvc && rawSvc != nil {
		switch s := rawSvc.(type) {
		case []any:
			listed, err := parseServiceList(s, baseLabel)
			if err != nil {
				return nil, err
			}
			services, svcFiles, err := loadServiceFiles(baseDir, baseDir, true, listed)
			if err != nil {
				return nil, err
			}
			lc.sources["services"] = baseLabel
			for svc, body := range services {
				lc.Files[svc] = svcFiles[svc]
				recordSources(lc.sources, "services."+svc, body, svcFiles[svc])
			}
			top["services"] = services
		case map[string]any:
			lc.sources["services"] = baseLabel
			for svc, body := range s {
				lc.Files[svc] = baseLabel
				recordSources(lc.sources, "services."+svc, body, baseLabel)
			}
		default:
			return nil, fmt.Errorf("%s: services must be a list of service files or a mapping", baseLabel)
		}
	} else {
		delete(top, "services")
	}

	for _, ovPath := range paths[1:] {
		if err := lc.applyOverlay(baseDir, ovPath); err != nil {
			return nil, err
		}
	}
	return lc, nil
}

func (c *LoadedConfig) applyOverlay(baseDir, ovPath string) error {
	ov, err := readYAMLMap(ovPath, true)
	if err != nil {
		return err
	}
	if len(ov) == 0 {
		return nil
	}
	ovLabel := displayPath(baseDir, ovPath)

	rawSvc, hasSvc := ov["services"]
	if hasSvc {
		delete(ov, "services")
	}
	mergePatch(c.Flat, ov, "", ovLabel, c.sources)

	if !hasSvc {
		return nil
	}
	switch s := rawSvc.(type) {
	case nil:
		deleteSources(c.sources, "services", c.Flat["services"])
		delete(c.Flat, "services")
		c.Files = map[string]string{}
	case []any:
		listed, err := parseServiceList(s, ovLabel)
		if err != nil {
			return err
		}
		svcMap, svcFiles, err := loadServiceFiles(filepath.Dir(ovPath), baseDir, false, listed)
		if err != nil {
			return err
		}
		dst := c.ensureServicesMap(ovLabel)
		for svc, body := range svcMap {
			file := svcFiles[svc]
			if body == nil {
				deleteSources(c.sources, "services."+svc, dst[svc])
				delete(dst, svc)
				delete(c.Files, svc)
				continue
			}
			c.Files[svc] = file
			mergeValue(dst, svc, body, "services."+svc, file, c.sources)
		}
	case map[string]any:
		dst := c.ensureServicesMap(ovLabel)
		for svc, body := range s {
			if body == nil {
				deleteSources(c.sources, "services."+svc, dst[svc])
				delete(dst, svc)
				delete(c.Files, svc)
				continue
			}
			if _, exists := c.Files[svc]; !exists {
				c.Files[svc] = ovLabel
			}
			mergeValue(dst, svc, body, "services."+svc, ovLabel, c.sources)
		}
	default:
		return fmt.Errorf("%s: services must be a list of service files or a mapping", ovLabel)
	}
	return nil
}

func (c *LoadedConfig) ensureServicesMap(file string) map[string]any {
	if m, ok := c.Flat["services"].(map[string]any); ok {
		return m
	}
	m := map[string]any{}
	c.Flat["services"] = m
	c.sources["services"] = file
	return m
}

func resolveContainedServicePath(dir, rel string) (string, error) {
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) {
		return "", fmt.Errorf("%q: service file path must be relative to the config directory", rel)
	}
	cleanDir := filepath.Clean(dir)
	full := filepath.Join(cleanDir, filepath.FromSlash(rel))
	relCheck, err := filepath.Rel(cleanDir, full)
	if err != nil || relCheck == "." || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%q: service file path must stay inside the config directory", rel)
	}
	realDir, err := filepath.EvalSymlinks(cleanDir)
	if err != nil {
		return "", err
	}
	realFull, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", err
	}
	realRel, err := filepath.Rel(realDir, realFull)
	if err != nil || realRel == "." || realRel == ".." || strings.HasPrefix(realRel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%q: service file symlink escapes the config directory", rel)
	}
	return full, nil
}

func loadServiceFiles(dir, baseDir string, keepRel bool, listed []string) (map[string]any, map[string]string, error) {
	services := map[string]any{}
	files := map[string]string{}
	for _, rel := range listed {
		full, err := resolveContainedServicePath(dir, rel)
		if err != nil {
			return nil, nil, err
		}
		label := rel
		if !keepRel {
			label = displayPath(baseDir, full)
		}
		file, err := readYAMLMap(full, false)
		if err != nil {
			return nil, nil, err
		}
		if len(file) != 1 {
			return nil, nil, fmt.Errorf("%s: must hold exactly one service, keyed by its name (it holds %d keys)", label, len(file))
		}
		for svc, body := range file {
			if other, ok := files[svc]; ok {
				return nil, nil, fmt.Errorf("%s: service %s is already in %s", label, svc, other)
			}
			files[svc] = label
			services[svc] = body
		}
	}
	return services, files, nil
}

// ServiceFiles extracts `plat5.yml`'s `services:` list of file paths.
func ServiceFiles(top map[string]any, name string) ([]string, error) {
	raw, ok := top["services"]
	if !ok || raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: services must be a list of service files", name)
	}
	return parseServiceList(list, name)
}

func parseServiceList(list []any, name string) ([]string, error) {
	out := make([]string, 0, len(list))
	for _, v := range list {
		s, ok := v.(string)
		if !ok || s == "" {
			return nil, fmt.Errorf("%s: services must be a list of service files", name)
		}
		out = append(out, s)
	}
	return out, nil
}

func mergePatch(dst, patch map[string]any, prefix, file string, sources map[string]string) {
	for k, v := range patch {
		path := joinDotPath(prefix, k)
		if v == nil {
			deleteSources(sources, path, dst[k])
			delete(dst, k)
			continue
		}
		mergeValue(dst, k, v, path, file, sources)
	}
}

func mergeValue(dst map[string]any, key string, v any, path, file string, sources map[string]string) {
	if pm, ok := v.(map[string]any); ok {
		if dm, ok := dst[key].(map[string]any); ok {
			mergePatch(dm, pm, path, file, sources)
			return
		}
	}
	deleteSources(sources, path, dst[key])
	dst[key] = v
	recordSources(sources, path, v, file)
}

func recordSources(sources map[string]string, prefix string, v any, file string) {
	if prefix != "" {
		sources[prefix] = file
	}
	if m, ok := v.(map[string]any); ok {
		for k, child := range m {
			recordSources(sources, joinDotPath(prefix, k), child, file)
		}
	}
}

func deleteSources(sources map[string]string, prefix string, old any) {
	delete(sources, prefix)
	if m, ok := old.(map[string]any); ok {
		for k, child := range m {
			deleteSources(sources, joinDotPath(prefix, k), child)
		}
	}
}

func joinDotPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

func displayPath(baseDir, path string) string {
	if rel, err := filepath.Rel(baseDir, path); err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(path)
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s: exceeds maximum size of %d bytes", path, maxBytes)
	}
	return data, nil
}

func readYAMLMap(path string, allowEmpty bool) (map[string]any, error) {
	data, err := readBoundedFile(path, maxConfigFileBytes)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var v any
	if err := dec.Decode(&v); err != nil {
		if errors.Is(err, io.EOF) {
			if allowEmpty {
				return map[string]any{}, nil
			}
			return nil, fmt.Errorf("%s: must be a mapping", path)
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != nil {
		if !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	} else {
		return nil, fmt.Errorf("%s: multi-document YAML is not supported", path)
	}
	if v == nil {
		if allowEmpty {
			return map[string]any{}, nil
		}
		return nil, fmt.Errorf("%s: must be a mapping", path)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: must be a mapping", path)
	}
	return m, nil
}

// FileOf returns the source file (base, service file, or overlay) that last set
// fieldPath or its nearest enclosing key.
func (c *LoadedConfig) FileOf(fieldPath string) string {
	main := filepath.Base(c.Path)
	if len(c.sources) > 0 {
		for cur := fieldPath; cur != ""; {
			if f, ok := c.sources[cur]; ok {
				return f
			}
			idx := strings.LastIndexAny(cur, ".[")
			if idx <= 0 {
				break
			}
			cur = cur[:idx]
		}
		return main
	}
	rest, ok := strings.CutPrefix(fieldPath, "services.")
	if !ok {
		return main
	}
	best := ""
	for name := range c.Files {
		if (rest == name || strings.HasPrefix(rest, name+".") || strings.HasPrefix(rest, name+"[")) && len(name) > len(best) {
			best = name
		}
	}
	if best == "" {
		return main
	}
	return c.Files[best]
}

// Validate runs full schema + semantic validation offline and returns file-attributed
// error messages alongside the validated Checked expansion on success.
func (c *LoadedConfig) Validate() (*config.Checked, []string, error) {
	checked, errs, err := config.ParseAndCheck(c.Flat)
	if err != nil {
		return nil, nil, err
	}
	if len(errs) > 0 {
		return nil, c.Describe(errs), nil
	}
	return checked, nil, nil
}

// Describe formats field errors as `"file: path: message"`.
func (c *LoadedConfig) Describe(errs []config.FieldError) []string {
	out := make([]string, 0, len(errs))
	for _, e := range errs {
		out = append(out, c.FileOf(e.Path)+": "+e.Error())
	}
	return out
}

// WriteProject writes a flat config (e.g. pulled from control-plane) as `plat5.yml`
// and `services/<name>.yml` inside dir, validating every service name against
// `^[a-z][a-z0-9-]{0,63}$` before writing any files.
func WriteProject(dir string, flat map[string]any) ([]string, error) {
	top := map[string]any{}
	for k, v := range flat {
		if k != "services" {
			top[k] = v
		}
	}
	services, _ := flat["services"].(map[string]any)
	names := make([]string, 0, len(services))
	for n := range services {
		if !config.IsValidServiceName(n) {
			return nil, fmt.Errorf("invalid service name %q: must match ^[a-z][a-z0-9-]{0,63}$", n)
		}
		names = append(names, n)
	}
	sort.Strings(names)
	var written []string
	if len(names) > 0 {
		if err := os.MkdirAll(filepath.Join(dir, "services"), 0o755); err != nil {
			return nil, err
		}
		list := make([]any, 0, len(names))
		for _, n := range names {
			rel := "services/" + n + ".yml"
			if err := WriteYAML(filepath.Join(dir, rel), map[string]any{n: services[n]}, ""); err != nil {
				return nil, err
			}
			list = append(list, rel)
			written = append(written, rel)
		}
		top["services"] = list
	}
	if err := WriteYAML(filepath.Join(dir, "plat5.yml"), top, ""); err != nil {
		return nil, err
	}
	return append([]string{"plat5.yml"}, written...), nil
}

var keyOrder = []string{
	"url", "timeouts", "max_body_bytes",
	"permission_separator", "defaults", "rate_limits", "authorizer", "tenancy",
	"deletion_grace", "reserved_slugs", "policy_claims",
	"kinds", "roles", "creator_role", "custom_roles",
	"identity", "audit", "services",
	"parent", "path", "list_permission", "bind_creator",
	"display_name", "description", "includes", "permissions", "credential_permissions", "bindable_at", "assignable",
	"mode", "roles_property", "require_roles",
	"connect", "read", "requests", "window", "count_at", "tiers",
	"exclude", "overrides",
	"scopes", "path_prefix", "upstream_prefix", "routes", "upstream", "methods",
	"rate_limit", "audit", "allow_deleted", "require_jwt", "resource",
	"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE",
}

func keyRank(k string) int {
	for i, o := range keyOrder {
		if o == k {
			return i
		}
	}
	return len(keyOrder)
}

// YAMLNode builds a formatted YAML node tree with canonical key ordering.
func YAMLNode(v any) *yaml.Node {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.SliceStable(keys, func(i, j int) bool {
			ri, rj := keyRank(keys[i]), keyRank(keys[j])
			if ri != rj {
				return ri < rj
			}
			return keys[i] < keys[j]
		})
		n := &yaml.Node{Kind: yaml.MappingNode}
		for _, k := range keys {
			n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: k}, YAMLNode(t[k]))
		}
		return n
	case []any:
		n := &yaml.Node{Kind: yaml.SequenceNode}
		flow := true
		for _, item := range t {
			child := YAMLNode(item)
			if child.Kind != yaml.ScalarNode {
				flow = false
			}
			n.Content = append(n.Content, child)
		}
		if flow {
			n.Style = yaml.FlowStyle
		}
		return n
	case json.Number:
		n := &yaml.Node{}
		if i, err := t.Int64(); err == nil {
			_ = n.Encode(i)
			return n
		}
		if f, err := t.Float64(); err == nil {
			_ = n.Encode(f)
			return n
		}
		_ = n.Encode(t.String())
		return n
	case float64:
		n := &yaml.Node{}
		if !math.IsNaN(t) && !math.IsInf(t, 0) && t == math.Trunc(t) && t >= -maxExactFloatInt && t <= maxExactFloatInt {
			_ = n.Encode(int64(t))
			return n
		}
		_ = n.Encode(t)
		return n
	default:
		n := &yaml.Node{}
		if err := n.Encode(t); err != nil {
			return &yaml.Node{Kind: yaml.ScalarNode, Value: fmt.Sprint(t)}
		}
		return n
	}
}

// WriteYAML atomically writes v to path formatted with canonical key ordering
// and an optional header comment.
func WriteYAML(path string, v any, header string) error {
	var buf bytes.Buffer
	buf.WriteString(header)
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(YAMLNode(v)); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".plat5-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
