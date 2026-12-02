package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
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
// (resolved relative to the file's directory), or a mapping of service name -> service.
func LoadMany(paths ...string) (*LoadedConfig, error) {
	if len(paths) == 0 {
		return nil, errors.New("config: at least one config file is required")
	}
	basePath := paths[0]
	top, err := readYAMLMap(basePath)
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
	ov, err := readYAMLMap(ovPath)
	if err != nil {
		return err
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

func loadServiceFiles(dir, baseDir string, keepRel bool, listed []string) (map[string]any, map[string]string, error) {
	services := map[string]any{}
	files := map[string]string{}
	for _, rel := range listed {
		full := filepath.Join(dir, rel)
		label := rel
		if !keepRel {
			label = displayPath(baseDir, full)
		}
		file, err := readYAMLMap(full)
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

func readYAMLMap(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var v any
	if err := yaml.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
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
func (c *LoadedConfig) Validate() (*Checked, []string, error) {
	checked, errs, err := ParseAndCheck(c.Flat)
	if err != nil {
		return nil, nil, err
	}
	if len(errs) > 0 {
		return nil, c.Describe(errs), nil
	}
	return checked, nil, nil
}

// Describe formats field errors as `"file: path: message"`.
func (c *LoadedConfig) Describe(errs []FieldError) []string {
	out := make([]string, 0, len(errs))
	for _, e := range errs {
		out = append(out, c.FileOf(e.Path)+": "+e.Error())
	}
	return out
}

// WriteProject writes a flat config (e.g. pulled from control-plane) as `plat5.yml`
// and `services/<name>.yml` inside dir.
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
	"deletion_grace", "permission_separator", "reserved_slugs", "policy_claims",
	"kinds", "roles", "creator_role", "custom_roles", "authorizer",
	"defaults", "rate_limits", "identity", "audit", "services",
	"parent", "path", "list_permission", "bind_creator",
	"display_name", "description", "includes", "permissions", "bindable_at", "assignable",
	"mode", "roles_property", "require_roles",
	"connect", "read", "requests", "window", "count_at", "tiers",
	"exclude", "overrides",
	"scopes", "upstream_prefix", "routes", "upstream", "methods",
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
	default:
		n := &yaml.Node{}
		if err := n.Encode(t); err != nil {
			return &yaml.Node{Kind: yaml.ScalarNode, Value: fmt.Sprint(t)}
		}
		return n
	}
}

// WriteYAML writes v to path formatted with canonical key ordering and an optional header comment.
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
	return os.WriteFile(path, buf.Bytes(), 0o644)
}
