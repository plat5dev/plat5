//! The deployment's kinds, as the gateway uses them: each kind's chain of
//! ancestors, for a route's node chain (docs/reference/config/kinds.md).

use std::collections::{BTreeMap, HashMap};

use serde::Deserialize;

/// One kind as the feed sends it. Fields the gateway doesn't use are ignored.
#[derive(Clone, Debug, Deserialize)]
pub struct KindDoc {
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub list_permission: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Kinds {
    parents: HashMap<String, Option<String>>,
    paths: HashMap<String, Option<String>>,
    list_permissions: HashMap<String, Option<String>>,
}

impl Kinds {
    pub fn from_feed(kinds: &BTreeMap<String, KindDoc>) -> Self {
        Self {
            parents: kinds
                .iter()
                .map(|(name, kind)| (name.clone(), kind.parent.clone()))
                .collect(),
            paths: kinds
                .iter()
                .map(|(name, kind)| (name.clone(), kind.path.clone()))
                .collect(),
            list_permissions: kinds
                .iter()
                .map(|(name, kind)| (name.clone(), kind.list_permission.clone()))
                .collect(),
        }
    }

    pub fn list_permission(&self, kind: &str) -> Option<&str> {
        self.list_permissions
            .get(kind)
            .and_then(|opt| opt.as_deref())
            .filter(|s| !s.is_empty())
    }

    /// Full public node path for `kind` (ancestor paths joined root-first),
    /// or `None` when any kind in the chain omitted `path`.
    pub fn node_path(&self, kind: &str) -> Option<String> {
        let chain = self.chain(kind).ok()?;
        let mut full = String::new();
        for k in &chain {
            let seg = self.paths.get(k)?.as_deref()?;
            if seg.is_empty() {
                return None;
            }
            full.push_str(seg);
        }
        Some(full)
    }

    /// If `route_path` is the direct child collection route of some child kind
    /// under `parent_kind` (e.g. `/orgs/{organization}/projects`), returns that
    /// child kind's declared `list_permission`.
    pub fn child_list_permission(&self, parent_kind: &str, route_path: &str) -> Option<&str> {
        let parent_path = self.node_path(parent_kind)?;
        for (child_kind, parent) in &self.parents {
            if parent.as_deref() != Some(parent_kind) {
                continue;
            }
            let Some(child_path) = self.paths.get(child_kind).and_then(|opt| opt.as_deref()) else {
                continue;
            };
            let suffix = format!("/{{{child_kind}}}");
            let Some(collection) = child_path.strip_suffix(&suffix) else {
                continue;
            };
            if route_path == format!("{parent_path}{collection}") {
                return self.list_permission(child_kind);
            }
        }
        None
    }

    /// `kind` and its ancestors, root first. Err when the parents don't lead to a root.
    pub fn chain(&self, kind: &str) -> Result<Vec<String>, String> {
        let mut chain = vec![kind.to_string()];
        let mut at = kind;
        loop {
            let Some(parent) = self.parents.get(at) else {
                return Err(format!("{at} is not a kind"));
            };
            let Some(parent) = parent.as_deref() else {
                chain.reverse();
                return Ok(chain);
            };
            if chain.len() > self.parents.len() {
                return Err(format!("{kind}'s parents never reach a root"));
            }
            chain.push(parent.to_string());
            at = parent;
        }
    }
}

/// `X-Plat5-<Kind>-Id`: the kind in title case, `_` as `-` (docs/reference/headers.md).
pub fn id_header(kind: &str) -> String {
    let title: Vec<String> = kind
        .split('_')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(c) => c.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect();
    format!("X-Plat5-{}-Id", title.join("-"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn kinds(v: serde_json::Value) -> Kinds {
        Kinds::from_feed(&serde_json::from_value(v).unwrap())
    }

    #[test]
    fn headers_title_case_each_part() {
        assert_eq!(id_header("project"), "X-Plat5-Project-Id");
        assert_eq!(id_header("cost_center"), "X-Plat5-Cost-Center-Id");
    }

    #[test]
    fn chains_run_from_the_root_down() {
        let k = kinds(json!({
            "organization": { "path": "/orgs/{organization}", "list_permission": "organization:read" },
            "project": { "parent": "organization", "path": "/projects/{project}" },
            "environment": { "parent": "project", "path": "/envs/{environment}" }
        }));
        assert_eq!(k.chain("organization").unwrap(), vec!["organization"]);
        assert_eq!(
            k.chain("environment").unwrap(),
            vec!["organization", "project", "environment"]
        );
        assert!(k.chain("folder").is_err());
    }

    #[test]
    fn parents_that_never_reach_a_root_cannot_build() {
        let k = kinds(json!({
            "a": { "parent": "b" },
            "b": { "parent": "a" },
            "c": { "parent": "missing" }
        }));
        assert!(k.chain("a").is_err());
        assert!(k.chain("c").is_err());
    }

    #[test]
    fn child_list_permission_matches_child_collection_paths() {
        let k = kinds(json!({
            "organization": { "path": "/orgs/{organization}", "list_permission": "organization:read" },
            "project": { "parent": "organization", "path": "/projects/{project}", "list_permission": "project:read" },
            "environment": { "parent": "project", "path": "/envs/{environment}", "list_permission": "env:read" }
        }));
        assert_eq!(
            k.child_list_permission("organization", "/orgs/{organization}/projects"),
            Some("project:read")
        );
        assert_eq!(
            k.child_list_permission("project", "/orgs/{organization}/projects/{project}/envs"),
            Some("env:read")
        );
        assert_eq!(
            k.child_list_permission("organization", "/orgs/{organization}/roles"),
            None
        );
        assert_eq!(
            k.child_list_permission("organization", "/orgs/{organization}/members/lookup"),
            None
        );
    }
}
