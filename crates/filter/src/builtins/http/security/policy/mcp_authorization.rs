// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Praxis-owned static MCP capability grants embedded in a PPE policy document.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_yaml::Value;

use crate::{FilterError, McpAllowedCapabilities};

/// Extract the host extension before the APL engine parses the policy document.
///
/// Returns sanitized APL YAML only when the extension is present, avoiding a
/// reserialization for existing policy documents.
pub(crate) fn extract_mcp_authorization(
    yaml: &str,
    config_path: &str,
) -> Result<(Option<String>, Option<McpAuthorizationConfig>), FilterError> {
    let mut document: Value = serde_yaml::from_str(yaml).map_err(|error| -> FilterError {
        format!("policy: failed to parse config_path {config_path}: {error}").into()
    })?;
    let Some(root) = document.as_mapping_mut() else {
        return Ok((None, None));
    };
    let key = Value::String("mcp_authorization".to_owned());
    let Some(extension) = root.remove(&key) else {
        return Ok((None, None));
    };
    let authorization: McpAuthorizationConfig = serde_yaml::from_value(extension).map_err(|error| -> FilterError {
        format!("policy: invalid mcp_authorization in {config_path}: {error}").into()
    })?;
    authorization.validate().map_err(|error| -> FilterError {
        format!("policy: invalid mcp_authorization in {config_path}: {error}").into()
    })?;
    let sanitized = serde_yaml::to_string(&document).map_err(|error| -> FilterError {
        format!("policy: failed to remove mcp_authorization from {config_path}: {error}").into()
    })?;
    Ok((Some(sanitized), Some(authorization)))
}

/// Static role-to-server/tool grants stored alongside the PPE APL document.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct McpAuthorizationConfig {
    /// Each IdP role grants one or more server/tool coordinates.
    #[serde(default)]
    role_grants: BTreeMap<String, Vec<McpCapabilityGrant>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpCapabilityGrant {
    server: String,
    tool: String,
}

impl McpAuthorizationConfig {
    fn validate(&self) -> Result<(), String> {
        for (role, grants) in &self.role_grants {
            if role.is_empty() || role.trim() != role || role.chars().any(char::is_control) {
                return Err(format!(
                    "role name {role:?} must be non-empty and contain no control characters"
                ));
            }
            if grants.is_empty() {
                return Err(format!("role {role:?} must grant at least one server/tool coordinate"));
            }
            for grant in grants {
                validate_coordinate("server", &grant.server)?;
                validate_coordinate("tool", &grant.tool)?;
            }
        }
        Ok(())
    }

    /// Project verified IdP roles into a request-scoped capability set.
    pub(crate) fn capabilities_for_roles(&self, roles: impl IntoIterator<Item = String>) -> McpAllowedCapabilities {
        let grants = roles
            .into_iter()
            .filter_map(|role| self.role_grants.get(&role))
            .flatten()
            .map(|grant| (grant.server.clone(), grant.tool.clone()));
        McpAllowedCapabilities::from_grants(grants)
    }
}

fn validate_coordinate(kind: &str, value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.trim() != value
        || value.chars().any(char::is_control)
        || (value.contains('*') && value != "*")
    {
        return Err(format!(
            "{kind} coordinate {value:?} must be non-empty; `*` is only valid as a whole coordinate"
        ));
    }
    Ok(())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn extracts_grants_and_removes_host_extension_from_apl_yaml() {
        let yaml = r#"
plugins: []
global: {}
mcp_authorization:
  role_grants:
    mcp-tools-all:
      - server: "*"
        tool: "*"
    mcp-tool-fastmcp-echo:
      - server: fastmcp
        tool: echo
"#;

        let (apl_yaml, authorization) = extract_mcp_authorization(yaml, "policy.yaml").unwrap();
        let apl_yaml = apl_yaml.expect("host extension requires sanitized APL YAML");
        let authorization = authorization.expect("configured MCP grants");
        assert!(!apl_yaml.contains("mcp_authorization"));
        assert!(apl_yaml.contains("plugins:"));

        let all = authorization.capabilities_for_roles(["mcp-tools-all".to_owned()]);
        assert!(all.allows("fastmcp", "echo"));
        assert!(all.allows("everything", "get-sum"));

        let restricted = authorization.capabilities_for_roles(["mcp-tool-fastmcp-echo".to_owned()]);
        assert!(restricted.allows("fastmcp", "echo"));
        assert!(!restricted.allows("everything", "get-sum"));

        let unknown = authorization.capabilities_for_roles(["unmapped-role".to_owned()]);
        assert!(!unknown.allows("fastmcp", "echo"));
    }

    #[test]
    fn leaves_standard_policy_documents_unchanged() {
        let yaml = "plugins: []\nglobal: {}\n";
        let (apl_yaml, authorization) = extract_mcp_authorization(yaml, "policy.yaml").unwrap();
        assert!(apl_yaml.is_none());
        assert!(authorization.is_none());
    }

    #[test]
    fn rejects_partial_wildcards() {
        let yaml = r#"
plugins: []
global: {}
mcp_authorization:
  role_grants:
    mcp-user:
      - server: fast*
        tool: echo
"#;
        let error = extract_mcp_authorization(yaml, "policy.yaml").unwrap_err();
        assert!(error.to_string().contains("`*` is only valid as a whole coordinate"));
    }
}
