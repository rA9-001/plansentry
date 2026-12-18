//! Source-independent model of one planned resource change. Terraform/OpenTofu plans
//! and Bicep/ARM what-if results are both converted into this, so most rules and the
//! usage checks work for either.

use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// `terraform show -json` / `tofu show -json`
    Terraform,
    /// `az deployment ... what-if --no-pretty-print` (Bicep or ARM JSON templates)
    Whatif,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Terraform => "Terraform plan",
            Source::Whatif => "Bicep/ARM what-if",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    NoOp,
    Read,
    Create,
    Update,
    Delete,
    Replace,
    Forget,
    /// The tool could not predict the change (what-if `Unsupported`).
    Unknown,
}

#[derive(Debug, Clone)]
pub struct ResourceChange {
    pub source: Source,
    /// Terraform address, or a shortened ARM resource id (`rg/Microsoft.X/type/name`).
    pub address: String,
    /// `azurerm_storage_account` or `Microsoft.Storage/storageAccounts`.
    pub resource_type: String,
    /// Full Azure resource id when known (used for usage checks).
    pub resource_id: Option<String>,
    pub action: Action,
    pub before: Value,
    pub after: Value,
    /// Attributes forcing a replacement (Terraform only).
    pub replace_reasons: Vec<String>,
    /// Extra context, e.g. why what-if could not predict a change.
    pub note: Option<String>,
    /// What-if lists this under `potentialChanges`: it may happen, but what-if could
    /// not fully evaluate it.
    pub potential: bool,
}

static NULL: Value = Value::Null;

/// Look up a dotted path such as `properties.networkAcls.defaultAction` or
/// `network_rules.0.default_action`. Missing parts yield `null`.
pub fn at<'a>(v: &'a Value, path: &str) -> &'a Value {
    let mut cur = v;
    for seg in path.split('.') {
        cur = match cur {
            Value::Object(m) => m.get(seg).unwrap_or(&NULL),
            Value::Array(a) => seg.parse::<usize>().ok().and_then(|i| a.get(i)).unwrap_or(&NULL),
            _ => &NULL,
        };
    }
    cur
}

impl ResourceChange {
    /// The resource will exist after the change with new or changed settings.
    pub fn writes(&self) -> bool {
        matches!(self.action, Action::Create | Action::Update | Action::Replace)
    }

    /// Terraform types compare exactly; ARM types are case-insensitive, like ARM itself.
    pub fn is_type(&self, t: &str) -> bool {
        match self.source {
            Source::Terraform => self.resource_type == t,
            Source::Whatif => self.resource_type.eq_ignore_ascii_case(t),
        }
    }

    pub fn type_in(&self, types: &[&str]) -> bool {
        types.iter().any(|t| self.is_type(t))
    }

    /// Pick the attribute path for this change's source.
    pub fn path<'p>(&self, terraform: &'p str, arm: &'p str) -> &'p str {
        match self.source {
            Source::Terraform => terraform,
            Source::Whatif => arm,
        }
    }

    pub fn after_at(&self, path: &str) -> &Value {
        at(&self.after, path)
    }

    pub fn before_at(&self, path: &str) -> &Value {
        at(&self.before, path)
    }
}
