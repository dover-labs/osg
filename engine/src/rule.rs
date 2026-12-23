use std::collections::{BTreeMap, BTreeSet};

use serde::{de, Deserialize, Deserializer, Serialize};
use serde_json::Value as JsonValue;

use crate::data::SliceBundle;
use crate::error::EngineError;
use crate::strict_json::parse_strict_json;
use crate::types::RoundingSpec;

pub const SUPPORTED_FORMAT_VERSION: &str = "0.1";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub format_version: String,
    pub id: String,
    pub description: String,
    pub subjects: SubjectsSpec,
    pub inputs: Vec<InputSpec>,
    pub forks: Vec<ForkActivation>,
    #[serde(default)]
    pub unmodeled: Option<UnmodeledSpec>,
    pub bindings: Vec<BindingEntry>,
    pub regime: Expr,
    #[serde(default)]
    pub unresolved_regime: Option<Expr>,
    pub outputs: OutputsSpec,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectsSpec {
    pub input_field: String,
    pub allowed: Vec<String>,
    pub default: String,
    pub inferred: Vec<InferredSubjectRule>,
    #[serde(default)]
    pub sync_true_for_subject: Vec<SubjectSyncRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferredSubjectRule {
    pub when_input_true: String,
    pub subject: String,
    pub assume_flag: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectSyncRule {
    pub subject: String,
    pub input_field: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputType {
    String,
    Bool,
    Date,
    StringList,
    Int,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub input_type: InputType,
    #[serde(default)]
    pub nullable: bool,
    #[serde(default)]
    pub allowed: Option<Vec<String>>,
    pub default: JsonValue,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForkActivation {
    pub fork_id: String,
    pub when: Expr,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnmodeledSpec {
    pub when: Expr,
    pub regime: String,
    pub step: String,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingEntry {
    pub name: String,
    pub expr: Expr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputType {
    Amount,
    Int,
    Bool,
    String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrimaryOutputSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub output_type: OutputType,
    #[serde(default)]
    pub unit: Option<String>,
    pub expr: Expr,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtraOutputSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub output_type: OutputType,
    #[serde(default)]
    pub unit: Option<String>,
    pub expr: Expr,
    #[serde(default)]
    pub unresolved_expr: Option<Expr>,
    pub unmodeled_value: JsonValue,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputsSpec {
    pub primary: Vec<PrimaryOutputSpec>,
    #[serde(default)]
    pub extra: Vec<ExtraOutputSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleStep {
    #[serde(default)]
    pub from: Option<Expr>,
    #[serde(default)]
    pub until: Option<Expr>,
    pub value: Expr,
    #[serde(default)]
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Expr {
    pub addresses: Vec<String>,
    pub step: Option<String>,
    pub kind: ExprKind,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExprKind {
    Literal { value: JsonValue },
    Input { name: String },
    Const { name: String },
    Ref { name: String },
    EvalDate {},
    EffectStart { target: String },
    InEffect { target: String },
    Add { args: Vec<Expr> },
    Subtract { left: Box<Expr>, right: Box<Expr> },
    Multiply {
        left: Box<Expr>,
        right: Box<Expr>,
        #[serde(default)]
        rounding: Option<RoundingSpec>,
    },
    Min { args: Vec<Expr> },
    Max { args: Vec<Expr> },
    Compare { cmp: CompareOp, left: Box<Expr>, right: Box<Expr> },
    And { args: Vec<Expr> },
    Or { args: Vec<Expr> },
    Not { arg: Box<Expr> },
    IsNull { arg: Box<Expr> },
    Contains { collection: Box<Expr>, item: Box<Expr> },
    ContainsAny { collection: Box<Expr>, items: Box<Expr> },
    Count { collection: Box<Expr> },
    If {
        cond: Box<Expr>,
        then: Box<Expr>,
        #[serde(rename = "else")]
        else_branch: Box<Expr>,
    },
    Lookup {
        key: Box<Expr>,
        table: BTreeMap<String, Expr>,
        #[serde(default)]
        default: Option<Box<Expr>>,
    },
    Schedule {
        date: Box<Expr>,
        steps: Vec<ScheduleStep>,
        #[serde(default)]
        default: Option<Box<Expr>>,
    },
    Fork {
        fork_id: String,
        branches: BTreeMap<String, Expr>,
    },
}

impl<'de> Deserialize<'de> for Expr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Split shared metadata before tagged deserialization so ExprKind keeps deny_unknown_fields.
        let mut map = serde_json::Map::<String, JsonValue>::deserialize(deserializer)?;
        let raw_addrs = map
            .remove("addresses")
            .ok_or_else(|| de::Error::missing_field("addresses"))?;
        let addresses = serde_json::from_value(raw_addrs).map_err(de::Error::custom)?;
        let step = match map.remove("step") {
            None | Some(JsonValue::Null) => None,
            Some(v) => Some(serde_json::from_value(v).map_err(de::Error::custom)?),
        };
        let kind = serde_json::from_value(JsonValue::Object(map)).map_err(de::Error::custom)?;
        Ok(Self {
            addresses,
            step,
            kind,
        })
    }
}

impl ExprKind {
    pub fn op_name(&self) -> &'static str {
        match self {
            Self::Literal { .. } => "literal",
            Self::Input { .. } => "input",
            Self::Const { .. } => "const",
            Self::Ref { .. } => "ref",
            Self::EvalDate {} => "eval_date",
            Self::EffectStart { .. } => "effect_start",
            Self::InEffect { .. } => "in_effect",
            Self::Add { .. } => "add",
            Self::Subtract { .. } => "subtract",
            Self::Multiply { .. } => "multiply",
            Self::Min { .. } => "min",
            Self::Max { .. } => "max",
            Self::Compare { .. } => "compare",
            Self::And { .. } => "and",
            Self::Or { .. } => "or",
            Self::Not { .. } => "not",
            Self::IsNull { .. } => "is_null",
            Self::Contains { .. } => "contains",
            Self::ContainsAny { .. } => "contains_any",
            Self::Count { .. } => "count",
            Self::If { .. } => "if",
            Self::Lookup { .. } => "lookup",
            Self::Schedule { .. } => "schedule",
            Self::Fork { .. } => "fork",
        }
    }
}

impl Expr {
    pub fn walk<'a, F>(&'a self, f: &mut F) -> Result<(), EngineError>
    where
        F: FnMut(&'a Expr) -> Result<(), EngineError>,
    {
        f(self)?;
        match &self.kind {
            ExprKind::Literal { .. }
            | ExprKind::Input { .. }
            | ExprKind::Const { .. }
            | ExprKind::Ref { .. }
            | ExprKind::EvalDate {}
            | ExprKind::EffectStart { .. }
            | ExprKind::InEffect { .. } => Ok(()),
            ExprKind::Add { args }
            | ExprKind::Min { args }
            | ExprKind::Max { args }
            | ExprKind::And { args }
            | ExprKind::Or { args } => args.iter().try_for_each(|a| a.walk(f)),
            ExprKind::Subtract { left, right }
            | ExprKind::Multiply { left, right, .. }
            | ExprKind::Compare { left, right, .. } => {
                left.walk(f)?;
                right.walk(f)
            }
            ExprKind::Not { arg } | ExprKind::IsNull { arg } => arg.walk(f),
            ExprKind::Contains { collection, item } => {
                collection.walk(f)?;
                item.walk(f)
            }
            ExprKind::ContainsAny { collection, items } => {
                collection.walk(f)?;
                items.walk(f)
            }
            ExprKind::Count { collection } => collection.walk(f),
            ExprKind::If {
                cond,
                then,
                else_branch,
            } => {
                cond.walk(f)?;
                then.walk(f)?;
                else_branch.walk(f)
            }
            ExprKind::Lookup {
                key,
                table,
                default,
            } => {
                key.walk(f)?;
                table.values().try_for_each(|v| v.walk(f))?;
                default.as_deref().map_or(Ok(()), |d| d.walk(f))
            }
            ExprKind::Schedule {
                date,
                steps,
                default,
            } => {
                date.walk(f)?;
                for st in steps {
                    if let Some(fr) = &st.from {
                        fr.walk(f)?;
                    }
                    if let Some(un) = &st.until {
                        un.walk(f)?;
                    }
                    st.value.walk(f)?;
                }
                default.as_deref().map_or(Ok(()), |d| d.walk(f))
            }
            ExprKind::Fork { branches, .. } => branches.values().try_for_each(|b| b.walk(f)),
        }
    }
}

pub fn is_valid_key_string(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub fn validate_literal_json(val: &JsonValue) -> Result<(), EngineError> {
    match val {
        JsonValue::Bool(_) | JsonValue::Null => Ok(()),
        JsonValue::Number(n) if matches!(n.as_i64(), Some(0 | 1)) => Ok(()),
        JsonValue::Number(n) => Err(EngineError::InvalidRule(format!(
            "numeric literal must be 0 or 1, got {n}"
        ))),
        JsonValue::String(s) if is_valid_key_string(s) => Ok(()),
        JsonValue::String(s) => Err(EngineError::InvalidRule(format!(
            "string literal must be an identifier key (not a number or date), got '{s}'"
        ))),
        JsonValue::Array(items) => {
            for item in items {
                match item {
                    JsonValue::String(s) if is_valid_key_string(s) => {}
                    other => {
                        return Err(EngineError::InvalidRule(format!(
                            "list literal elements must be identifier keys, got {other}"
                        )));
                    }
                }
            }
            Ok(())
        }
        other => Err(EngineError::InvalidRule(format!(
            "unsupported literal value: {other}"
        ))),
    }
}

impl Rule {
    pub fn parse_and_validate(rule_json: &str, bundle: &SliceBundle) -> Result<Self, EngineError> {
        let rule: Rule = parse_strict_json(rule_json)?;
        rule.validate(bundle)?;
        Ok(rule)
    }

    pub fn validate(&self, bundle: &SliceBundle) -> Result<(), EngineError> {
        if self.format_version != SUPPORTED_FORMAT_VERSION {
            return Err(EngineError::InvalidRule(format!(
                "unsupported format_version '{}', expected '{}'",
                self.format_version, SUPPORTED_FORMAT_VERSION
            )));
        }

        let mut input_names = BTreeSet::new();
        for inp in &self.inputs {
            if !input_names.insert(inp.name.clone()) {
                return Err(EngineError::InvalidRule(format!(
                    "duplicate input declaration '{}'",
                    inp.name
                )));
            }
            if inp.addresses.is_empty() {
                return Err(EngineError::InvalidRule(format!(
                    "input '{}' has no provision addresses",
                    inp.name
                )));
            }
            validate_literal_json(&inp.default)?;
        }

        if !input_names.contains(&self.subjects.input_field) {
            return Err(EngineError::InvalidRule(format!(
                "subjects.input_field '{}' is not declared in inputs",
                self.subjects.input_field
            )));
        }
        if !self.subjects.allowed.contains(&self.subjects.default) {
            return Err(EngineError::InvalidRule(format!(
                "subjects.default '{}' is not in subjects.allowed",
                self.subjects.default
            )));
        }
        for inf in &self.subjects.inferred {
            if !input_names.contains(&inf.when_input_true) {
                return Err(EngineError::InvalidRule(format!(
                    "subjects.inferred references unknown input '{}'",
                    inf.when_input_true
                )));
            }
            if !self.subjects.allowed.contains(&inf.subject) {
                return Err(EngineError::InvalidRule(format!(
                    "subjects.inferred references unknown subject '{}'",
                    inf.subject
                )));
            }
        }
        for sync in &self.subjects.sync_true_for_subject {
            if !input_names.contains(&sync.input_field) {
                return Err(EngineError::InvalidRule(format!(
                    "subjects.sync_true_for_subject references unknown input '{}'",
                    sync.input_field
                )));
            }
            if !self.subjects.allowed.contains(&sync.subject) {
                return Err(EngineError::InvalidRule(format!(
                    "subjects.sync_true_for_subject references unknown subject '{}'",
                    sync.subject
                )));
            }
        }

        let mut declared_forks = BTreeSet::new();
        for fa in &self.forks {
            if !bundle.forks.contains_key(&fa.fork_id) {
                return Err(EngineError::UnknownFork(fa.fork_id.clone()));
            }
            if !declared_forks.insert(fa.fork_id.clone()) {
                return Err(EngineError::InvalidRule(format!(
                    "duplicate fork activation '{}'",
                    fa.fork_id
                )));
            }
        }

        let check = |expr: &Expr, cur: Option<&str>, scope: &BTreeSet<String>| {
            validate_expr(expr, cur, scope, &input_names, &declared_forks, bundle)
        };

        let empty = BTreeSet::new();
        if let Some(unm) = &self.unmodeled {
            if unm.addresses.is_empty() {
                return Err(EngineError::InvalidRule(
                    "unmodeled.addresses cannot be empty".into(),
                ));
            }
            check(&unm.when, None, &empty)?;
        }
        for fa in &self.forks {
            check(&fa.when, None, &empty)?;
        }

        let mut declared_bindings = BTreeSet::new();
        for b in &self.bindings {
            if declared_bindings.contains(&b.name) {
                return Err(EngineError::InvalidRule(format!(
                    "duplicate binding '{}'",
                    b.name
                )));
            }
            check(&b.expr, Some(&b.name), &declared_bindings)?;
            declared_bindings.insert(b.name.clone());
        }

        check(&self.regime, None, &declared_bindings)?;
        if let Some(ur) = &self.unresolved_regime {
            check(ur, None, &declared_bindings)?;
        }
        if self.outputs.primary.is_empty() {
            return Err(EngineError::InvalidRule(
                "outputs.primary cannot be empty".into(),
            ));
        }
        for po in &self.outputs.primary {
            check(&po.expr, None, &declared_bindings)?;
        }
        for eo in &self.outputs.extra {
            validate_literal_json(&eo.unmodeled_value)?;
            check(&eo.expr, None, &declared_bindings)?;
            if let Some(ue) = &eo.unresolved_expr {
                check(ue, None, &declared_bindings)?;
            }
        }
        Ok(())
    }

    pub fn all_root_exprs(&self) -> Vec<&Expr> {
        let mut roots = Vec::new();
        if let Some(u) = &self.unmodeled {
            roots.push(&u.when);
        }
        roots.extend(self.forks.iter().map(|f| &f.when));
        roots.extend(self.bindings.iter().map(|b| &b.expr));
        roots.push(&self.regime);
        if let Some(ur) = &self.unresolved_regime {
            roots.push(ur);
        }
        roots.extend(self.outputs.primary.iter().map(|p| &p.expr));
        for eo in &self.outputs.extra {
            roots.push(&eo.expr);
            if let Some(ue) = &eo.unresolved_expr {
                roots.push(ue);
            }
        }
        roots
    }

    pub fn count_rounding_nodes(&self) -> usize {
        let mut count = 0;
        for root in self.all_root_exprs() {
            let _ = root.walk(&mut |node| {
                if matches!(node.kind, ExprKind::Multiply { rounding: Some(_), .. }) {
                    count += 1;
                }
                Ok(())
            });
        }
        count
    }

    pub fn referenced_constants(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for root in self.all_root_exprs() {
            let _ = root.walk(&mut |node| {
                if let ExprKind::Const { name } = &node.kind {
                    out.insert(name.clone());
                }
                Ok(())
            });
        }
        out
    }
}

fn validate_expr(
    expr: &Expr,
    current_binding: Option<&str>,
    preceding_bindings: &BTreeSet<String>,
    input_names: &BTreeSet<String>,
    declared_forks: &BTreeSet<String>,
    bundle: &SliceBundle,
) -> Result<(), EngineError> {
    expr.walk(&mut |node| {
        if node.addresses.is_empty() {
            return Err(EngineError::InvalidRule(
                "every expression node must carry at least one provision address".into(),
            ));
        }
        match &node.kind {
            ExprKind::Literal { value } => validate_literal_json(value)?,
            ExprKind::Input { name } if !input_names.contains(name) => {
                return Err(EngineError::InvalidRule(format!(
                    "expression references undeclared input '{name}'"
                )));
            }
            ExprKind::Const { name } if !bundle.constants.contains_key(name) => {
                return Err(EngineError::UnknownConstant(name.clone()));
            }
            ExprKind::Ref { name } if !preceding_bindings.contains(name) => {
                return match current_binding {
                    Some(cur) => Err(EngineError::CyclicOrForwardBinding {
                        binding: cur.to_string(),
                        target: name.clone(),
                    }),
                    None => Err(EngineError::UnknownBinding(name.clone())),
                };
            }
            ExprKind::EffectStart { target } | ExprKind::InEffect { target }
                if !bundle.versions.targets.contains_key(target) =>
            {
                return Err(EngineError::UnknownVersionTarget(target.clone()));
            }
            ExprKind::Add { args }
            | ExprKind::Min { args }
            | ExprKind::Max { args }
            | ExprKind::And { args }
            | ExprKind::Or { args }
                if args.len() < 2 =>
            {
                return Err(EngineError::InvalidRule(
                    "variadic operator requires at least 2 arguments".into(),
                ));
            }
            ExprKind::Multiply {
                rounding: Some(r), ..
            } if r.address.trim().is_empty() => {
                return Err(EngineError::InvalidRule(
                    "rounding specification requires non-empty provision address".into(),
                ));
            }
            ExprKind::Lookup { table, .. } if table.is_empty() => {
                return Err(EngineError::InvalidRule(
                    "lookup table cannot be empty".into(),
                ));
            }
            ExprKind::Schedule { steps, .. } if steps.is_empty() => {
                return Err(EngineError::InvalidRule(
                    "schedule steps cannot be empty".into(),
                ));
            }
            ExprKind::Fork { fork_id, branches } => {
                if !declared_forks.contains(fork_id) {
                    return Err(EngineError::InvalidRule(format!(
                        "fork expression '{fork_id}' is not declared in rule.forks"
                    )));
                }
                let frec = bundle
                    .forks
                    .get(fork_id)
                    .ok_or_else(|| EngineError::UnknownFork(fork_id.clone()))?;
                let valid: BTreeSet<&str> = frec.branches.iter().map(|b| b.id.as_str()).collect();
                for bid in branches.keys() {
                    if !valid.contains(bid.as_str()) {
                        return Err(EngineError::UnknownBranch {
                            fork_id: fork_id.clone(),
                            branch_id: bid.clone(),
                        });
                    }
                }
                for req in valid {
                    if !branches.contains_key(req) {
                        return Err(EngineError::InvalidRule(format!(
                            "fork expression '{fork_id}' is missing branch '{req}'"
                        )));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    })
}
