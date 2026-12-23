use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::data::{parse_constant_value, ClosureRecord, ParsedConstant, SliceBundle};
use crate::error::EngineError;
use crate::fork_eval::evaluate_fork_on_date;
use crate::rule::{CompareOp, Expr, ExprKind, InputSpec, InputType, OutputType, Rule};
use crate::strict_json::{parse_strict_json, parse_strict_json_value};
use crate::types::{
    add_values, compare_values, equal_values, format_minor_units, minmax_values, multiply_values,
    subtract_values, Date, Value,
};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalOverrides {
    #[serde(default)]
    pub forks: BTreeMap<String, String>,
    #[serde(default)]
    pub constants: BTreeMap<String, JsonValue>,
    #[serde(default)]
    pub proposal: bool,
    #[serde(default)]
    pub proposal_acts: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActiveForkOutput {
    pub id: String,
    pub support_level: u8,
    pub state: String,
    pub default_branch: Option<String>,
    pub chosen_branch: Option<String>,
    pub provisions: Vec<String>,
    pub evidence_active: Vec<String>,
    pub closure: Option<ClosureRecord>,
    pub court: Option<JsonValue>,
    pub owner_reviewed: bool,
    pub canons: Vec<String>,
    pub branches: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InputTraceEntry {
    pub field: String,
    pub value: JsonValue,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConstantTraceEntry {
    pub name: String,
    pub value: String,
    pub unit: String,
    pub address: String,
    pub overridden: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct StepTraceEntry {
    pub step: String,
    pub value: Option<String>,
    pub addresses: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fork_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TraceOutput {
    pub inputs: Vec<InputTraceEntry>,
    pub constants: Vec<ConstantTraceEntry>,
    pub steps: Vec<StepTraceEntry>,
}

#[derive(Serialize)]
struct EvalResult {
    subject: String,
    subject_assumed: bool,
    working_answer: Option<JsonMap<String, JsonValue>>,
    computed: Option<JsonMap<String, JsonValue>>,
    ghost: bool,
    ghost_reason: Option<String>,
    ghost_reasons: Vec<String>,
    regime: String,
    date: String,
    #[serde(flatten)]
    extra: JsonMap<String, JsonValue>,
    active_forks: Vec<ActiveForkOutput>,
    branch_evaluations: Vec<JsonValue>,
    court_flags: Vec<JsonValue>,
    trace: TraceOutput,
}

pub struct Engine {
    pub bundle: SliceBundle,
    pub rule: Rule,
    binding_index: BTreeMap<String, usize>,
}

impl Engine {
    pub fn from_texts(
        rule_json: &str,
        jurisdiction_json: &str,
        provisions_jsonl: &str,
        constants_jsonl: &str,
        forks_jsonl: &str,
        evidence_jsonl: &str,
        version_diff_jsons: &[&str],
    ) -> Result<Self, EngineError> {
        let bundle = SliceBundle::from_texts(
            jurisdiction_json,
            provisions_jsonl,
            constants_jsonl,
            forks_jsonl,
            evidence_jsonl,
            version_diff_jsons,
        )?;
        let rule = Rule::parse_and_validate(rule_json, &bundle)?;
        let binding_index = rule
            .bindings
            .iter()
            .enumerate()
            .map(|(i, b)| (b.name.clone(), i))
            .collect();
        Ok(Self {
            bundle,
            rule,
            binding_index,
        })
    }

    pub fn evaluate_json_str(
        &self,
        facts_json: &str,
        date_str: &str,
        overrides_json: Option<&str>,
    ) -> Result<JsonValue, EngineError> {
        let facts_obj = match parse_strict_json_value(facts_json)? {
            JsonValue::Null => JsonMap::new(),
            JsonValue::Object(m) => m,
            _ => {
                return Err(EngineError::InvalidInput(
                    "facts must be a JSON object or null".into(),
                ));
            }
        };
        let overrides = match overrides_json.map(str::trim) {
            None | Some("" | "null") => EvalOverrides::default(),
            Some(s) => parse_strict_json(s)?,
        };
        self.evaluate(&facts_obj, Date::parse(date_str)?, &overrides)
    }

    pub fn evaluate(
        &self,
        raw_facts: &JsonMap<String, JsonValue>,
        eval_date: Date,
        overrides: &EvalOverrides,
    ) -> Result<JsonValue, EngineError> {
        let (inputs, subject, subject_assumed) = self.normalize_inputs(raw_facts)?;

        for (fid, bid) in &overrides.forks {
            let frec = self
                .bundle
                .forks
                .get(fid)
                .ok_or_else(|| EngineError::UnknownFork(fid.clone()))?;
            if !frec.branches.iter().any(|b| b.id == *bid) {
                return Err(EngineError::UnknownBranch {
                    fork_id: fid.clone(),
                    branch_id: bid.clone(),
                });
            }
        }

        let mut consts = self.bundle.constants.clone();
        let used_const_override = !overrides.constants.is_empty();
        for (cname, raw_val) in &overrides.constants {
            let existing = consts.get_mut(cname).ok_or_else(|| {
                EngineError::InvalidOverride(format!("unknown constant override '{cname}'"))
            })?;
            let (parsed_val, formatted_raw) = parse_constant_value(&existing.unit, raw_val)?;
            existing.value = parsed_val;
            existing.raw_value = formatted_raw;
            existing.overridden = true;
        }

        let mut proposal_acts = BTreeSet::new();
        let mut used_proposal = overrides.proposal;
        for pa in &overrides.proposal_acts {
            let max_eff = self
                .bundle
                .versions
                .act_max_effect_start
                .get(pa)
                .ok_or_else(|| {
                    EngineError::InvalidInput(format!(
                        "proposal_acts names unknown act or act with no version record: '{pa}'"
                    ))
                })?;
            if !matches!(max_eff, Some(d) if eval_date >= *d) {
                proposal_acts.insert(pa.clone());
                used_proposal = true;
            }
        }

        let inputs_trace: Vec<InputTraceEntry> = self
            .rule
            .inputs
            .iter()
            .map(|spec| InputTraceEntry {
                field: spec.name.clone(),
                value: value_to_input_json(inputs.get(&spec.name).unwrap_or(&Value::Null)),
                addresses: spec.addresses.clone(),
            })
            .collect();

        let empty_choices = BTreeMap::new();
        let used_fork_override = !overrides.forks.is_empty();

        if let Some(unm) = &self.rule.unmodeled {
            let mut ctx = EvalCtx::new(
                self,
                &inputs,
                eval_date,
                &consts,
                &proposal_acts,
                &empty_choices,
                true,
            );
            let cond = ctx.eval_bool(&unm.when)?;
            used_proposal |= ctx.used_proposal;
            if cond {
                let ghost_reasons =
                    build_ghost_reasons(used_proposal, used_fork_override || used_const_override, true);
                let extra = self
                    .rule
                    .outputs
                    .extra
                    .iter()
                    .map(|eo| (eo.name.clone(), eo.unmodeled_value.clone()))
                    .collect();
                return to_result_json(EvalResult {
                    subject,
                    subject_assumed,
                    working_answer: None,
                    computed: None,
                    ghost: !ghost_reasons.is_empty(),
                    ghost_reason: ghost_reasons.first().cloned(),
                    ghost_reasons,
                    regime: unm.regime.clone(),
                    date: eval_date.to_iso(),
                    extra,
                    active_forks: Vec::new(),
                    branch_evaluations: Vec::new(),
                    court_flags: Vec::new(),
                    trace: TraceOutput {
                        inputs: inputs_trace,
                        constants: ctx.used_constants,
                        steps: vec![StepTraceEntry {
                            step: unm.step.clone(),
                            value: None,
                            addresses: unm.addresses.clone(),
                            fork_id: None,
                            branch_id: None,
                        }],
                    },
                });
            }
        }

        let mut active_fork_ids = Vec::new();
        for fa in &self.rule.forks {
            let mut ctx = EvalCtx::new(
                self,
                &inputs,
                eval_date,
                &consts,
                &proposal_acts,
                &empty_choices,
                false,
            );
            let active = ctx.eval_bool(&fa.when)?;
            used_proposal |= ctx.used_proposal;
            if active {
                active_fork_ids.push(fa.fork_id.clone());
            }
        }

        let mut active_fork_states = Vec::new();
        let mut default_choices = BTreeMap::new();
        let mut has_level0_active = false;
        let mut has_unresolved_level0 = false;
        let mut court_flags = Vec::new();

        for fid in &active_fork_ids {
            let frec = self
                .bundle
                .forks
                .get(fid)
                .ok_or_else(|| EngineError::UnknownFork(fid.clone()))?;
            let fstate = evaluate_fork_on_date(
                frec,
                &self.bundle.evidence,
                &self.bundle.provisions_by_id,
                &self.bundle.jurisdiction,
                eval_date,
                &proposal_acts,
                &subject,
            )?;
            used_proposal |= fstate.closure_is_proposal;
            if let Some(obj) = fstate.court.as_ref().and_then(JsonValue::as_object) {
                let mut m = JsonMap::new();
                m.insert("fork_id".into(), JsonValue::String(fid.clone()));
                m.extend(obj.iter().map(|(k, v)| (k.clone(), v.clone())));
                court_flags.push(JsonValue::Object(m));
            }
            if fstate.support_level == 0 {
                has_level0_active = true;
            }
            let chosen = overrides
                .forks
                .get(fid)
                .cloned()
                .or_else(|| fstate.default_branch.clone());
            if let Some(ch) = &chosen {
                default_choices.insert(fid.clone(), ch.clone());
            } else {
                has_unresolved_level0 = true;
            }
            active_fork_states.push(ActiveForkOutput {
                id: fid.clone(),
                support_level: fstate.support_level,
                state: fstate.state,
                default_branch: fstate.default_branch,
                chosen_branch: chosen,
                provisions: fstate.provisions,
                evidence_active: fstate.evidence_active,
                closure: fstate.closure,
                court: fstate.court,
                owner_reviewed: fstate.owner_reviewed,
                canons: fstate.canons,
                branches: fstate.branches,
            });
        }

        let (computed, regime, extra, steps_trace, consts_trace) = if has_unresolved_level0 {
            let mut ctx = EvalCtx::new(
                self,
                &inputs,
                eval_date,
                &consts,
                &proposal_acts,
                &default_choices,
                false,
            );
            let regime = ctx.eval_string(
                self.rule.unresolved_regime.as_ref().unwrap_or(&self.rule.regime),
            )?;
            let mut extra = JsonMap::new();
            for eo in &self.rule.outputs.extra {
                let val = ctx.eval_expr(eo.unresolved_expr.as_ref().unwrap_or(&eo.expr))?;
                extra.insert(
                    eo.name.clone(),
                    format_output_value(&val, eo.output_type, eo.unit.as_deref())?,
                );
            }
            used_proposal |= ctx.used_proposal;
            let l0_addrs: BTreeSet<String> = active_fork_states
                .iter()
                .filter(|fs| fs.support_level == 0)
                .flat_map(|fs| fs.provisions.iter().cloned())
                .collect();
            let steps = vec![StepTraceEntry {
                step: "unresolved_level0_fork".into(),
                value: None,
                addresses: l0_addrs.into_iter().collect(),
                fork_id: None,
                branch_id: None,
            }];
            (None, regime, extra, steps, Vec::new())
        } else {
            let mut ctx = EvalCtx::new(
                self,
                &inputs,
                eval_date,
                &consts,
                &proposal_acts,
                &default_choices,
                true,
            );
            let mut extra = JsonMap::new();
            for eo in &self.rule.outputs.extra {
                let val = ctx.eval_expr(&eo.expr)?;
                extra.insert(
                    eo.name.clone(),
                    format_output_value(&val, eo.output_type, eo.unit.as_deref())?,
                );
            }
            let mut comp = JsonMap::new();
            for po in &self.rule.outputs.primary {
                let val = ctx.eval_expr(&po.expr)?;
                comp.insert(
                    po.name.clone(),
                    format_output_value(&val, po.output_type, po.unit.as_deref())?,
                );
            }
            let regime = ctx.eval_string(&self.rule.regime)?;
            used_proposal |= ctx.used_proposal;
            (Some(comp), regime, extra, ctx.steps, ctx.used_constants)
        };

        let overridden = used_fork_override || used_const_override;
        let ghost_reasons = build_ghost_reasons(used_proposal, overridden, has_level0_active);
        let ghost = !ghost_reasons.is_empty();

        let mut varying_forks = Vec::new();
        let mut fixed_closed = BTreeMap::new();
        for fs in &active_fork_states {
            if fs.state == "closed" && !overrides.forks.contains_key(&fs.id) {
                if let Some(def_b) = &fs.default_branch {
                    fixed_closed.insert(fs.id.clone(), def_b.clone());
                }
            } else {
                varying_forks.push((fs.id.clone(), fs.branches.clone()));
            }
        }

        let mut branch_evaluations = Vec::new();
        if varying_forks.is_empty() {
            if let Some(comp) = &computed {
                branch_evaluations.push(branch_eval_json(
                    &fixed_closed,
                    !ghost,
                    &self.rule.outputs.primary,
                    comp,
                    &ghost_reasons,
                ));
            }
        } else {
            for combo in cartesian_product(&varying_forks) {
                let mut combo_map = fixed_closed.clone();
                combo_map.extend(combo);
                let mut bctx = EvalCtx::new(
                    self,
                    &inputs,
                    eval_date,
                    &consts,
                    &proposal_acts,
                    &combo_map,
                    false,
                );
                let mut primary_vals = JsonMap::new();
                for po in &self.rule.outputs.primary {
                    let val = bctx.eval_expr(&po.expr)?;
                    primary_vals.insert(
                        po.name.clone(),
                        format_output_value(&val, po.output_type, po.unit.as_deref())?,
                    );
                }
                let is_def = !has_level0_active
                    && !ghost
                    && active_fork_states
                        .iter()
                        .all(|fs| combo_map.get(&fs.id) == fs.default_branch.as_ref());
                branch_evaluations.push(branch_eval_json(
                    &combo_map,
                    is_def,
                    &self.rule.outputs.primary,
                    &primary_vals,
                    &ghost_reasons,
                ));
            }
        }

        let working_answer = (!ghost).then(|| computed.clone()).flatten();
        to_result_json(EvalResult {
            subject,
            subject_assumed,
            working_answer,
            computed,
            ghost,
            ghost_reason: ghost_reasons.first().cloned(),
            ghost_reasons,
            regime,
            date: eval_date.to_iso(),
            extra,
            active_forks: active_fork_states,
            branch_evaluations,
            court_flags,
            trace: TraceOutput {
                inputs: inputs_trace,
                constants: consts_trace,
                steps: steps_trace,
            },
        })
    }

    fn normalize_inputs(
        &self,
        raw_facts: &JsonMap<String, JsonValue>,
    ) -> Result<(BTreeMap<String, Value>, String, bool), EngineError> {
        let declared: BTreeSet<&str> = self.rule.inputs.iter().map(|i| i.name.as_str()).collect();
        let unknown: Vec<&String> = raw_facts
            .keys()
            .filter(|k| !declared.contains(k.as_str()))
            .collect();
        if !unknown.is_empty() {
            return Err(EngineError::InvalidInput(format!(
                "unknown input field(s): {unknown:?}"
            )));
        }

        let mut normalized = BTreeMap::new();
        for spec in &self.rule.inputs {
            let raw = raw_facts.get(&spec.name).unwrap_or(&spec.default);
            normalized.insert(spec.name.clone(), parse_input_value(spec, raw)?);
        }

        let subj_spec = &self.rule.subjects;
        let caller_omitted = matches!(
            raw_facts.get(&subj_spec.input_field),
            None | Some(JsonValue::Null)
        );
        let (subject, subject_assumed) = if caller_omitted {
            subj_spec
                .inferred
                .iter()
                .find(|inf| matches!(normalized.get(&inf.when_input_true), Some(Value::Bool(true))))
                .map(|inf| (inf.subject.clone(), inf.assume_flag))
                .unwrap_or_else(|| (subj_spec.default.clone(), true))
        } else {
            let Some(Value::Str(s)) = normalized.get(&subj_spec.input_field) else {
                return Err(EngineError::InvalidInput(format!(
                    "subject field '{}' must be a string",
                    subj_spec.input_field
                )));
            };
            if !subj_spec.allowed.contains(s) {
                return Err(EngineError::InvalidInput(format!(
                    "unsupported subject '{s}'"
                )));
            }
            (s.clone(), false)
        };

        for sync in &subj_spec.sync_true_for_subject {
            if subject == sync.subject {
                normalized.insert(sync.input_field.clone(), Value::Bool(true));
            } else if matches!(normalized.get(&sync.input_field), Some(Value::Bool(true))) {
                return Err(EngineError::InvalidInput(format!(
                    "conflicting facts: subject '{subject}' with '{}=true'",
                    sync.input_field
                )));
            }
        }
        normalized.insert(subj_spec.input_field.clone(), Value::Str(subject.clone()));
        Ok((normalized, subject, subject_assumed))
    }
}

struct EvalCtx<'a> {
    engine: &'a Engine,
    inputs: &'a BTreeMap<String, Value>,
    eval_date: Date,
    consts: &'a BTreeMap<String, ParsedConstant>,
    proposal_acts: &'a BTreeSet<String>,
    branch_choices: &'a BTreeMap<String, String>,
    record_trace: bool,
    used_proposal: bool,
    memo: BTreeMap<usize, Value>,
    used_constants: Vec<ConstantTraceEntry>,
    used_constant_names: BTreeSet<String>,
    steps: Vec<StepTraceEntry>,
}

impl<'a> EvalCtx<'a> {
    fn new(
        engine: &'a Engine,
        inputs: &'a BTreeMap<String, Value>,
        eval_date: Date,
        consts: &'a BTreeMap<String, ParsedConstant>,
        proposal_acts: &'a BTreeSet<String>,
        branch_choices: &'a BTreeMap<String, String>,
        record_trace: bool,
    ) -> Self {
        Self {
            engine,
            inputs,
            eval_date,
            consts,
            proposal_acts,
            branch_choices,
            record_trace,
            used_proposal: false,
            memo: BTreeMap::new(),
            used_constants: Vec::new(),
            used_constant_names: BTreeSet::new(),
            steps: Vec::new(),
        }
    }

    fn push_step(
        &mut self,
        step: String,
        val: &Value,
        addresses: &[String],
        fork_id: Option<String>,
        branch_id: Option<String>,
    ) {
        if self.record_trace {
            self.steps.push(StepTraceEntry {
                step,
                value: val.to_trace_string(),
                addresses: addresses.to_vec(),
                fork_id,
                branch_id,
            });
        }
    }

    fn eval_list(&mut self, args: &[Expr]) -> Result<Vec<Value>, EngineError> {
        args.iter().map(|a| self.eval_expr(a)).collect()
    }

    fn eval_bool(&mut self, expr: &Expr) -> Result<bool, EngineError> {
        match self.eval_expr(expr)? {
            Value::Bool(b) => Ok(b),
            other => Err(EngineError::TypeMismatch(format!(
                "expected bool, got {}",
                other.type_name()
            ))),
        }
    }

    fn eval_date_expr(&mut self, expr: &Expr) -> Result<Date, EngineError> {
        match self.eval_expr(expr)? {
            Value::Date(d) => Ok(d),
            other => Err(EngineError::TypeMismatch(format!(
                "expected date, got {}",
                other.type_name()
            ))),
        }
    }

    fn eval_string(&mut self, expr: &Expr) -> Result<String, EngineError> {
        match self.eval_expr(expr)? {
            Value::Str(s) => Ok(s),
            other => Err(EngineError::TypeMismatch(format!(
                "expected string, got {}",
                other.type_name()
            ))),
        }
    }

    fn eval_expr(&mut self, expr: &Expr) -> Result<Value, EngineError> {
        let out = match &expr.kind {
            ExprKind::Literal { value } => literal_json_to_value(value)?,
            ExprKind::Input { name } => self
                .inputs
                .get(name)
                .cloned()
                .ok_or_else(|| EngineError::InvalidInput(format!("missing input '{name}'")))?,
            ExprKind::Const { name } => {
                let c = self
                    .consts
                    .get(name)
                    .ok_or_else(|| EngineError::UnknownConstant(name.clone()))?;
                if self.record_trace && self.used_constant_names.insert(name.clone()) {
                    self.used_constants.push(ConstantTraceEntry {
                        name: c.name.clone(),
                        value: c.raw_value.clone(),
                        unit: c.unit.clone(),
                        address: c.address.clone(),
                        overridden: c.overridden,
                    });
                }
                c.value.clone()
            }
            ExprKind::Ref { name } => {
                let &idx = self
                    .engine
                    .binding_index
                    .get(name)
                    .ok_or_else(|| EngineError::UnknownBinding(name.clone()))?;
                if let Some(cached) = self.memo.get(&idx) {
                    cached.clone()
                } else {
                    let val = self.eval_expr(&self.engine.rule.bindings[idx].expr)?;
                    self.memo.insert(idx, val.clone());
                    val
                }
            }
            ExprKind::EvalDate {} => Value::Date(self.eval_date),
            ExprKind::EffectStart { target } => {
                let info = self
                    .engine
                    .bundle
                    .versions
                    .targets
                    .get(target)
                    .ok_or_else(|| EngineError::UnknownVersionTarget(target.clone()))?;
                Value::Date(info.effect_start)
            }
            ExprKind::InEffect { target } => {
                let info = self
                    .engine
                    .bundle
                    .versions
                    .targets
                    .get(target)
                    .ok_or_else(|| EngineError::UnknownVersionTarget(target.clone()))?;
                let started = if self.eval_date >= info.effect_start {
                    true
                } else if self.proposal_acts.contains(&info.owning_act)
                    || self.proposal_acts.contains(target)
                {
                    self.used_proposal = true;
                    true
                } else {
                    false
                };
                if !started {
                    Value::Bool(false)
                } else {
                    let mut revoked = false;
                    if let Some(revs) = self.engine.bundle.versions.revocations.get(target) {
                        for r in revs {
                            if r.effect_start.is_some_and(|dt| self.eval_date >= dt) {
                                revoked = true;
                                break;
                            }
                            if self.proposal_acts.contains(&r.revoking_act) {
                                self.used_proposal = true;
                                revoked = true;
                                break;
                            }
                        }
                    }
                    Value::Bool(!revoked)
                }
            }
            ExprKind::Add { args } => add_values(&self.eval_list(args)?)?,
            ExprKind::Subtract { left, right } => {
                let l = self.eval_expr(left)?;
                let r = self.eval_expr(right)?;
                subtract_values(&l, &r)?
            }
            ExprKind::Multiply {
                left,
                right,
                rounding,
            } => {
                let l = self.eval_expr(left)?;
                let r = self.eval_expr(right)?;
                let prod = multiply_values(&l, &r, rounding.as_ref())?;
                if let Some(rspec) = rounding {
                    self.push_step(
                        "multiply_rounding".into(),
                        &prod,
                        std::slice::from_ref(&rspec.address),
                        None,
                        None,
                    );
                }
                prod
            }
            ExprKind::Min { args } => minmax_values(&self.eval_list(args)?, false)?,
            ExprKind::Max { args } => minmax_values(&self.eval_list(args)?, true)?,
            ExprKind::Compare { cmp, left, right } => {
                let l = self.eval_expr(left)?;
                let r = self.eval_expr(right)?;
                let b = match cmp {
                    CompareOp::Eq => equal_values(&l, &r)?,
                    CompareOp::Ne => !equal_values(&l, &r)?,
                    CompareOp::Lt => compare_values(&l, &r)? == Ordering::Less,
                    CompareOp::Le => compare_values(&l, &r)? != Ordering::Greater,
                    CompareOp::Gt => compare_values(&l, &r)? == Ordering::Greater,
                    CompareOp::Ge => compare_values(&l, &r)? != Ordering::Less,
                };
                Value::Bool(b)
            }
            ExprKind::And { args } => {
                let mut res = true;
                for a in args {
                    if !self.eval_bool(a)? {
                        res = false;
                        break;
                    }
                }
                Value::Bool(res)
            }
            ExprKind::Or { args } => {
                let mut res = false;
                for a in args {
                    if self.eval_bool(a)? {
                        res = true;
                        break;
                    }
                }
                Value::Bool(res)
            }
            ExprKind::Not { arg } => Value::Bool(!self.eval_bool(arg)?),
            ExprKind::IsNull { arg } => Value::Bool(matches!(self.eval_expr(arg)?, Value::Null)),
            ExprKind::Contains { collection, item } => {
                let col = self.eval_expr(collection)?;
                let it = self.eval_string(item)?;
                match col {
                    Value::StrList(xs) => Value::Bool(xs.iter().any(|s| s == &it)),
                    other => {
                        return Err(EngineError::TypeMismatch(format!(
                            "contains expects string_list, got {}",
                            other.type_name()
                        )));
                    }
                }
            }
            ExprKind::ContainsAny { collection, items } => {
                match (self.eval_expr(collection)?, self.eval_expr(items)?) {
                    (Value::StrList(xs), Value::StrList(ys)) => {
                        Value::Bool(xs.iter().any(|x| ys.contains(x)))
                    }
                    (a, b) => {
                        return Err(EngineError::TypeMismatch(format!(
                            "contains_any expects (string_list, string_list), got ({}, {})",
                            a.type_name(),
                            b.type_name()
                        )));
                    }
                }
            }
            ExprKind::Count { collection } => match self.eval_expr(collection)? {
                Value::StrList(xs) => Value::Int(xs.len() as i128),
                other => {
                    return Err(EngineError::TypeMismatch(format!(
                        "count expects string_list, got {}",
                        other.type_name()
                    )));
                }
            },
            ExprKind::If {
                cond,
                then,
                else_branch,
            } => {
                if self.eval_bool(cond)? {
                    self.eval_expr(then)?
                } else {
                    self.eval_expr(else_branch)?
                }
            }
            ExprKind::Lookup {
                key,
                table,
                default,
            } => {
                let k = self.eval_string(key)?;
                if let Some(target) = table.get(&k) {
                    self.eval_expr(target)?
                } else if let Some(def) = default {
                    self.eval_expr(def)?
                } else {
                    return Err(EngineError::LookupMiss(k));
                }
            }
            ExprKind::Schedule {
                date,
                steps,
                default,
            } => {
                let d = self.eval_date_expr(date)?;
                let mut matched = None;
                for st in steps {
                    let from_ok = match &st.from {
                        Some(fr) => d >= self.eval_date_expr(fr)?,
                        None => true,
                    };
                    let until_ok = match &st.until {
                        Some(un) => d <= self.eval_date_expr(un)?,
                        None => true,
                    };
                    if from_ok && until_ok {
                        let v = self.eval_expr(&st.value)?;
                        if !st.addresses.is_empty() {
                            self.push_step("schedule_step".into(), &v, &st.addresses, None, None);
                        }
                        matched = Some(v);
                        break;
                    }
                }
                match matched {
                    Some(v) => v,
                    None => match default {
                        Some(def) => self.eval_expr(def)?,
                        None => return Err(EngineError::ScheduleMiss(d.to_iso())),
                    },
                }
            }
            ExprKind::Fork { fork_id, branches } => {
                let branch_id = self.branch_choices.get(fork_id).ok_or_else(|| {
                    EngineError::Evaluation(format!(
                        "no branch selected for active fork '{fork_id}'"
                    ))
                })?;
                let branch_expr = branches.get(branch_id).ok_or_else(|| {
                    EngineError::UnknownBranch {
                        fork_id: fork_id.clone(),
                        branch_id: branch_id.clone(),
                    }
                })?;
                let val = self.eval_expr(branch_expr)?;
                let mut combined = Vec::new();
                for a in expr.addresses.iter().chain(&branch_expr.addresses) {
                    if !combined.contains(a) {
                        combined.push(a.clone());
                    }
                }
                let label = branch_expr
                    .step
                    .as_deref()
                    .or(expr.step.as_deref())
                    .unwrap_or(fork_id.as_str())
                    .to_string();
                self.push_step(
                    label,
                    &val,
                    &combined,
                    Some(fork_id.clone()),
                    Some(branch_id.clone()),
                );
                return Ok(val);
            }
        };

        let step_name = expr
            .step
            .as_deref()
            .unwrap_or_else(|| expr.kind.op_name())
            .to_string();
        self.push_step(step_name, &out, &expr.addresses, None, None);
        Ok(out)
    }
}

fn branch_eval_json(
    choices: &BTreeMap<String, String>,
    is_default: bool,
    primary_specs: &[crate::rule::PrimaryOutputSpec],
    values: &JsonMap<String, JsonValue>,
    ghost_reasons: &[String],
) -> JsonValue {
    let mut entry = JsonMap::new();
    entry.insert(
        "fork_choices".into(),
        JsonValue::Object(
            choices
                .iter()
                .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
                .collect(),
        ),
    );
    entry.insert("is_default".into(), JsonValue::Bool(is_default));
    for po in primary_specs {
        if let Some(v) = values.get(&po.name) {
            entry.insert(po.name.clone(), v.clone());
        }
    }
    entry.insert("ghost".into(), JsonValue::Bool(!ghost_reasons.is_empty()));
    entry.insert(
        "ghost_reason".into(),
        ghost_reasons
            .first()
            .map(|s| JsonValue::String(s.clone()))
            .unwrap_or(JsonValue::Null),
    );
    entry.insert(
        "ghost_reasons".into(),
        JsonValue::Array(
            ghost_reasons
                .iter()
                .map(|s| JsonValue::String(s.clone()))
                .collect(),
        ),
    );
    JsonValue::Object(entry)
}

fn to_result_json(result: EvalResult) -> Result<JsonValue, EngineError> {
    serde_json::to_value(result).map_err(|e| EngineError::Evaluation(e.to_string()))
}

fn literal_json_to_value(v: &JsonValue) -> Result<Value, EngineError> {
    match v {
        JsonValue::Null => Ok(Value::Null),
        JsonValue::Bool(b) => Ok(Value::Bool(*b)),
        JsonValue::Number(n) => Ok(Value::Int(i128::from(
            n.as_i64()
                .ok_or_else(|| EngineError::NonIntegerJsonNumber(n.to_string()))?,
        ))),
        JsonValue::String(s) => Ok(Value::Str(s.clone())),
        JsonValue::Array(items) => {
            let xs = items
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| EngineError::InvalidRule("list literal must contain strings".into()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Value::StrList(xs))
        }
        _ => Err(EngineError::InvalidRule("invalid literal value".into())),
    }
}

fn parse_input_value(spec: &InputSpec, raw: &JsonValue) -> Result<Value, EngineError> {
    if raw.is_null() {
        return if spec.nullable {
            Ok(Value::Null)
        } else {
            Err(EngineError::InvalidInput(format!(
                "input '{}' cannot be null",
                spec.name
            )))
        };
    }
    match spec.input_type {
        InputType::Bool => raw
            .as_bool()
            .map(Value::Bool)
            .ok_or_else(|| EngineError::InvalidInput(format!("input '{}' expects boolean", spec.name))),
        InputType::Int => match raw {
            JsonValue::Number(n) => Ok(Value::Int(i128::from(
                n.as_i64()
                    .ok_or_else(|| EngineError::NonIntegerJsonNumber(n.to_string()))?,
            ))),
            _ => Err(EngineError::InvalidInput(format!(
                "input '{}' expects integer",
                spec.name
            ))),
        },
        InputType::Date => match raw {
            JsonValue::String(s) => Ok(Value::Date(Date::parse(s)?)),
            _ => Err(EngineError::InvalidInput(format!(
                "input '{}' expects ISO date string",
                spec.name
            ))),
        },
        InputType::String => match raw {
            JsonValue::String(s) => {
                if spec.allowed.as_ref().is_some_and(|a| !a.contains(s)) {
                    return Err(EngineError::InvalidInput(format!(
                        "unsupported value '{s}' for input '{}'",
                        spec.name
                    )));
                }
                Ok(Value::Str(s.clone()))
            }
            _ => Err(EngineError::InvalidInput(format!(
                "input '{}' expects string",
                spec.name
            ))),
        },
        InputType::StringList => match raw {
            JsonValue::Array(items) => {
                let mut set = BTreeSet::new();
                for item in items {
                    let s = item.as_str().ok_or_else(|| {
                        EngineError::InvalidInput(format!(
                            "input '{}' elements must be strings",
                            spec.name
                        ))
                    })?;
                    if spec
                        .allowed
                        .as_ref()
                        .is_some_and(|a| !a.iter().any(|x| x == s))
                    {
                        return Err(EngineError::InvalidInput(format!(
                            "unsupported value '{s}' in input '{}'",
                            spec.name
                        )));
                    }
                    set.insert(s.to_string());
                }
                Ok(Value::StrList(set.into_iter().collect()))
            }
            _ => Err(EngineError::InvalidInput(format!(
                "input '{}' expects list of strings",
                spec.name
            ))),
        },
    }
}

fn value_to_input_json(v: &Value) -> JsonValue {
    match v {
        Value::Null => JsonValue::Null,
        Value::Bool(b) => JsonValue::Bool(*b),
        Value::Int(n) => i64::try_from(*n)
            .map(|i| JsonValue::Number(i.into()))
            .unwrap_or_else(|_| JsonValue::String(n.to_string())),
        Value::Date(d) => JsonValue::String(d.to_iso()),
        Value::Str(s) => JsonValue::String(s.clone()),
        Value::StrList(xs) => {
            JsonValue::Array(xs.iter().map(|s| JsonValue::String(s.clone())).collect())
        }
        Value::Amount { minor, .. } => JsonValue::String(format_minor_units(*minor)),
        Value::Ratio(r) => JsonValue::String(r.to_string()),
    }
}

fn format_output_value(
    val: &Value,
    expected_type: OutputType,
    expected_unit: Option<&str>,
) -> Result<JsonValue, EngineError> {
    match expected_type {
        OutputType::Amount => match val {
            Value::Amount { minor, unit } => {
                if let Some(exp) = expected_unit {
                    if unit != exp {
                        return Err(EngineError::UnitMismatch {
                            left: exp.to_string(),
                            right: unit.clone(),
                        });
                    }
                }
                Ok(JsonValue::String(format_minor_units(*minor)))
            }
            Value::Int(0) => Ok(JsonValue::String("0.00".into())),
            other => Err(EngineError::TypeMismatch(format!(
                "expected amount output, got {}",
                other.type_name()
            ))),
        },
        OutputType::Int => match val {
            Value::Int(n) => {
                let i = i64::try_from(*n)
                    .map_err(|_| EngineError::ArithmeticOverflow("int output overflow".into()))?;
                Ok(JsonValue::Number(i.into()))
            }
            other => Err(EngineError::TypeMismatch(format!(
                "expected int output, got {}",
                other.type_name()
            ))),
        },
        OutputType::Bool => match val {
            Value::Bool(b) => Ok(JsonValue::Bool(*b)),
            other => Err(EngineError::TypeMismatch(format!(
                "expected bool output, got {}",
                other.type_name()
            ))),
        },
        OutputType::String => match val {
            Value::Str(s) => Ok(JsonValue::String(s.clone())),
            other => Err(EngineError::TypeMismatch(format!(
                "expected string output, got {}",
                other.type_name()
            ))),
        },
    }
}

fn build_ghost_reasons(proposal: bool, overridden: bool, unsupported: bool) -> Vec<String> {
    let mut reasons = Vec::new();
    if proposal {
        reasons.push("proposal".into());
    }
    if overridden {
        reasons.push("override".into());
    }
    if unsupported {
        reasons.push("unsupported".into());
    }
    reasons
}

fn cartesian_product(axes: &[(String, Vec<String>)]) -> Vec<Vec<(String, String)>> {
    let mut acc = vec![Vec::new()];
    for (fid, branches) in axes {
        let mut next = Vec::with_capacity(acc.len() * branches.len());
        for prefix in &acc {
            for b in branches {
                let mut row = prefix.clone();
                row.push((fid.clone(), b.clone()));
                next.push(row);
            }
        }
        acc = next;
    }
    acc
}
