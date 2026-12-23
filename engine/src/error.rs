use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    NonIntegerJsonNumber(String),
    JsonParse(String),
    InvalidRule(String),
    InvalidData(String),
    InvalidDate(String),
    InvalidNumber(String),
    InvalidInput(String),
    InvalidOverride(String),
    CyclicOrForwardBinding { binding: String, target: String },
    UnknownBinding(String),
    UnknownConstant(String),
    UnknownFork(String),
    UnknownBranch { fork_id: String, branch_id: String },
    UnknownVersionTarget(String),
    UnitMismatch { left: String, right: String },
    TypeMismatch(String),
    NonExactDivision { numerator: i128, denominator: i128 },
    ArithmeticOverflow(String),
    LookupMiss(String),
    ScheduleMiss(String),
    Evaluation(String),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonIntegerJsonNumber(tok) => {
                write!(f, "non-integer JSON number token is forbidden: {tok}")
            }
            Self::JsonParse(msg) => write!(f, "JSON parse error: {msg}"),
            Self::InvalidRule(msg) => write!(f, "invalid rule: {msg}"),
            Self::InvalidData(msg) => write!(f, "invalid data: {msg}"),
            Self::InvalidDate(msg) => write!(f, "invalid date: {msg}"),
            Self::InvalidNumber(msg) => write!(f, "invalid number: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::InvalidOverride(msg) => write!(f, "invalid override: {msg}"),
            Self::CyclicOrForwardBinding { binding, target } => {
                write!(
                    f,
                    "binding '{binding}' references non-preceding binding '{target}'"
                )
            }
            Self::UnknownBinding(name) => write!(f, "unknown binding reference: '{name}'"),
            Self::UnknownConstant(name) => write!(f, "unknown constant: '{name}'"),
            Self::UnknownFork(id) => write!(f, "unknown fork: '{id}'"),
            Self::UnknownBranch { fork_id, branch_id } => {
                write!(f, "unknown branch '{branch_id}' for fork '{fork_id}'")
            }
            Self::UnknownVersionTarget(target) => {
                write!(f, "no version diff effect_start found for target '{target}'")
            }
            Self::UnitMismatch { left, right } => {
                write!(f, "unit mismatch between '{left}' and '{right}'")
            }
            Self::TypeMismatch(msg) => write!(f, "type mismatch: {msg}"),
            Self::NonExactDivision {
                numerator,
                denominator,
            } => write!(
                f,
                "non-exact product ({numerator} / {denominator}) without explicit rounding mode and address"
            ),
            Self::ArithmeticOverflow(msg) => write!(f, "arithmetic overflow: {msg}"),
            Self::LookupMiss(msg) => write!(f, "lookup key not found: {msg}"),
            Self::ScheduleMiss(msg) => write!(f, "schedule matched no step: {msg}"),
            Self::Evaluation(msg) => write!(f, "evaluation error: {msg}"),
        }
    }
}

impl std::error::Error for EngineError {}
