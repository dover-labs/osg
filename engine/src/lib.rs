#![forbid(unsafe_code)]
#![deny(
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::float_cmp_const
)]

pub mod data;
pub mod error;
pub mod eval;
pub mod fork_eval;
pub mod rule;
pub mod strict_json;
pub mod types;

pub use data::SliceBundle;
pub use error::EngineError;
pub use eval::{Engine, EvalOverrides};
pub use rule::{Rule, SUPPORTED_FORMAT_VERSION};
pub use types::{Date, Ratio, RoundingMode, RoundingSpec, Value};
