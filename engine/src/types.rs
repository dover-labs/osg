use std::cmp::Ordering;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::EngineError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

impl Date {
    pub fn parse(s: &str) -> Result<Self, EngineError> {
        let b = s.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return Err(EngineError::InvalidDate(format!(
                "expected YYYY-MM-DD, got '{s}'"
            )));
        }
        let year: i32 = s[0..4]
            .parse()
            .map_err(|_| EngineError::InvalidDate(format!("invalid year in '{s}'")))?;
        let month: u8 = s[5..7]
            .parse()
            .map_err(|_| EngineError::InvalidDate(format!("invalid month in '{s}'")))?;
        let day: u8 = s[8..10]
            .parse()
            .map_err(|_| EngineError::InvalidDate(format!("invalid day in '{s}'")))?;
        if !(1..=12).contains(&month) {
            return Err(EngineError::InvalidDate(format!(
                "month out of range in '{s}'"
            )));
        }
        let max_day = days_in_month(year, month);
        if day < 1 || day > max_day {
            return Err(EngineError::InvalidDate(format!(
                "day out of range in '{s}'"
            )));
        }
        Ok(Self { year, month, day })
    }

    pub fn to_iso(self) -> String {
        self.to_string()
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ratio {
    pub num: i128,
    pub den: i128,
}

impl Ratio {
    pub fn new(num: i128, den: i128) -> Result<Self, EngineError> {
        if den == 0 {
            return Err(EngineError::InvalidNumber(
                "ratio denominator cannot be zero".into(),
            ));
        }
        let (n, d) = if den < 0 {
            (
                num.checked_neg()
                    .ok_or_else(|| EngineError::ArithmeticOverflow("ratio negation".into()))?,
                den.checked_neg()
                    .ok_or_else(|| EngineError::ArithmeticOverflow("ratio negation".into()))?,
            )
        } else {
            (num, den)
        };
        let g = i128::try_from(gcd_u128(n.unsigned_abs(), d.unsigned_abs()))
            .map_err(|_| EngineError::ArithmeticOverflow("ratio gcd".into()))?;
        Ok(Self {
            num: n / g,
            den: d / g,
        })
    }

    pub fn parse_decimal(s: &str) -> Result<Self, EngineError> {
        let (neg, whole, frac) = split_signed_decimal(s, "decimal ratio")?;
        let (combined, frac_len) = match frac {
            Some(f) => (format!("{whole}{f}"), f.len()),
            None => (whole.to_string(), 0),
        };
        let mag: i128 = combined
            .parse()
            .map_err(|_| EngineError::InvalidNumber(format!("ratio overflow '{s}'")))?;
        let num = if neg {
            mag.checked_neg()
                .ok_or_else(|| EngineError::ArithmeticOverflow("ratio sign".into()))?
        } else {
            mag
        };
        Self::new(num, pow10_i128(frac_len)?)
    }

    pub fn mul_ratio(self, rhs: Self) -> Result<Self, EngineError> {
        let num = self
            .num
            .checked_mul(rhs.num)
            .ok_or_else(|| EngineError::ArithmeticOverflow("ratio multiply num".into()))?;
        let den = self
            .den
            .checked_mul(rhs.den)
            .ok_or_else(|| EngineError::ArithmeticOverflow("ratio multiply den".into()))?;
        Self::new(num, den)
    }

    pub fn cmp_exact(self, rhs: Self) -> Result<Ordering, EngineError> {
        let lhs = self
            .num
            .checked_mul(rhs.den)
            .ok_or_else(|| EngineError::ArithmeticOverflow("ratio compare".into()))?;
        let rhs = rhs
            .num
            .checked_mul(self.den)
            .ok_or_else(|| EngineError::ArithmeticOverflow("ratio compare".into()))?;
        Ok(lhs.cmp(&rhs))
    }
}

impl fmt::Display for Ratio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.den == 1 {
            write!(f, "{}", self.num)
        } else {
            write!(f, "{}/{}", self.num, self.den)
        }
    }
}

fn split_signed_decimal<'a>(
    s: &'a str,
    label: &str,
) -> Result<(bool, &'a str, Option<&'a str>), EngineError> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(EngineError::InvalidNumber(format!("empty {label} string")));
    }
    let (neg, rest) = if let Some(r) = trimmed.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix('+') {
        (false, r)
    } else {
        (false, trimmed)
    };
    let (whole, frac) = match rest.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (rest, None),
    };
    let is_digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if !is_digits(whole) || frac.is_some_and(|f| !is_digits(f)) {
        return Err(EngineError::InvalidNumber(format!("invalid {label} '{s}'")));
    }
    Ok((neg, whole, frac))
}

pub fn parse_amount_minor_units(s: &str) -> Result<i128, EngineError> {
    let (neg, whole_str, frac_str) = split_signed_decimal(s, "amount string")?;
    let whole: i128 = whole_str
        .parse()
        .map_err(|_| EngineError::InvalidNumber(format!("amount overflow '{s}'")))?;
    let frac: i128 = match frac_str {
        None => 0,
        Some(f) if f.len() == 1 => {
            f.parse::<i128>()
                .map_err(|_| EngineError::InvalidNumber(format!("invalid fraction '{s}'")))?
                * 10
        }
        Some(f) if f.len() == 2 => f
            .parse()
            .map_err(|_| EngineError::InvalidNumber(format!("invalid fraction '{s}'")))?,
        Some(_) => {
            return Err(EngineError::InvalidNumber(format!(
                "amount '{s}' has more than 2 decimal places"
            )));
        }
    };
    let scaled = whole
        .checked_mul(100)
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(|| EngineError::ArithmeticOverflow(format!("amount overflow '{s}'")))?;
    if neg {
        scaled
            .checked_neg()
            .ok_or_else(|| EngineError::ArithmeticOverflow(format!("amount negation '{s}'")))
    } else {
        Ok(scaled)
    }
}

pub fn format_minor_units(minor: i128) -> String {
    let abs = minor.unsigned_abs();
    let sign = if minor < 0 { "-" } else { "" };
    format!("{sign}{}.{:02}", abs / 100, abs % 100)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoundingMode {
    HalfUp,
    Floor,
    Ceiling,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoundingSpec {
    pub mode: RoundingMode,
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Int(i128),
    Amount { minor: i128, unit: String },
    Ratio(Ratio),
    Date(Date),
    Bool(bool),
    Str(String),
    StrList(Vec<String>),
    Null,
}

impl Value {
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Int(_) => "int",
            Self::Amount { .. } => "amount",
            Self::Ratio(_) => "ratio",
            Self::Date(_) => "date",
            Self::Bool(_) => "bool",
            Self::Str(_) => "string",
            Self::StrList(_) => "string_list",
            Self::Null => "null",
        }
    }

    pub fn to_trace_string(&self) -> Option<String> {
        match self {
            Self::Int(n) => Some(n.to_string()),
            Self::Amount { minor, .. } => Some(format_minor_units(*minor)),
            Self::Ratio(r) => Some(r.to_string()),
            Self::Date(d) => Some(d.to_iso()),
            Self::Bool(b) => Some(b.to_string()),
            Self::Str(s) => Some(s.clone()),
            Self::StrList(xs) => Some(xs.join(",")),
            Self::Null => None,
        }
    }
}

fn common_amount_unit(values: &[Value]) -> Result<Option<&str>, EngineError> {
    let mut unit: Option<&str> = None;
    for v in values {
        if let Value::Amount { unit: u, .. } = v {
            match unit {
                Some(prev) if prev != u => {
                    return Err(EngineError::UnitMismatch {
                        left: prev.to_string(),
                        right: u.clone(),
                    });
                }
                None => unit = Some(u.as_str()),
                _ => {}
            }
        }
    }
    Ok(unit)
}

pub fn add_values(values: &[Value]) -> Result<Value, EngineError> {
    if values.len() < 2 {
        return Err(EngineError::Evaluation(
            "add requires at least 2 operands".into(),
        ));
    }
    if let Some(unit) = common_amount_unit(values)? {
        let mut total: i128 = 0;
        for v in values {
            let addend = match v {
                Value::Amount { minor, .. } => *minor,
                Value::Int(0) => 0,
                Value::Int(_) => {
                    return Err(EngineError::TypeMismatch(
                        "cannot add non-zero integer to amount".into(),
                    ));
                }
                other => {
                    return Err(EngineError::TypeMismatch(format!(
                        "add does not support {}",
                        other.type_name()
                    )));
                }
            };
            total = total
                .checked_add(addend)
                .ok_or_else(|| EngineError::ArithmeticOverflow("amount add".into()))?;
        }
        return Ok(Value::Amount {
            minor: total,
            unit: unit.to_string(),
        });
    }
    let mut total: i128 = 0;
    for v in values {
        let Value::Int(n) = v else {
            return Err(EngineError::TypeMismatch(format!(
                "add does not support {}",
                v.type_name()
            )));
        };
        total = total
            .checked_add(*n)
            .ok_or_else(|| EngineError::ArithmeticOverflow("integer add".into()))?;
    }
    Ok(Value::Int(total))
}

pub fn subtract_values(left: &Value, right: &Value) -> Result<Value, EngineError> {
    match (left, right) {
        (Value::Int(a), Value::Int(b)) => a
            .checked_sub(*b)
            .map(Value::Int)
            .ok_or_else(|| EngineError::ArithmeticOverflow("integer subtract".into())),
        (
            Value::Amount {
                minor: a,
                unit: u1,
            },
            Value::Amount {
                minor: b,
                unit: u2,
            },
        ) => {
            if u1 != u2 {
                return Err(EngineError::UnitMismatch {
                    left: u1.clone(),
                    right: u2.clone(),
                });
            }
            let minor = a
                .checked_sub(*b)
                .ok_or_else(|| EngineError::ArithmeticOverflow("amount subtract".into()))?;
            Ok(Value::Amount {
                minor,
                unit: u1.clone(),
            })
        }
        (Value::Amount { minor, unit }, Value::Int(0)) => Ok(Value::Amount {
            minor: *minor,
            unit: unit.clone(),
        }),
        (Value::Int(0), Value::Amount { minor, unit }) => Ok(Value::Amount {
            minor: minor
                .checked_neg()
                .ok_or_else(|| EngineError::ArithmeticOverflow("amount negate".into()))?,
            unit: unit.clone(),
        }),
        _ => Err(EngineError::TypeMismatch(format!(
            "cannot subtract {} and {}",
            left.type_name(),
            right.type_name()
        ))),
    }
}

pub fn multiply_values(
    left: &Value,
    right: &Value,
    rounding: Option<&RoundingSpec>,
) -> Result<Value, EngineError> {
    match (left, right) {
        (Value::Int(a), Value::Int(b)) => a
            .checked_mul(*b)
            .map(Value::Int)
            .ok_or_else(|| EngineError::ArithmeticOverflow("integer multiply".into())),
        (Value::Amount { minor, unit }, Value::Int(k))
        | (Value::Int(k), Value::Amount { minor, unit }) => Ok(Value::Amount {
            minor: minor
                .checked_mul(*k)
                .ok_or_else(|| EngineError::ArithmeticOverflow("amount*int multiply".into()))?,
            unit: unit.clone(),
        }),
        (Value::Ratio(a), Value::Ratio(b)) => Ok(Value::Ratio(a.mul_ratio(*b)?)),
        (Value::Amount { minor, unit }, Value::Ratio(r))
        | (Value::Ratio(r), Value::Amount { minor, unit }) => Ok(Value::Amount {
            minor: scale_by_ratio(*minor, *r, rounding)?,
            unit: unit.clone(),
        }),
        (Value::Int(0), Value::Ratio(_)) | (Value::Ratio(_), Value::Int(0)) => Ok(Value::Int(0)),
        _ => Err(EngineError::TypeMismatch(format!(
            "cannot multiply {} and {}",
            left.type_name(),
            right.type_name()
        ))),
    }
}

fn scale_by_ratio(
    minor: i128,
    ratio: Ratio,
    rounding: Option<&RoundingSpec>,
) -> Result<i128, EngineError> {
    let prod = minor
        .checked_mul(ratio.num)
        .ok_or_else(|| EngineError::ArithmeticOverflow("amount*ratio multiply".into()))?;
    let den = ratio.den;
    let rem = prod % den;
    if rem == 0 {
        return Ok(prod / den);
    }
    let Some(spec) = rounding else {
        return Err(EngineError::NonExactDivision {
            numerator: prod,
            denominator: den,
        });
    };
    let quot = prod / den;
    let delta = match spec.mode {
        RoundingMode::HalfUp => {
            let twice_rem = rem
                .unsigned_abs()
                .checked_mul(2)
                .ok_or_else(|| EngineError::ArithmeticOverflow("half_up rounding".into()))?;
            if twice_rem >= den.unsigned_abs() {
                if prod >= 0 { 1 } else { -1 }
            } else {
                0
            }
        }
        RoundingMode::Floor => if prod < 0 { -1 } else { 0 },
        RoundingMode::Ceiling => if prod > 0 { 1 } else { 0 },
    };
    quot.checked_add(delta)
        .ok_or_else(|| EngineError::ArithmeticOverflow("ratio rounding".into()))
}

fn pick_ord<T: Ord>(cur: Option<T>, next: T, take_max: bool) -> T {
    match cur {
        None => next,
        Some(a) if take_max => a.max(next),
        Some(a) => a.min(next),
    }
}

pub fn minmax_values(values: &[Value], take_max: bool) -> Result<Value, EngineError> {
    if values.len() < 2 {
        return Err(EngineError::Evaluation(
            "min/max requires at least 2 operands".into(),
        ));
    }
    if let Some(unit) = common_amount_unit(values)? {
        let mut best = None;
        for v in values {
            let minor = match v {
                Value::Amount { minor, .. } => *minor,
                Value::Int(0) => 0,
                other => {
                    return Err(EngineError::TypeMismatch(format!(
                        "cannot mix amount with {} in min/max",
                        other.type_name()
                    )));
                }
            };
            best = Some(pick_ord(best, minor, take_max));
        }
        return Ok(Value::Amount {
            minor: best.unwrap_or(0),
            unit: unit.to_string(),
        });
    }
    match &values[0] {
        Value::Int(_) => {
            let mut best = None;
            for v in values {
                let Value::Int(n) = v else {
                    return Err(EngineError::TypeMismatch(format!(
                        "expected int in min/max, got {}",
                        v.type_name()
                    )));
                };
                best = Some(pick_ord(best, *n, take_max));
            }
            Ok(Value::Int(best.unwrap_or(0)))
        }
        Value::Date(_) => {
            let mut best = None;
            for v in values {
                let Value::Date(d) = v else {
                    return Err(EngineError::TypeMismatch(format!(
                        "expected date in min/max, got {}",
                        v.type_name()
                    )));
                };
                best = Some(pick_ord(best, *d, take_max));
            }
            Ok(Value::Date(best.expect("at least 2 values")))
        }
        other => Err(EngineError::TypeMismatch(format!(
            "min/max does not support {}",
            other.type_name()
        ))),
    }
}

pub fn compare_values(left: &Value, right: &Value) -> Result<Ordering, EngineError> {
    match (left, right) {
        (Value::Int(a), Value::Int(b)) => Ok(a.cmp(b)),
        (
            Value::Amount {
                minor: a,
                unit: u1,
            },
            Value::Amount {
                minor: b,
                unit: u2,
            },
        ) => {
            if u1 != u2 {
                return Err(EngineError::UnitMismatch {
                    left: u1.clone(),
                    right: u2.clone(),
                });
            }
            Ok(a.cmp(b))
        }
        (Value::Amount { minor, .. }, Value::Int(0)) => Ok(minor.cmp(&0)),
        (Value::Int(0), Value::Amount { minor, .. }) => Ok(0i128.cmp(minor)),
        (Value::Ratio(a), Value::Ratio(b)) => a.cmp_exact(*b),
        (Value::Date(a), Value::Date(b)) => Ok(a.cmp(b)),
        (Value::Str(a), Value::Str(b)) => Ok(a.cmp(b)),
        _ => Err(EngineError::TypeMismatch(format!(
            "cannot order {} and {}",
            left.type_name(),
            right.type_name()
        ))),
    }
}

pub fn equal_values(left: &Value, right: &Value) -> Result<bool, EngineError> {
    match (left, right) {
        (Value::Bool(a), Value::Bool(b)) => Ok(a == b),
        (Value::Null, Value::Null) => Ok(true),
        (Value::Null, _) | (_, Value::Null) => Ok(false),
        _ => Ok(compare_values(left, right)? == Ordering::Equal),
    }
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a.max(1)
}

fn pow10_i128(exp: usize) -> Result<i128, EngineError> {
    let mut acc: i128 = 1;
    for _ in 0..exp {
        acc = acc
            .checked_mul(10)
            .ok_or_else(|| EngineError::ArithmeticOverflow("pow10 overflow".into()))?;
    }
    Ok(acc)
}
