#![forbid(unsafe_code)]
#![deny(
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::float_cmp_const
)]

use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Deserialize;
use serde_json::{Map as JsonMap, Value as JsonValue};

use osg_engine::strict_json::parse_strict_json;
use osg_engine::{Date, Engine, EvalOverrides};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchRequest {
    #[serde(default)]
    facts: JsonMap<String, JsonValue>,
    date: String,
    #[serde(default)]
    overrides: EvalOverrides,
}

const USAGE: &str = "Usage:\n  osg-engine eval --slice <dir> --jurisdiction <file> --date <YYYY-MM-DD> [--facts <json|@file>] [--overrides <json|@file>]\n  osg-engine batch --slice <dir> --jurisdiction <file>";

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("failed reading {}: {e}", path.display()))
}

fn load_engine_from_dir(slice_dir: &Path, jurisdiction_path: &Path) -> Result<Engine, String> {
    let rule = read_text(&slice_dir.join("rule.json"))?;
    let jur = read_text(jurisdiction_path)?;
    let provs = read_text(&slice_dir.join("provisions.jsonl"))?;
    let consts = read_text(&slice_dir.join("constants.jsonl"))?;
    let forks = read_text(&slice_dir.join("forks.jsonl"))?;
    let ev = read_text(&slice_dir.join("evidence.jsonl"))?;

    let mut version_paths = Vec::new();
    let versions_dir = slice_dir.join("versions");
    if versions_dir.is_dir() {
        for entry in fs::read_dir(&versions_dir).map_err(|e| format!("failed reading versions dir: {e}"))? {
            let path = entry.map_err(|e| format!("dir entry error: {e}"))?.path();
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                version_paths.push(path);
            }
        }
    }
    version_paths.sort();
    let version_texts: Vec<String> = version_paths
        .iter()
        .map(|p| read_text(p))
        .collect::<Result<_, _>>()?;
    let version_refs: Vec<&str> = version_texts.iter().map(String::as_str).collect();

    Engine::from_texts(&rule, &jur, &provs, &consts, &forks, &ev, &version_refs)
        .map_err(|e| e.to_string())
}

fn read_inline_or_file(arg: &str) -> Result<String, String> {
    match arg.strip_prefix('@') {
        Some(path) => read_text(Path::new(path)),
        None => Ok(arg.to_string()),
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let cmd = args.next().ok_or_else(|| USAGE.to_string())?;
    let (mut slice_dir, mut jur_path, mut date_str, mut facts_arg, mut overrides_arg) =
        (None, None, None, None, None);

    while let Some(flag) = args.next() {
        let next = |name: &str, it: &mut std::iter::Skip<env::Args>| {
            it.next().ok_or_else(|| format!("{name} requires a value"))
        };
        match flag.as_str() {
            "--slice" => slice_dir = Some(PathBuf::from(next("--slice", &mut args)?)),
            "--jurisdiction" => jur_path = Some(PathBuf::from(next("--jurisdiction", &mut args)?)),
            "--date" => date_str = Some(next("--date", &mut args)?),
            "--facts" => facts_arg = Some(next("--facts", &mut args)?),
            "--overrides" => overrides_arg = Some(next("--overrides", &mut args)?),
            other => return Err(format!("unknown argument: {other}\n{USAGE}")),
        }
    }

    let slice = slice_dir.ok_or_else(|| format!("missing --slice\n{USAGE}"))?;
    let jur = jur_path.ok_or_else(|| format!("missing --jurisdiction\n{USAGE}"))?;
    let engine = load_engine_from_dir(&slice, &jur)?;

    match cmd.as_str() {
        "eval" => {
            let date = date_str.ok_or_else(|| format!("missing --date\n{USAGE}"))?;
            let facts = facts_arg
                .as_deref()
                .map(read_inline_or_file)
                .transpose()?
                .unwrap_or_else(|| "{}".into());
            let overrides = overrides_arg.as_deref().map(read_inline_or_file).transpose()?;
            let result = engine
                .evaluate_json_str(&facts, &date, overrides.as_deref())
                .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string(&result).map_err(|e| e.to_string())?);
            Ok(())
        }
        "batch" => {
            let stdout = io::stdout();
            let mut writer = io::BufWriter::new(stdout.lock());
            for (idx, line_res) in io::stdin().lock().lines().enumerate() {
                let line = line_res.map_err(|e| format!("stdin read error: {e}"))?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let n = idx + 1;
                let req: BatchRequest =
                    parse_strict_json(trimmed).map_err(|e| format!("batch line {n}: {e}"))?;
                let eval_date =
                    Date::parse(&req.date).map_err(|e| format!("batch line {n}: {e}"))?;
                let res = engine
                    .evaluate(&req.facts, eval_date, &req.overrides)
                    .map_err(|e| format!("batch line {n}: {e}"))?;
                serde_json::to_writer(&mut writer, &res)
                    .map_err(|e| format!("stdout write error: {e}"))?;
                writeln!(writer).map_err(|e| format!("stdout newline error: {e}"))?;
            }
            writer.flush().map_err(|e| format!("stdout flush error: {e}"))
        }
        other => Err(format!("unknown subcommand: {other}\n{USAGE}")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
