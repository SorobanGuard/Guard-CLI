//! `cargo xtask new-check`: scaffolds every piece a new check needs (#1179).
//!
//! All preconditions are checked before anything is written, and nothing that
//! already exists is overwritten, so a refused run leaves the tree untouched.

use std::fs;
use std::path::Path;

/// A check to scaffold, with the name in each form the repository uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCheck {
    /// `unbounded-thing`: the check name, docs anchor and fixture prefix.
    pub kebab: String,
    /// `unbounded_thing`: the module name.
    pub snake: String,
    /// `UnboundedThingCheck`: the type name.
    pub type_name: String,
    /// `high`, `medium` or `low`.
    pub severity: String,
}

impl NewCheck {
    pub fn new(kebab: &str, severity: &str) -> Result<Self, String> {
        if !is_kebab(kebab) {
            return Err(format!(
                "`{kebab}` is not a kebab-case name (lowercase letters and digits separated by single hyphens, starting with a letter)"
            ));
        }
        let severity = severity.to_ascii_lowercase();
        if !matches!(severity.as_str(), "high" | "medium" | "low") {
            return Err(format!(
                "severity must be high, medium or low, not `{severity}`"
            ));
        }
        let pascal: String = kebab
            .split('-')
            .map(|part| {
                let mut chars = part.chars();
                match chars.next() {
                    Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                    None => String::new(),
                }
            })
            .collect();
        Ok(Self {
            kebab: kebab.to_string(),
            snake: kebab.replace('-', "_"),
            type_name: format!("{pascal}Check"),
            severity,
        })
    }

    /// `Severity::Medium` and friends.
    fn severity_variant(&self) -> &'static str {
        match self.severity.as_str() {
            "high" => "High",
            "low" => "Low",
            _ => "Medium",
        }
    }

    /// The docs anchor GitHub generates for `` ## `name` (Severity) ``.
    pub fn rule_url(&self) -> String {
        format!(
            "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#{}-{}",
            self.kebab, self.severity
        )
    }
}

fn is_kebab(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('a'..='z'))
        && !name.ends_with('-')
        && !name.contains("--")
        && name
            .chars()
            .all(|c| matches!(c, 'a'..='z' | '0'..='9' | '-'))
}

const CHECKS_LIB: &str = "crates/checks/src/lib.rs";
const CLI_MAIN: &str = "crates/cli/src/main.rs";
const DOCS: &str = "docs/checks.md";
const FIXTURE_SCANS: &str = "crates/cli/tests/fixture_scans.rs";

/// A pending change: a new file, or new contents for an existing one.
struct Change {
    path: String,
    contents: String,
    create: bool,
}

/// Writes every piece of `spec` under `root`. Returns the paths touched,
/// relative to `root`, or an error with nothing written.
pub fn generate(root: &Path, spec: &NewCheck) -> Result<Vec<String>, String> {
    let changes = plan(root, spec)?;
    for change in &changes {
        let path = root.join(&change.path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("creating {}: {e}", parent.display()))?;
        }
        fs::write(&path, &change.contents).map_err(|e| format!("writing {}: {e}", change.path))?;
    }
    Ok(changes
        .into_iter()
        .map(|c| {
            if c.create {
                format!("{} (new)", c.path)
            } else {
                c.path
            }
        })
        .collect())
}

fn read(root: &Path, rel: &str) -> Result<String, String> {
    fs::read_to_string(root.join(rel))
        .map_err(|e| format!("reading {rel}: {e} (is --root the repository root?)"))
}

fn plan(root: &Path, spec: &NewCheck) -> Result<Vec<Change>, String> {
    let module = format!("crates/checks/src/{}.rs", spec.snake);
    let safe = format!("test-contracts/{}-safe", spec.kebab);
    let vulnerable = format!("test-contracts/{}-vulnerable", spec.kebab);
    for existing in [&module, &safe, &vulnerable] {
        if root.join(existing).exists() {
            return Err(format!("{existing} already exists; refusing to overwrite"));
        }
    }

    let lib = read(root, CHECKS_LIB)?;
    let main = read(root, CLI_MAIN)?;
    let docs = read(root, DOCS)?;
    let scans = read(root, FIXTURE_SCANS)?;

    if lib.contains(&format!("pub mod {};", spec.snake))
        || lib.contains(&format!("{}(", spec.type_name))
    {
        return Err(format!("{CHECKS_LIB} already registers `{}`", spec.snake));
    }
    if main.contains(&format!("name: \"{}\"", spec.kebab)) {
        return Err(format!(
            "{CLI_MAIN} already has CHECK_METADATA for `{}`",
            spec.kebab
        ));
    }
    if docs.contains(&format!("## `{}`", spec.kebab)) {
        return Err(format!("{DOCS} already has a `{}` section", spec.kebab));
    }
    if scans.contains(&format!("fn {}_fixtures(", spec.snake)) {
        return Err(format!(
            "{FIXTURE_SCANS} already has `{}_fixtures`",
            spec.snake
        ));
    }

    Ok(vec![
        Change {
            path: module,
            contents: module_source(spec),
            create: true,
        },
        Change {
            path: CHECKS_LIB.into(),
            contents: register_in_lib(&lib, spec)?,
            create: false,
        },
        Change {
            path: CLI_MAIN.into(),
            contents: add_metadata(&main, spec)?,
            create: false,
        },
        Change {
            path: format!("{safe}/Cargo.toml"),
            contents: fixture_manifest(spec, "safe"),
            create: true,
        },
        Change {
            path: format!("{safe}/src/lib.rs"),
            contents: fixture_source(spec, false),
            create: true,
        },
        Change {
            path: format!("{vulnerable}/Cargo.toml"),
            contents: fixture_manifest(spec, "vulnerable"),
            create: true,
        },
        Change {
            path: format!("{vulnerable}/src/lib.rs"),
            contents: fixture_source(spec, true),
            create: true,
        },
        Change {
            path: DOCS.into(),
            contents: add_docs_section(&docs, spec),
            create: false,
        },
        Change {
            path: FIXTURE_SCANS.into(),
            contents: add_fixture_test(&scans, spec),
            create: false,
        },
    ])
}

// ------------------------------------------------------------------ edits

/// Inserts `line` before the line at byte offset `at`.
fn insert_line_at(text: &str, at: usize, line: &str) -> String {
    format!("{}{line}\n{}", &text[..at], &text[at..])
}

/// Byte offset of the start of the line after the last line starting with `prefix`
/// (searching only `text[..limit]`).
fn after_last_line_starting(text: &str, prefix: &str, limit: usize) -> Option<usize> {
    let mut offset = 0;
    let mut found = None;
    for line in text[..limit].split_inclusive('\n') {
        offset += line.len();
        if line.starts_with(prefix) {
            found = Some(offset);
        }
    }
    found
}

/// Byte offset of the first line after `from` whose trimmed content is `closing`.
fn line_start_of(text: &str, from: usize, closing: &str) -> Option<usize> {
    let mut offset = from;
    for line in text[from..].split_inclusive('\n') {
        if line.trim_end() == closing {
            return Some(offset);
        }
        offset += line.len();
    }
    None
}

/// Adds the module, the re-export, the `all_checks_base` entry and the
/// rule_url fixture to `crates/checks/src/lib.rs`.
pub fn register_in_lib(lib: &str, spec: &NewCheck) -> Result<String, String> {
    let missing = |what: &str| {
        format!(
            "{CHECKS_LIB}: couldn't find {what}; add `{}` by hand",
            spec.type_name
        )
    };

    // 1. `pub mod x;`, just before `pub mod util;` (or after the last module).
    let mut text = lib.to_string();
    let module_line = format!("pub mod {};", spec.snake);
    let at = match text.find("\npub mod util;") {
        Some(i) => i + 1,
        None => after_last_line_starting(&text, "pub mod ", text.len())
            .ok_or_else(|| missing("the `pub mod` list"))?,
    };
    text = insert_line_at(&text, at, &module_line);

    // 2. `pub use x::XCheck;` after the last top-level re-export.
    let body_start = text.find("\nuse ").unwrap_or(text.len());
    let at = after_last_line_starting(&text, "pub use ", body_start)
        .ok_or_else(|| missing("the `pub use` list"))?;
    text = insert_line_at(
        &text,
        at,
        &format!("pub use {}::{};", spec.snake, spec.type_name),
    );

    // 3. `Box::new(XCheck),` at the end of `all_checks_base`.
    let base = text
        .find("fn all_checks_base(")
        .ok_or_else(|| missing("`fn all_checks_base`"))?;
    let at = line_start_of(&text, base, "    ]")
        .ok_or_else(|| missing("the end of `all_checks_base`"))?;
    text = insert_line_at(&text, at, &format!("        Box::new({}),", spec.type_name));

    // 4. The vulnerable fixture in the rule_url test, when that list exists.
    if let Some(list) = text.find("const VULNERABLE_FIXTURES") {
        if let Some(at) = line_start_of(&text, list, "    ];") {
            text = insert_line_at(
                &text,
                at,
                &format!(
                    "        include_str!(\"../../../test-contracts/{}-vulnerable/src/lib.rs\"),",
                    spec.kebab
                ),
            );
        }
    }
    Ok(text)
}

/// Appends a `CheckMeta` row to `CHECK_METADATA` in `crates/cli/src/main.rs`.
pub fn add_metadata(main: &str, spec: &NewCheck) -> Result<String, String> {
    let table = main
        .find("const CHECK_METADATA")
        .ok_or_else(|| format!("{CLI_MAIN}: couldn't find `CHECK_METADATA`"))?;
    let at = line_start_of(main, table, "];")
        .ok_or_else(|| format!("{CLI_MAIN}: couldn't find the end of `CHECK_METADATA`"))?;
    let row = format!(
        "    CheckMeta {{\n        name: \"{kebab}\",\n        severity: \"{sev}\",\n        short: \"TODO: one-line summary of {kebab}\",\n        rule: \"TODO: one-line SARIF rule description\",\n        long: Some(\"TODO: what {kebab} reports and why it matters.\"),\n    }},",
        kebab = spec.kebab,
        sev = spec.severity
    );
    Ok(insert_line_at(main, at, &row))
}

/// Appends a section in the `docs/checks.md` format.
pub fn add_docs_section(docs: &str, spec: &NewCheck) -> String {
    let heading_severity = spec.severity_variant();
    let mut text = docs.trim_end().to_string();
    text.push_str(&format!(
        "\n\n---\n\n## `{kebab}` ({heading_severity})\n\n**What it detects**\n\nTODO: the code pattern this check reports.\n\n**Why it matters**\n\nTODO: what an attacker or a bug can do with it.\n\n**Limitations**\n\n- TODO: known false positives and negatives.\n\n**Fixture:** `test-contracts/{kebab}-vulnerable/`, `test-contracts/{kebab}-safe/`\n",
        kebab = spec.kebab
    ));
    text
}

/// Appends an `assert_fixture_pair` test, ignored until the check is implemented.
pub fn add_fixture_test(scans: &str, spec: &NewCheck) -> String {
    let mut text = scans.trim_end().to_string();
    text.push_str(&format!(
        "\n\n#[test]\n#[ignore = \"scaffolded by `cargo xtask new-check`: remove once {kebab} detects its fixture\"]\nfn {snake}_fixtures() {{\n    assert_fixture_pair(\"{kebab}\", \"{kebab}\");\n}}\n",
        kebab = spec.kebab,
        snake = spec.snake
    ));
    text
}

// ------------------------------------------------------------------ new files

fn module_source(spec: &NewCheck) -> String {
    format!(
        r#"//! `{kebab}` ({severity}): TODO one-line description of what this check reports.
//!
//! Scaffolded by `cargo xtask new-check`. Implement `run`, then fill in
//! `test-contracts/{kebab}-vulnerable` / `-safe` and the docs/checks.md section.

use crate::util::contractimpl_functions_excluding_test;
use crate::{{Check, Finding, Severity}};
use syn::spanned::Spanned;

const CHECK_NAME: &str = "{kebab}";
const RULE_URL: &str = "{rule_url}";

pub struct {type_name};

impl Check for {type_name} {{
    fn name(&self) -> &str {{
        CHECK_NAME
    }}

    fn run(&self, file: &syn::File, _source: &str) -> Vec<Finding> {{
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {{
            // TODO: decide whether `method` has the pattern this check detects.
            let flagged = is_flagged(method);
            if flagged {{
                out.push(Finding {{
                    check_name: CHECK_NAME.to_string(),
                    severity: Severity::{variant},
                    file_path: String::new(),
                    line: method.sig.fn_token.span().start().line,
                    function_name: method.sig.ident.to_string(),
                    description: format!("TODO: describe the issue in `{{}}`", method.sig.ident),
                    rule_url: Some(RULE_URL.to_string()),
                    suggestion: Some("TODO: one-line fix hint".to_string()),
                }});
            }}
        }}
        out
    }}
}}

/// TODO: the detection logic. Until it's written the check reports nothing.
fn is_flagged(_method: &syn::ImplItemFn) -> bool {{
    false
}}

#[cfg(test)]
mod tests {{
    use super::*;
    use syn::parse_file;

    fn run(source: &str) -> Vec<Finding> {{
        let file = parse_file(source).expect("test source should parse");
        {type_name}.run(&file, source)
    }}

    #[test]
    fn has_the_scaffolded_name() {{
        assert_eq!({type_name}.name(), "{kebab}");
    }}

    #[test]
    fn ignores_a_contract_without_the_pattern() {{
        let source = r\#"
            #[contractimpl]
            impl Contract {{
                pub fn hello(env: Env) -> u32 {{ 1 }}
            }}
        "\#;
        assert!(run(source).is_empty());
    }}

    // TODO: add a test with source that should be flagged.
}}
"#,
        kebab = spec.kebab,
        severity = spec.severity,
        rule_url = spec.rule_url(),
        type_name = spec.type_name,
        variant = spec.severity_variant(),
    )
    .replace("r\\#\"", "r#\"")
    .replace("\"\\#;", "\"#;")
}

fn fixture_manifest(spec: &NewCheck, kind: &str) -> String {
    format!(
        "[package]\nname = \"sg-test-{kebab}-{kind}\"\nversion = \"0.0.0\"\nedition = \"2021\"\npublish = false\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[dependencies]\nsoroban-sdk = \"=22.0.0\"\n",
        kebab = spec.kebab
    )
}

fn fixture_source(spec: &NewCheck, vulnerable: bool) -> String {
    let (what, todo) = if vulnerable {
        ("should trigger", "write the pattern the check reports")
    } else {
        (
            "must not trigger",
            "write the fixed version of the vulnerable fixture",
        )
    };
    format!(
        "#![no_std]\n//! `{kebab}` fixture: {what} the check.\nuse soroban_sdk::{{contract, contractimpl, Env}};\n\n#[contract]\npub struct Contract;\n\n#[contractimpl]\nimpl Contract {{\n    // TODO: {todo}.\n    pub fn example(_env: Env) -> u32 {{\n        1\n    }}\n}}\n",
        kebab = spec.kebab
    )
}
