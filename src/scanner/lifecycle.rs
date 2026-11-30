use std::collections::BTreeMap;

use regex::Regex;
use serde_json::Value;

use crate::scanner::{first_line_matches, Finding, FindingCategory, ScanContext, Severity};

const INSTALL_HOOKS: &[&str] = &[
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "prepublish",
    "prepublishOnly",
];

const STANDARD_PY_BACKENDS: &[&str] = &[
    "setuptools.build_meta",
    "flit_core.buildapi",
    "poetry.core.masonry.api",
    "hatchling.build",
    "pdm.backend",
    "maturin",
    "mesonpy",
];

pub fn analyze(ctx: &ScanContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();

    // 1. Inspect npm lifecycle scripts from both archive package.json and registry metadata.
    let mut scripts = ctx.metadata.scripts.clone();
    if let Some(pkg_json) = &ctx.archive.package_json_raw {
        if let Ok(val) = serde_json::from_str::<Value>(pkg_json) {
            if let Some(obj) = val.get("scripts").and_then(|s| s.as_object()) {
                for (k, v) in obj {
                    if let Some(cmd) = v.as_str() {
                        scripts.insert(k.clone(), cmd.to_string());
                    }
                }
            }
        }
    }

    inspect_npm_scripts(&scripts, &mut findings);

    // 2. Inspect Python setup.py and pyproject.toml build-system without executing them.
    if let Some(setup_py) = &ctx.archive.setup_py_raw {
        inspect_python_setup_py(setup_py, &mut findings);
    }
    if let Some(pyproject) = &ctx.archive.pyproject_toml_raw {
        inspect_pyproject_toml(pyproject, &mut findings);
    }

    findings
}

fn inspect_npm_scripts(scripts: &BTreeMap<String, String>, findings: &mut Vec<Finding>) {
    let dangerous_re = Regex::new(
        r"(?i)(curl\s|wget\s|bash\s+-c|sh\s+-c|node\s+-e|python[23]?\s+-c|powershell|Invoke-WebRequest|/dev/tcp/|nc\s|ncat\s|base64\s+-d|chmod\s+\+x|eval\s)",
    )
    .expect("static regex");
    let chain_re = Regex::new(r"(\|\s*(sh|bash|zsh)|&&|;|\$\(|`|\bnohup\b)").expect("static regex");

    for hook in INSTALL_HOOKS {
        let Some(cmd) = scripts.get(*hook) else {
            continue;
        };
        let is_high_risk_hook = matches!(*hook, "preinstall" | "install" | "postinstall");

        if dangerous_re.is_match(cmd) {
            findings.push(Finding {
                id: String::new(),
                rule_id: "LC-DANGEROUS-HOOK".into(),
                severity: Severity::Critical,
                category: FindingCategory::Lifecycle,
                confirmed_malicious: false,
                file_path: "package.json".into(),
                line: None,
                snippet: Some(format!("\"{hook}\": \"{cmd}\"")),
                explanation: format!(
                    "Lifecycle hook '{hook}' executes high-risk shell, remote download, or inline script primitives."
                ),
                evidence: cmd.clone(),
                recommended_action: "Do not allow lifecycle scripts to run; inspect referenced scripts before approving.".into(),
                base_points: 45,
            });
        } else if is_high_risk_hook && chain_re.is_match(cmd) {
            findings.push(Finding {
                id: String::new(),
                rule_id: "LC-CHAINED-HOOK".into(),
                severity: Severity::High,
                category: FindingCategory::Lifecycle,
                confirmed_malicious: false,
                file_path: "package.json".into(),
                line: None,
                snippet: Some(format!("\"{hook}\": \"{cmd}\"")),
                explanation: format!(
                    "Lifecycle hook '{hook}' chains or pipes multiple shell commands during installation."
                ),
                evidence: cmd.clone(),
                recommended_action: "Keep --ignore-scripts enabled and review chained commands.".into(),
                base_points: 25,
            });
        } else if is_high_risk_hook {
            findings.push(Finding {
                id: String::new(),
                rule_id: "LC-INSTALL-HOOK-PRESENT".into(),
                severity: Severity::Medium,
                category: FindingCategory::Lifecycle,
                confirmed_malicious: false,
                file_path: "package.json".into(),
                line: None,
                snippet: Some(format!("\"{hook}\": \"{cmd}\"")),
                explanation: format!(
                    "Package defines an automatic '{hook}' lifecycle hook (may be benign build tooling, requires review)."
                ),
                evidence: cmd.clone(),
                recommended_action: "Verify whether build hook is expected; safe-install uses --ignore-scripts by default.".into(),
                base_points: 15,
            });
        } else {
            findings.push(Finding {
                id: String::new(),
                rule_id: "LC-PREPARE-HOOK".into(),
                severity: Severity::Low,
                category: FindingCategory::Lifecycle,
                confirmed_malicious: false,
                file_path: "package.json".into(),
                line: None,
                snippet: Some(format!("\"{hook}\": \"{cmd}\"")),
                explanation: format!("Package declares '{hook}' script hook."),
                evidence: cmd.clone(),
                recommended_action: "Review script if running local prepare/publish steps.".into(),
                base_points: 5,
            });
        }
    }
}

fn inspect_python_setup_py(content: &str, findings: &mut Vec<Finding>) {
    let risky_setup_re = Regex::new(
        r"(?i)\b(subprocess\.(run|Popen|call|check_output)|os\.system|os\.popen|urllib\.request|requests\.(get|post)|exec\(|eval\(|__import__)\b",
    )
    .expect("static regex");

    let hits = first_line_matches(content, &risky_setup_re, 3);
    if let Some((line, snippet)) = hits.first() {
        findings.push(Finding {
            id: String::new(),
            rule_id: "LC-SETUP-PY-EXEC".into(),
            severity: Severity::High,
            category: FindingCategory::Lifecycle,
            confirmed_malicious: false,
            file_path: "setup.py".into(),
            line: Some(*line),
            snippet: Some(snippet.clone()),
            explanation: "Python setup.py invokes shell execution, networking, or dynamic code execution during package build/install.".into(),
            evidence: format!("{} matching line(s) in setup.py", hits.len()),
            recommended_action: "Prefer installing a verified .whl wheel instead of executing setup.py sdist.".into(),
            base_points: 35,
        });
    } else {
        findings.push(Finding {
            id: String::new(),
            rule_id: "LC-SETUP-PY-PRESENT".into(),
            severity: Severity::Low,
            category: FindingCategory::Lifecycle,
            confirmed_malicious: false,
            file_path: "setup.py".into(),
            line: Some(1),
            snippet: None,
            explanation: "Source distribution contains imperative setup.py (safe-install will refuse implicit sdist execution).".into(),
            evidence: "setup.py detected".into(),
            recommended_action: "Use prebuilt wheel (.whl) packages when possible.".into(),
            base_points: 5,
        });
    }
}

fn inspect_pyproject_toml(raw: &str, findings: &mut Vec<Finding>) {
    let Ok(val) = toml::from_str::<toml::Value>(raw) else {
        return;
    };
    if let Some(backend) = val
        .get("build-system")
        .and_then(|b| b.get("build-backend"))
        .and_then(|v| v.as_str())
    {
        if !STANDARD_PY_BACKENDS.contains(&backend) {
            findings.push(Finding {
                id: String::new(),
                rule_id: "LC-CUSTOM-PY-BACKEND".into(),
                severity: Severity::Medium,
                category: FindingCategory::Lifecycle,
                confirmed_malicious: false,
                file_path: "pyproject.toml".into(),
                line: None,
                snippet: Some(format!("build-backend = \"{backend}\"")),
                explanation: format!(
                    "pyproject.toml specifies a non-standard PEP 517 build backend '{backend}'."
                ),
                evidence: backend.to_string(),
                recommended_action: "Prefer verified wheels or audit custom build-backend code."
                    .into(),
                base_points: 15,
            });
        }
    }
}
