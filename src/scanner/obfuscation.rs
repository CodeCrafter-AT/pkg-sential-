use regex::Regex;

use crate::scanner::{
    first_line_matches, is_code_file, Finding, FindingCategory, ScanContext, Severity,
};

pub fn analyze(ctx: &ScanContext<'_>) -> Vec<Finding> {
    let encoded_shell_re = Regex::new(
        r"(?i)(base64\s+(-d|--decode)|echo\s+[A-Za-z0-9+/=]{16,}\s*\|\s*(base64|sh|bash)|powershell(\.exe)?\s+-[eE][nN][cC])",
    )
    .expect("static regex");
    let eval_sink_re = Regex::new(
        r"\b(eval\s*\(|new\s+Function\s*\(|vm\.runIn(New|This)Context|exec\s*\(\s*compile\s*\()",
    )
    .expect("static regex");
    let base64_decode_re =
        Regex::new(r"(Buffer\.from\([^)]*['\x22]base64['\x22]\)|atob\s*\(|base64\.b64decode\s*\()")
            .expect("static regex");
    let hex_cluster_re = Regex::new(
        r"(\\x[0-9a-fA-F]{2}){6,}|(\\u00[0-9a-fA-F]{2}){8,}|Buffer\.from\([^)]*['\x22]hex['\x22]\)",
    )
    .expect("static regex");
    let charcode_re =
        Regex::new(r"String\.fromCharCode\(\s*\d+(\s*,\s*\d+){5,}\s*\)").expect("static regex");
    let long_b64_literal_re =
        Regex::new(r#"['"]([A-Za-z0-9+/]{72,}={0,2})['"]"#).expect("static regex");

    let mut findings = Vec::new();

    for file in &ctx.archive.files {
        if !is_code_file(&file.path) {
            continue;
        }

        if let Some((line, snippet)) =
            first_line_matches(&file.content, &encoded_shell_re, 1).first()
        {
            findings.push(Finding {
                id: String::new(),
                rule_id: "OBF-ENCODED-SHELL".into(),
                severity: Severity::Critical,
                category: FindingCategory::Obfuscation,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation: "Code decodes and pipes an obfuscated shell payload.".into(),
                evidence: snippet.clone(),
                recommended_action: "Decode the payload offline before trusting this package."
                    .into(),
                base_points: 35,
            });
        }

        let has_eval = first_line_matches(&file.content, &eval_sink_re, 1);
        let has_b64_decode = first_line_matches(&file.content, &base64_decode_re, 1);

        if let Some((line, snippet)) = has_eval.first() {
            let sev = if !has_b64_decode.is_empty() {
                Severity::Critical
            } else {
                Severity::High
            };
            let pts = if !has_b64_decode.is_empty() { 35 } else { 20 };
            findings.push(Finding {
                id: String::new(),
                rule_id: "OBF-DYNAMIC-EVAL".into(),
                severity: sev,
                category: FindingCategory::Obfuscation,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation: "Code uses dynamic evaluation (eval / new Function / vm / exec) capable of executing decoded strings.".into(),
                evidence: snippet.clone(),
                recommended_action: "Audit the input passed to dynamic evaluation.".into(),
                base_points: pts,
            });
        }

        if let Some((line, snippet)) = has_b64_decode.first() {
            findings.push(Finding {
                id: String::new(),
                rule_id: "OBF-BASE64-DECODE".into(),
                severity: Severity::Medium,
                category: FindingCategory::Obfuscation,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation: "Code performs Base64 decoding at runtime.".into(),
                evidence: snippet.clone(),
                recommended_action:
                    "Verify whether Base64 decoding handles legitimate data or hidden payloads."
                        .into(),
                base_points: 15,
            });
        } else if let Some((line, snippet)) =
            first_line_matches(&file.content, &long_b64_literal_re, 1).first()
        {
            // Context filter: skip inline source maps and data:image URIs to limit false positives.
            if !snippet.contains("sourceMappingURL=") && !snippet.contains("data:image/") {
                findings.push(Finding {
                    id: String::new(),
                    rule_id: "OBF-BASE64-BLOB".into(),
                    severity: Severity::Medium,
                    category: FindingCategory::Obfuscation,
                    confirmed_malicious: false,
                    file_path: file.path.clone(),
                    line: Some(*line),
                    snippet: Some(snippet.clone()),
                    explanation: "Long Base64-like literal embedded in source code.".into(),
                    evidence: snippet.clone(),
                    recommended_action: "Decode and inspect embedded blob.".into(),
                    base_points: 14,
                });
            }
        }

        if let Some((line, snippet)) = first_line_matches(&file.content, &hex_cluster_re, 1).first()
        {
            findings.push(Finding {
                id: String::new(),
                rule_id: "OBF-HEX-OR-UNICODE".into(),
                severity: Severity::Medium,
                category: FindingCategory::Obfuscation,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation:
                    "Code contains dense hex/unicode escape sequences or hex buffer decoding."
                        .into(),
                evidence: snippet.clone(),
                recommended_action: "Decode escape sequences to verify string contents.".into(),
                base_points: 18,
            });
        }

        if let Some((line, snippet)) = first_line_matches(&file.content, &charcode_re, 1).first() {
            findings.push(Finding {
                id: String::new(),
                rule_id: "OBF-CHARCODE-CONSTRUCT".into(),
                severity: Severity::High,
                category: FindingCategory::Obfuscation,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation:
                    "Code reconstructs strings dynamically via String.fromCharCode arrays.".into(),
                evidence: snippet.clone(),
                recommended_action: "Inspect reconstructed string values.".into(),
                base_points: 22,
            });
        }
    }

    findings
}
