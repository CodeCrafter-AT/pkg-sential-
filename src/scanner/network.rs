use regex::Regex;

use crate::scanner::{
    first_line_matches, is_code_file, Finding, FindingCategory, ScanContext, Severity,
};

pub fn analyze(ctx: &ScanContext<'_>) -> Vec<Finding> {
    let remote_exec_re = Regex::new(
        r"(?i)(curl|wget)[^\n]*\|\s*(sh|bash|zsh|python|node)|(Invoke-WebRequest|iwr)[^\n]*\|",
    )
    .expect("static regex");
    let raw_socket_re = Regex::new(
        r"(?i)\b(net\.connect|net\.createConnection|dgram\.createSocket|socket\.socket\s*\(|socket\.create_connection)\b",
    )
    .expect("static regex");
    let dynamic_url_re = Regex::new(
        r"(?i)(https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|String\.fromCharCode\([^)]*\)\s*\+\s*['\x22]?(?:http|://))",
    )
    .expect("static regex");
    let http_client_re = Regex::new(
        r"(?i)\b(https?\.request|https?\.get|fetch\s*\(|axios\.(get|post|put|request)|got\(|urllib\.request|requests\.(get|post|put)|WebSocket\s*\(|curl\s+-|wget\s+)",
    )
    .expect("static regex");
    let dns_re =
        Regex::new(r"(?i)\b(dns\.lookup|dns\.resolve|dns\.resolveTxt)\b").expect("static regex");

    let mut findings = Vec::new();

    for file in &ctx.archive.files {
        if !is_code_file(&file.path) {
            continue;
        }

        if let Some((line, snippet)) = first_line_matches(&file.content, &remote_exec_re, 1).first()
        {
            findings.push(Finding {
                id: String::new(),
                rule_id: "NET-REMOTE-EXEC".into(),
                severity: Severity::Critical,
                category: FindingCategory::Network,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation: "Code downloads remote content and pipes it directly into a shell or interpreter.".into(),
                evidence: snippet.clone(),
                recommended_action: "Reject package unless remote download-and-execute behavior is explicitly expected.".into(),
                base_points: 40,
            });
        }

        if let Some((line, snippet)) = first_line_matches(&file.content, &raw_socket_re, 1).first()
        {
            findings.push(Finding {
                id: String::new(),
                rule_id: "NET-RAW-SOCKET".into(),
                severity: Severity::High,
                category: FindingCategory::Network,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation: "Package opens raw TCP/UDP sockets, commonly used for reverse shells or custom C2 protocols.".into(),
                evidence: snippet.clone(),
                recommended_action: "Inspect socket destination and protocol usage.".into(),
                base_points: 25,
            });
        }

        if let Some((line, snippet)) = first_line_matches(&file.content, &dynamic_url_re, 1).first()
        {
            findings.push(Finding {
                id: String::new(),
                rule_id: "NET-IP-OR-DYNAMIC-URL".into(),
                severity: Severity::High,
                category: FindingCategory::Network,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation:
                    "Code embeds a raw IP-address URL or dynamically constructs a network endpoint."
                        .into(),
                evidence: snippet.clone(),
                recommended_action: "Inspect the hardcoded IP or URL construction logic.".into(),
                base_points: 20,
            });
        }

        if let Some((line, snippet)) = first_line_matches(&file.content, &http_client_re, 1).first()
        {
            findings.push(Finding {
                id: String::new(),
                rule_id: "NET-HTTP-OR-WS".into(),
                severity: Severity::Medium,
                category: FindingCategory::Network,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation: "Code contains outbound HTTP/HTTPS/WebSocket client calls.".into(),
                evidence: snippet.clone(),
                recommended_action:
                    "Verify whether network requests are core to the package's documented purpose."
                        .into(),
                base_points: 12,
            });
        }

        if let Some((line, snippet)) = first_line_matches(&file.content, &dns_re, 1).first() {
            findings.push(Finding {
                id: String::new(),
                rule_id: "NET-DNS-QUERY".into(),
                severity: Severity::Medium,
                category: FindingCategory::Network,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation: "Code performs programmatic DNS lookups (can be used for DNS tunneling/exfiltration).".into(),
                evidence: snippet.clone(),
                recommended_action: "Check whether DNS resolution is expected.".into(),
                base_points: 15,
            });
        }
    }

    findings
}
