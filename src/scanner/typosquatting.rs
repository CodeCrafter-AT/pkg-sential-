use crate::{
    config::Ecosystem,
    scanner::{Finding, FindingCategory, ScanContext, Severity},
};

pub const POPULAR_DATASET_VERSION: &str = "2026.11";

const POPULAR_NPM: &[&str] = &[
    "lodash",
    "express",
    "react",
    "react-dom",
    "axios",
    "chalk",
    "commander",
    "typescript",
    "webpack",
    "eslint",
    "prettier",
    "moment",
    "uuid",
    "dotenv",
    "debug",
    "minimist",
    "semver",
    "zod",
    "tslib",
    "rxjs",
    "yargs",
    "inquirer",
    "ora",
    "glob",
    "rimraf",
    "mkdirp",
    "cheerio",
    "node-fetch",
    "ws",
    "fastify",
    "next",
    "vite",
    "vitest",
    "jest",
    "mocha",
    "sinon",
    "cors",
    "helmet",
    "jsonwebtoken",
    "bcrypt",
    "mongoose",
    "prisma",
    "tailwindcss",
    "postcss",
    "esbuild",
    "rollup",
    "cross-env",
    "colors",
    "request",
    "underscore",
];

const POPULAR_PYPI: &[&str] = &[
    "requests",
    "numpy",
    "pandas",
    "urllib3",
    "flask",
    "django",
    "fastapi",
    "pydantic",
    "pytest",
    "boto3",
    "botocore",
    "cryptography",
    "pillow",
    "click",
    "pyyaml",
    "beautifulsoup4",
    "httpx",
    "aiohttp",
    "sqlalchemy",
    "scipy",
    "matplotlib",
    "scikit-learn",
    "torch",
    "transformers",
    "setuptools",
    "wheel",
    "pip",
    "jinja2",
    "markupsafe",
    "certifi",
    "charset-normalizer",
    "idna",
    "typing-extensions",
    "rich",
    "typer",
    "uvicorn",
    "gunicorn",
    "celery",
    "redis",
    "psycopg2",
];

pub fn analyze(ctx: &ScanContext<'_>) -> Vec<Finding> {
    let popular = match ctx.ecosystem {
        Ecosystem::Npm => POPULAR_NPM,
        Ecosystem::Pypi => POPULAR_PYPI,
    };

    let requested_raw = ctx.metadata.name.to_ascii_lowercase();
    // Strip npm scope when checking typosquatting on unscoped lookalikes if needed,
    // while keeping exact match check on full name.
    if popular.contains(&requested_raw.as_str()) {
        return Vec::new();
    }

    let requested_norm = normalize_homoglyphs(&requested_raw);
    let mut best_match: Option<(&str, &'static str, usize)> = None;

    for &candidate in popular {
        if candidate == requested_raw {
            return Vec::new();
        }

        // 1. Homoglyph collision (e.g. l0dash, 1odash, requ3sts)
        if requested_norm == candidate && requested_raw != candidate {
            best_match = Some((candidate, "character homoglyph substitution", 0));
            break;
        }

        // 2. Prefix/suffix combo-squat (e.g. lodash-js, node-lodash, py-requests)
        let prefix_suffix = [
            format!("{candidate}-js"),
            format!("{candidate}js"),
            format!("node-{candidate}"),
            format!("py-{candidate}"),
            format!("python-{candidate}"),
            format!("{candidate}-py"),
        ];
        if prefix_suffix.iter().any(|v| v == &requested_raw) {
            best_match = Some((candidate, "common prefix/suffix typosquatting pattern", 1));
            break;
        }

        // 3. Damerau-Levenshtein distance <= 2 for names >= 4 chars (distance <= 1 for 4-5 chars)
        if candidate.len() >= 4 && requested_raw.len() >= 4 {
            let max_dist = if candidate.len() <= 5 { 1 } else { 2 };
            let dist = damerau_levenshtein(&requested_norm, candidate);
            if dist > 0 && dist <= max_dist {
                let reason = if dist == 1 && requested_norm.len() == candidate.len() {
                    "single-character substitution or adjacent transposition"
                } else if dist == 1 {
                    "single-character insertion or deletion"
                } else {
                    "small edit-distance variation (2 edits)"
                };
                if best_match.map_or(true, |(_, _, prev_d)| dist < prev_d) {
                    best_match = Some((candidate, reason, dist));
                }
            }
        }
    }

    let Some((target, reason, dist)) = best_match else {
        return Vec::new();
    };

    vec![Finding {
        id: String::new(),
        rule_id: "TYPO-SIMILAR-NAME".into(),
        severity: if dist <= 1 {
            Severity::High
        } else {
            Severity::Medium
        },
        category: FindingCategory::Typosquatting,
        confirmed_malicious: false,
        file_path: "metadata".into(),
        line: None,
        snippet: Some(format!("{} ~ {}", ctx.metadata.name, target)),
        explanation: format!(
            "Package name '{}' closely resembles popular {} package '{}' ({}; dataset v{}). Similarity alone does not confirm malice.",
            ctx.metadata.name, ctx.ecosystem, target, reason, POPULAR_DATASET_VERSION
        ),
        evidence: format!("suspected_target={target}, edit_distance={dist}, reason={reason}"),
        recommended_action: format!(
            "Confirm you intended '{}' and not the popular package '{}'.",
            ctx.metadata.name, target
        ),
        base_points: if dist <= 1 { 25 } else { 15 },
    }]
}

pub fn normalize_homoglyphs(input: &str) -> String {
    let replaced = input
        .replace("rn", "m")
        .replace("vv", "w")
        .replace(['а', 'А'], "a")
        .replace(['е', 'Е'], "e")
        .replace(['о', 'О'], "o")
        .replace(['р', 'Р'], "p")
        .replace(['с', 'С'], "c")
        .replace(['х', 'Х'], "x");

    replaced
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '_' => '-',
            other => other,
        })
        .collect()
}

pub fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let n = a_chars.len();
    let m = b_chars.len();
    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }

    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate().take(n + 1) {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate().take(m + 1) {
        *cell = j;
    }

    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a_chars[i - 1] != b_chars[j - 1]);
            let mut best = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);

            if i > 1
                && j > 1
                && a_chars[i - 1] == b_chars[j - 2]
                && a_chars[i - 2] == b_chars[j - 1]
            {
                best = best.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = best;
        }
    }
    d[n][m]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damerau_levenshtein_detects_transpositions() {
        assert_eq!(damerau_levenshtein("loadsh", "lodash"), 1);
        assert_eq!(damerau_levenshtein("reqeusts", "requests"), 1);
        assert_eq!(normalize_homoglyphs("l0dash"), "lodash");
    }
}
