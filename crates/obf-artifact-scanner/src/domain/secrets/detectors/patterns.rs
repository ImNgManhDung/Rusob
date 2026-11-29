use crate::domain::secrets::detectors::is_placeholder_value;

const DSN_SCHEMES: &[&str] = &[
    "postgresql",
    "postgres",
    "mysql",
    "mariadb",
    "mongodb+srv",
    "mongodb",
    "rediss",
    "redis",
    "amqps",
    "amqp",
    "sqlserver",
    "mssql",
    "oracle",
    "cockroachdb",
    "clickhouse",
];

fn is_word_boundary_left(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || (!bytes[idx - 1].is_ascii_alphanumeric() && bytes[idx - 1] != b'_')
}

fn is_word_boundary_right(bytes: &[u8], idx: usize) -> bool {
    idx >= bytes.len() || (!bytes[idx].is_ascii_alphanumeric() && bytes[idx] != b'_')
}

pub(crate) fn detect_pem_private_key(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut offset = 0;
    while let Some(rel) = line[offset..].find("-----BEGIN ") {
        let pos = offset + rel;
        let rest = &line[pos + "-----BEGIN ".len()..];
        if rest.contains("PRIVATE KEY-----") || rest.contains("PRIVATE KEY BLOCK-----") {
            let end_marker = rest
                .find("PRIVATE KEY-----")
                .map(|p| p + "PRIVATE KEY-----".len())
                .or_else(|| {
                    rest.find("PRIVATE KEY BLOCK-----")
                        .map(|p| p + "PRIVATE KEY BLOCK-----".len())
                });
            let end_pos = end_marker
                .map(|m| pos + "-----BEGIN ".len() + m)
                .unwrap_or(line.len());
            out.push(line[pos..end_pos].trim().to_string());
            offset = end_pos;
        } else {
            offset = pos + "-----BEGIN ".len();
        }
    }
    out
}

pub(crate) fn detect_aws_access_key(line: &str) -> Vec<String> {
    const AWS_PREFIXES: &[&[u8; 4]] = &[
        b"AKIA", b"ASIA", b"AIDA", b"AROA", b"ABIA", b"ACCA", b"AGPA", b"ANPA", b"ANVA", b"APKA",
        b"ASCA",
    ];
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 20 <= bytes.len() {
        let matched_prefix = AWS_PREFIXES.iter().any(|p| bytes[i..i + 4] == p[..]);
        if matched_prefix
            && is_word_boundary_left(bytes, i)
            && is_word_boundary_right(bytes, i + 20)
            && bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            out.push(line[i..i + 20].to_string());
            i += 20;
            continue;
        }
        i += 1;
    }
    out
}

pub(crate) fn detect_database_dsn(line: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    for &scheme in DSN_SCHEMES {
        let sbytes = scheme.as_bytes();
        let needle_len = sbytes.len() + 3;
        if bytes.len() < needle_len {
            continue;
        }
        for i in 0..=bytes.len() - needle_len {
            if !is_word_boundary_left(bytes, i) && bytes.get(i.saturating_sub(1)) != Some(&b'"') {
                continue;
            }
            if !bytes[i..i + sbytes.len()].eq_ignore_ascii_case(sbytes)
                || &bytes[i + sbytes.len()..i + needle_len] != b"://"
            {
                continue;
            }
            let auth_start = i + needle_len;
            let mut auth_end = auth_start;
            while auth_end < bytes.len() {
                let b = bytes[auth_end];
                if b.is_ascii_whitespace()
                    || matches!(
                        b,
                        b'"' | b'\'' | b'`' | b'/' | b'?' | b'#' | b')' | b'>' | b',' | b';'
                    )
                {
                    break;
                }
                auth_end += 1;
            }
            if let Ok(authority) = std::str::from_utf8(&bytes[auth_start..auth_end]) {
                if let Some((userinfo, host)) = authority.rsplit_once('@') {
                    if !host.is_empty() {
                        if let Some((user, pass)) = userinfo.split_once(':') {
                            if !user.chars().any(char::is_whitespace)
                                && !pass.is_empty()
                                && !is_placeholder_value(pass)
                            {
                                let dsn = format!("{scheme}://{authority}");
                                if !out.iter().any(|(_, existing)| existing == &dsn) {
                                    out.push((scheme, dsn));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

pub(crate) fn detect_bearer_or_api_token(line: &str) -> Vec<(&'static str, String, String)> {
    let mut out: Vec<(&'static str, String, String)> = Vec::new();
    for tok in detect_auth_scheme_headers(line) {
        out.push((
            "bearer_token",
            "Detected authentication header token (redacted)".to_string(),
            tok,
        ));
    }

    for jwt in detect_bare_jwts(line) {
        out.push((
            "api_token",
            "Detected bare JWT token (redacted)".to_string(),
            jwt,
        ));
    }

    let bytes = line.as_bytes();
    let prefix_specs: &[(&[u8], usize, bool, &str)] = &[
        (b"github_pat_", 20, false, "GitHub"),
        (b"ghp_", 20, false, "GitHub"),
        (b"gho_", 20, false, "GitHub"),
        (b"ghu_", 20, false, "GitHub"),
        (b"ghs_", 20, false, "GitHub"),
        (b"ghr_", 20, false, "GitHub"),
        (b"glpat-", 20, false, "GitLab"),
        (b"npm_", 20, false, "npm"),
        (b"pypi-", 20, false, "PyPI"),
        (b"hvs.", 20, false, "Vault"),
        (b"SG.", 20, false, "SendGrid"),
        (b"sk_live_", 16, false, "Stripe"),
        (b"sk_test_", 16, false, "Stripe"),
        (b"rk_live_", 16, false, "Stripe"),
        (b"xoxb-", 12, false, "Slack"),
        (b"xoxp-", 12, false, "Slack"),
        (b"xoxa-", 12, false, "Slack"),
        (b"xoxr-", 12, false, "Slack"),
        (b"AIza", 35, false, "Google"),
        (b"sk-", 20, true, "OpenAI/Provider"),
    ];

    for &(prefix, min_tail_len, require_mixed_tail, label) in prefix_specs {
        if bytes.len() < prefix.len() + min_tail_len {
            continue;
        }
        for i in 0..=bytes.len() - prefix.len() {
            if &bytes[i..i + prefix.len()] != prefix {
                continue;
            }
            if i > 0
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-')
            {
                continue;
            }
            let tail_start = i + prefix.len();
            let mut tail_end = tail_start;
            while tail_end < bytes.len()
                && (bytes[tail_end].is_ascii_alphanumeric()
                    || bytes[tail_end] == b'_'
                    || bytes[tail_end] == b'-'
                    || bytes[tail_end] == b'.')
            {
                tail_end += 1;
            }
            let tail = &bytes[tail_start..tail_end];
            if tail.len() >= min_tail_len
                && (!require_mixed_tail
                    || tail
                        .iter()
                        .any(|b| b.is_ascii_digit() || b.is_ascii_uppercase()))
            {
                let raw_tok = String::from_utf8_lossy(&bytes[i..tail_end]).into_owned();
                if !out.iter().any(|(_, _, existing)| existing == &raw_tok) {
                    out.push((
                        "api_token",
                        format!("Detected {label} API token (redacted)"),
                        raw_tok,
                    ));
                }
            }
        }
    }
    out
}

fn detect_auth_scheme_headers(line: &str) -> Vec<String> {
    const SCHEMES: &[(&[u8], bool)] = &[(b"bearer ", false), (b"basic ", true), (b"token ", false)];
    let mut found = Vec::new();
    let bytes = line.as_bytes();
    for &(needle, is_basic) in SCHEMES {
        if bytes.len() < needle.len() + 16 {
            continue;
        }
        for i in 0..=bytes.len() - needle.len() {
            if !bytes[i..i + needle.len()].eq_ignore_ascii_case(needle) {
                continue;
            }
            if !is_word_boundary_left(bytes, i) {
                continue;
            }
            let mut tok_start = i + needle.len();
            while tok_start < bytes.len() && bytes[tok_start] == b' ' {
                tok_start += 1;
            }
            let mut tok_end = tok_start;
            while tok_end < bytes.len()
                && (bytes[tok_end].is_ascii_alphanumeric()
                    || matches!(
                        bytes[tok_end],
                        b'.' | b'_' | b'-' | b'+' | b'/' | b'=' | b'~'
                    ))
            {
                tok_end += 1;
            }
            let tok_len = tok_end - tok_start;
            if tok_len >= 16 {
                if let Ok(tok) = std::str::from_utf8(&bytes[tok_start..tok_end]) {
                    let has_signal = if is_basic {
                        tok.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
                            && (tok
                                .bytes()
                                .any(|b| b.is_ascii_digit() || matches!(b, b'+' | b'/' | b'='))
                                || (tok.bytes().any(|b| b.is_ascii_uppercase())
                                    && tok.bytes().any(|b| b.is_ascii_lowercase())))
                    } else if needle == b"token " {
                        tok.bytes().any(|b| {
                            b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+' | b'/' | b'=')
                        })
                    } else {
                        tok_len >= 20
                            || tok
                                .bytes()
                                .any(|b| b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
                    };
                    if !is_placeholder_value(tok) && has_signal {
                        let owned = tok.to_string();
                        if !found.contains(&owned) {
                            found.push(owned);
                        }
                    }
                }
            }
        }
    }
    found
}

fn is_b64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn detect_bare_jwts(line: &str) -> Vec<String> {
    let mut found = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i + 30 <= bytes.len() {
        if &bytes[i..i + 3] == b"eyJ" && is_word_boundary_left(bytes, i) {
            let mut seg1_end = i + 3;
            while seg1_end < bytes.len() && is_b64url_byte(bytes[seg1_end]) {
                seg1_end += 1;
            }
            if seg1_end - i >= 8
                && bytes.get(seg1_end) == Some(&b'.')
                && bytes.get(seg1_end + 1..seg1_end + 4) == Some(b"eyJ")
            {
                let mut seg2_end = seg1_end + 4;
                while seg2_end < bytes.len() && is_b64url_byte(bytes[seg2_end]) {
                    seg2_end += 1;
                }
                if seg2_end - (seg1_end + 1) >= 8 && bytes.get(seg2_end) == Some(&b'.') {
                    let mut seg3_end = seg2_end + 1;
                    while seg3_end < bytes.len() && is_b64url_byte(bytes[seg3_end]) {
                        seg3_end += 1;
                    }
                    if seg3_end - (seg2_end + 1) >= 16 && is_word_boundary_right(bytes, seg3_end) {
                        let jwt = String::from_utf8_lossy(&bytes[i..seg3_end]).into_owned();
                        if !found.contains(&jwt) {
                            found.push(jwt);
                        }
                        i = seg3_end;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    found
}
