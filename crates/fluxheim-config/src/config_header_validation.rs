use std::collections::{BTreeMap, BTreeSet};

use crate::config::{
    ConfigError, MAX_ROUTE_REGEX_CAPTURE_NAME_BYTES, MAX_ROUTE_REGEX_CAPTURE_VALUES,
};
use crate::config_header::{
    HeaderOperationsConfig, HeaderValues, MAX_HEADER_APPEND_VALUES, MAX_HEADER_MUTATION_NAMES,
    MAX_RESPONSE_HEADER_REWRITE_RULES, ResponseHeaderRewriteRuleConfig,
};

pub fn validate_optional_header_value(
    field: &'static str,
    value: Option<&str>,
) -> Result<(), ConfigError> {
    let Some(value) = value else {
        return Ok(());
    };

    if value.trim().is_empty() || header_value_contains_disallowed_control(value) {
        return Err(ConfigError::InvalidResponseHeaderValue { field });
    }

    Ok(())
}

pub fn validate_header_mutations(
    field: &'static str,
    unset: &[String],
    set: &BTreeMap<String, String>,
    append: &BTreeMap<String, HeaderValues>,
) -> Result<(), ConfigError> {
    validate_literal_header_mutations(field, unset, set, append)?;
    for (name, value) in set {
        validate_dynamic_header_template(field, name, value)?;
    }
    for (name, values) in append {
        for value in values.iter() {
            validate_dynamic_header_template(field, name, value)?;
        }
    }
    Ok(())
}

pub(crate) fn validate_literal_header_mutations(
    field: &'static str,
    unset: &[String],
    set: &BTreeMap<String, String>,
    append: &BTreeMap<String, HeaderValues>,
) -> Result<(), ConfigError> {
    validate_header_mutation_len(field, "unset", unset.len(), MAX_HEADER_MUTATION_NAMES)?;
    validate_header_mutation_len(field, "set", set.len(), MAX_HEADER_MUTATION_NAMES)?;
    validate_header_mutation_len(field, "append", append.len(), MAX_HEADER_MUTATION_NAMES)?;

    for name in unset {
        validate_header_name(field, name)?;
    }
    for (name, value) in set {
        validate_header_name(field, name)?;
        validate_header_mutation_value(field, name, value)?;
    }
    let mut appended = BTreeSet::new();
    for (name, values) in append {
        validate_header_name(field, name)?;
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "authorization"
                | "proxy-authorization"
                | "host"
                | "strict-transport-security"
                | "x-content-type-options"
                | "x-frame-options"
                | "cross-origin-opener-policy"
                | "cross-origin-embedder-policy"
                | "cross-origin-resource-policy"
                | "x-permitted-cross-domain-policies"
                | "access-control-allow-origin"
                | "access-control-allow-credentials"
                | "access-control-max-age"
        ) || !appended.insert(lower)
        {
            return Err(ConfigError::InvalidHeaderAppend {
                field,
                name: name.clone(),
            });
        }
        validate_header_mutation_len(
            field,
            "append values",
            values.len(),
            MAX_HEADER_APPEND_VALUES,
        )?;
        for value in values.iter() {
            validate_header_mutation_value(field, name, value)?;
        }
    }

    Ok(())
}

pub fn validate_no_tls_header_append(
    field: &'static str,
    append: &BTreeMap<String, HeaderValues>,
) -> Result<(), ConfigError> {
    for (name, values) in append {
        if values.iter().any(header_value_uses_tls_template) {
            return Err(ConfigError::UnsafeTlsHeaderAppend {
                field,
                name: name.clone(),
            });
        }
    }
    Ok(())
}

pub fn validate_response_header_rewrite_rules(
    field: &'static str,
    header: &'static str,
    rules: &[ResponseHeaderRewriteRuleConfig],
) -> Result<(), ConfigError> {
    validate_header_mutation_len(
        field,
        header,
        rules.len(),
        MAX_RESPONSE_HEADER_REWRITE_RULES,
    )?;

    let mut seen = std::collections::BTreeSet::new();
    for rule in rules {
        validate_response_header_rewrite_endpoint(field, header, "from", &rule.from)?;
        validate_response_header_rewrite_endpoint(field, header, "to", &rule.to)?;
        if !seen.insert(rule.from.as_str()) {
            return Err(ConfigError::ConflictingHeaderAdd {
                field,
                name: format!("{header}.from"),
            });
        }
    }

    Ok(())
}

pub fn validate_cookie_domain_rewrite_rules(
    field: &'static str,
    rules: &[ResponseHeaderRewriteRuleConfig],
) -> Result<(), ConfigError> {
    validate_header_mutation_len(
        field,
        "cookie_domain",
        rules.len(),
        MAX_RESPONSE_HEADER_REWRITE_RULES,
    )?;

    let mut seen = std::collections::BTreeSet::new();
    for rule in rules {
        validate_cookie_domain_rewrite_endpoint(field, "from", &rule.from)?;
        validate_cookie_domain_rewrite_endpoint(field, "to", &rule.to)?;
        if !seen.insert(rule.from.to_ascii_lowercase()) {
            return Err(ConfigError::ConflictingHeaderAdd {
                field,
                name: "cookie_domain.from".to_owned(),
            });
        }
    }

    Ok(())
}

pub fn validate_cookie_path_rewrite_rules(
    field: &'static str,
    rules: &[ResponseHeaderRewriteRuleConfig],
) -> Result<(), ConfigError> {
    validate_header_mutation_len(
        field,
        "cookie_path",
        rules.len(),
        MAX_RESPONSE_HEADER_REWRITE_RULES,
    )?;

    let mut seen = std::collections::BTreeSet::new();
    for rule in rules {
        validate_cookie_path_rewrite_endpoint(field, "from", &rule.from)?;
        validate_cookie_path_rewrite_endpoint(field, "to", &rule.to)?;
        if !seen.insert(rule.from.as_str()) {
            return Err(ConfigError::ConflictingHeaderAdd {
                field,
                name: "cookie_path.from".to_owned(),
            });
        }
    }

    Ok(())
}

pub fn validate_header_add_aliases(
    field: &'static str,
    set: &BTreeMap<String, String>,
    add: &BTreeMap<String, String>,
    operations_add: &BTreeMap<String, String>,
) -> Result<(), ConfigError> {
    let mut seen = BTreeSet::new();
    for name in set.keys().chain(add.keys()).chain(operations_add.keys()) {
        let normalized = name.to_ascii_lowercase();
        if !seen.insert(normalized) {
            return Err(ConfigError::ConflictingHeaderAdd {
                field,
                name: name.clone(),
            });
        }
    }

    Ok(())
}

pub fn combined_header_unset(
    unset: &[String],
    remove: &[String],
    operations_remove: &[String],
) -> Vec<String> {
    let mut combined = Vec::with_capacity(unset.len() + remove.len() + operations_remove.len());
    combined.extend(unset.iter().cloned());
    combined.extend(remove.iter().cloned());
    combined.extend(operations_remove.iter().cloned());
    combined
}

pub fn combined_header_set(
    set: &BTreeMap<String, String>,
    add: &BTreeMap<String, String>,
    operations_add: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut combined = set.clone();
    combined.extend(
        add.iter()
            .map(|(name, value)| (name.clone(), value.clone())),
    );
    combined.extend(
        operations_add
            .iter()
            .map(|(name, value)| (name.clone(), value.clone())),
    );
    combined
}

pub(crate) fn fold_header_aliases(
    unset: &mut Vec<String>,
    remove: &mut Vec<String>,
    set: &mut BTreeMap<String, String>,
    add: &mut BTreeMap<String, String>,
    operations: &mut HeaderOperationsConfig,
) {
    unset.append(remove);
    unset.append(&mut operations.remove);
    set.append(add);
    set.append(&mut operations.add);
}

pub fn merge_header_mutations(
    unset: &mut Vec<String>,
    set: &mut BTreeMap<String, String>,
    append: &mut BTreeMap<String, HeaderValues>,
    overlay_unset: &[String],
    overlay_set: &BTreeMap<String, String>,
    overlay_append: &BTreeMap<String, HeaderValues>,
) {
    // Both removal and replacement start a new value list. Apply this reset
    // only to inherited entries, before adding this scope's explicit appends.
    let reset: BTreeSet<_> = overlay_unset
        .iter()
        .chain(overlay_set.keys())
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let mut removed = BTreeSet::new();
    for name in unset.iter_mut() {
        name.make_ascii_lowercase();
    }
    unset.retain(|name| !reset.contains(name) && removed.insert(name.clone()));
    unset.extend(
        overlay_unset
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .filter(|name| removed.insert(name.clone())),
    );
    retain_inherited(set, &reset);
    retain_inherited(append, &reset);
    for (name, value) in overlay_set {
        set.insert(name.to_ascii_lowercase(), value.clone());
    }
    for (name, values) in overlay_append {
        append
            .entry(name.to_ascii_lowercase())
            .and_modify(|existing| existing.extend(values))
            .or_insert_with(|| values.clone());
    }
}

fn retain_inherited<V>(map: &mut BTreeMap<String, V>, reset: &BTreeSet<String>) {
    *map = std::mem::take(map)
        .into_iter()
        .filter_map(|(mut name, value)| {
            name.make_ascii_lowercase();
            (!reset.contains(&name)).then_some((name, value))
        })
        .collect();
}

pub fn validate_header_name(field: &'static str, name: &str) -> Result<(), ConfigError> {
    let normalized = name.trim();
    if normalized != name || !valid_http_header_name(name) {
        return Err(ConfigError::InvalidHeaderName {
            field,
            name: name.to_owned(),
        });
    }

    Ok(())
}

pub fn validate_dynamic_header_template(
    field: &'static str,
    name: &str,
    value: &str,
) -> Result<(), ConfigError> {
    for part in request_header_parts(value) {
        part.map_err(|variable| ConfigError::InvalidHeaderTemplate {
            field,
            name: name.to_owned(),
            variable: variable.to_owned(),
        })?;
    }
    Ok(())
}

pub const MAX_REQUEST_HEADER_VALUE_BYTES: usize = 8192;
const MAX_REQUEST_HEADER_VARIABLES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestHeaderVariable<'a> {
    Host,
    RemoteAddr,
    Scheme,
    Uri,
    Path,
    Query,
    RequestId,
    TlsCipher,
    TlsVersion,
    ClientOrganization,
    ClientSerial,
    ClientFingerprint,
    Upgrade,
    UserAgent,
    RouteCapture(&'a str),
}

impl<'a> RequestHeaderVariable<'a> {
    fn parse(name: &'a str) -> Option<Self> {
        Some(match name {
            "host" => Self::Host,
            "remote_addr" => Self::RemoteAddr,
            "scheme" => Self::Scheme,
            "uri" => Self::Uri,
            "path" => Self::Path,
            "query" => Self::Query,
            "request_id" => Self::RequestId,
            "tls.cipher" => Self::TlsCipher,
            "tls.version" => Self::TlsVersion,
            "tls.client_cert_organization" => Self::ClientOrganization,
            "tls.client_cert_serial" => Self::ClientSerial,
            "tls.client_cert_sha256" => Self::ClientFingerprint,
            "http.upgrade" => Self::Upgrade,
            "http.user-agent" => Self::UserAgent,
            _ if name
                .strip_prefix("route.regex.")
                .is_some_and(valid_route_regex_capture_variable) =>
            {
                Self::RouteCapture(name)
            }
            _ => return None,
        })
    }
}

pub fn valid_dynamic_header_variable(variable: &str) -> bool {
    RequestHeaderVariable::parse(variable).is_some()
}

/// Common, allocation-free syntax for configuration checks and native rendering.
/// The initial part is literal text; each later variable precedes its trailing literal.
pub fn request_header_parts(
    value: &str,
) -> impl Iterator<Item = Result<(Option<RequestHeaderVariable<'_>>, &str), &str>> {
    value.split('{').enumerate().map(move |(index, chunk)| {
        if index == 0
            && (value.len() > MAX_REQUEST_HEADER_VALUE_BYTES
                || !value.is_ascii()
                || header_value_contains_disallowed_control(value))
        {
            return Err("expected at most 8192 printable ASCII bytes");
        }
        if index > MAX_REQUEST_HEADER_VARIABLES {
            return Err("expected at most 64 variables");
        }
        let (variable, text) = if index == 0 {
            (None, chunk)
        } else {
            let (name, text) = chunk.split_once('}').ok_or("missing closing brace")?;
            (Some(RequestHeaderVariable::parse(name).ok_or(name)?), text)
        };
        if text.contains('}') {
            return Err("unexpected closing brace");
        }
        Ok((variable, text))
    })
}

pub fn valid_route_regex_capture_variable(value: &str) -> bool {
    if value.bytes().all(|byte| byte.is_ascii_digit())
        && value
            .parse::<usize>()
            .is_ok_and(|index| index < MAX_ROUTE_REGEX_CAPTURE_VALUES)
    {
        return true;
    }
    value.len() <= MAX_ROUTE_REGEX_CAPTURE_NAME_BYTES
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

pub fn valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
                    | b'0'..=b'9'
                    | b'A'..=b'Z'
                    | b'a'..=b'z'
            )
        })
}

fn header_value_uses_tls_template(value: &str) -> bool {
    let mut rest = value;
    while let Some(open) = rest.find('{') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('}') else {
            return false;
        };
        if after_open[..close].starts_with("tls.") {
            return true;
        }
        rest = &after_open[close + 1..];
    }
    false
}

fn validate_header_mutation_value(
    field: &'static str,
    name: &str,
    value: &str,
) -> Result<(), ConfigError> {
    if value.trim().is_empty() || header_value_contains_disallowed_control(value) {
        return Err(ConfigError::InvalidHeaderValue {
            field,
            name: name.to_owned(),
        });
    }

    Ok(())
}

fn header_value_contains_disallowed_control(value: &str) -> bool {
    value
        .as_bytes()
        .iter()
        .any(|byte| matches!(byte, 0x00..=0x1f | 0x7f))
}

fn validate_response_header_rewrite_endpoint(
    field: &'static str,
    header: &'static str,
    side: &'static str,
    value: &str,
) -> Result<(), ConfigError> {
    let valid_prefix =
        value.starts_with("http://") || value.starts_with("https://") || value.starts_with('/');
    let valid_path_prefix = !value.starts_with("//");
    if value.is_empty()
        || value.len() > 2048
        || !valid_prefix
        || !valid_path_prefix
        || header_value_contains_disallowed_control(value)
    {
        return Err(ConfigError::InvalidHeaderValue {
            field,
            name: format!("{header}.{side}"),
        });
    }

    Ok(())
}

fn validate_cookie_domain_rewrite_endpoint(
    field: &'static str,
    side: &'static str,
    value: &str,
) -> Result<(), ConfigError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed != value
        || value.len() > 255
        || value.starts_with('-')
        || value.ends_with('-')
        || value.contains("..")
        || value
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.')))
    {
        return Err(ConfigError::InvalidHeaderValue {
            field,
            name: format!("cookie_domain.{side}"),
        });
    }

    Ok(())
}

fn validate_cookie_path_rewrite_endpoint(
    field: &'static str,
    side: &'static str,
    value: &str,
) -> Result<(), ConfigError> {
    if value.is_empty()
        || value.len() > 2048
        || !value.starts_with('/')
        || value.starts_with("//")
        || value
            .bytes()
            .any(|byte| matches!(byte, 0x00..=0x20 | 0x7f | b';'))
    {
        return Err(ConfigError::InvalidHeaderValue {
            field,
            name: format!("cookie_path.{side}"),
        });
    }

    Ok(())
}

fn validate_header_mutation_len(
    field: &'static str,
    operation: &'static str,
    len: usize,
    max: usize,
) -> Result<(), ConfigError> {
    if len > max {
        return Err(ConfigError::InvalidHeaderMutationLength {
            field,
            operation,
            max,
        });
    }
    Ok(())
}
