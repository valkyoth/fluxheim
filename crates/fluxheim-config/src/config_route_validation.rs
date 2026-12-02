use std::collections::HashSet;

use crate::config::{ConfigError, MAX_ROUTE_REGEX_PROGRAM_BYTES, valid_http_token};
use crate::config_header::valid_route_regex_capture_variable;

const MAX_ROUTE_METHODS: usize = 16;
const MAX_ROUTE_REGEX_BYTES: usize = 4096;

pub fn validate_route_path(
    _field: &'static str,
    value: &str,
    _prefix: bool,
) -> Result<(), ConfigError> {
    if !value.starts_with('/')
        || value.contains('\0')
        || value.contains('\\')
        || value.contains('?')
        || value.contains('#')
        || value.chars().any(char::is_control)
        || value
            .split('/')
            .any(|segment| matches!(segment, "." | ".."))
    {
        return Err(ConfigError::InvalidRouteMatcher {
            vhost: String::new(),
            route: String::new(),
        });
    }
    Ok(())
}

pub fn validate_route_rewrite_prefix_path(value: &str) -> Result<(), ConfigError> {
    validate_route_path("vhosts.routes.rewrite_prefix", value, true)?;
    if value.contains('%') || value.chars().any(char::is_whitespace) {
        return Err(ConfigError::InvalidRouteMatcher {
            vhost: String::new(),
            route: String::new(),
        });
    }
    Ok(())
}

pub fn validate_route_rewrite_template_path(value: &str) -> Result<(), ConfigError> {
    if !value.starts_with('/')
        || value.contains('\0')
        || value.contains('\\')
        || value.contains('?')
        || value.contains('#')
        || value.contains('%')
        || value
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(ConfigError::InvalidRouteMatcher {
            vhost: String::new(),
            route: String::new(),
        });
    }

    let mut rest = value;
    while let Some(open) = rest.find('{') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('}') else {
            return Err(ConfigError::InvalidRouteMatcher {
                vhost: String::new(),
                route: String::new(),
            });
        };
        let variable = &after_open[..close];
        if !variable
            .strip_prefix("route.regex.")
            .is_some_and(valid_route_regex_capture_variable)
        {
            return Err(ConfigError::InvalidRouteMatcher {
                vhost: String::new(),
                route: String::new(),
            });
        }
        rest = &after_open[close + 1..];
    }

    if rest.contains('}') {
        return Err(ConfigError::InvalidRouteMatcher {
            vhost: String::new(),
            route: String::new(),
        });
    }

    Ok(())
}

pub fn validate_route_regex(value: &str) -> Result<(), ConfigError> {
    compile_route_regex(value).map(drop)
}

pub(super) fn compile_route_regex(value: &str) -> Result<regex::Regex, ConfigError> {
    if value.is_empty()
        || value.len() > MAX_ROUTE_REGEX_BYTES
        || value.contains('\0')
        || value.chars().any(char::is_control)
    {
        return Err(ConfigError::InvalidRouteRegex {
            vhost: String::new(),
            route: String::new(),
        });
    }
    regex::RegexBuilder::new(value)
        .size_limit(MAX_ROUTE_REGEX_PROGRAM_BYTES)
        .dfa_size_limit(MAX_ROUTE_REGEX_PROGRAM_BYTES)
        .build()
        .map_err(|_| ConfigError::InvalidRouteRegex {
            vhost: String::new(),
            route: String::new(),
        })
}

pub(crate) fn unknown_capture<'a>(
    template: &'a str,
    regex: Option<&regex::Regex>,
) -> Option<&'a str> {
    template
        .split('{')
        .skip(1)
        .filter_map(|s| s.split_once('}'))
        .map(|(variable, _)| variable)
        .filter_map(|v| v.strip_prefix("route.regex."))
        .find(|key| {
            !regex.is_some_and(|re| {
                re.capture_names()
                    .take(crate::MAX_ROUTE_REGEX_CAPTURE_VALUES)
                    .enumerate()
                    .any(|(i, name)| {
                        if key.bytes().all(|b| b.is_ascii_digit()) {
                            key.parse::<usize>() == Ok(i)
                        } else {
                            name == Some(*key)
                        }
                    })
            })
        })
}

pub(crate) fn validate_capture_headers(
    field: &'static str,
    set: &std::collections::BTreeMap<String, String>,
    append: &std::collections::BTreeMap<String, crate::HeaderValues>,
    regex: Option<&regex::Regex>,
) -> Result<(), ConfigError> {
    for (name, value) in set.iter().map(|(k, v)| (k, v.as_str())).chain(
        append
            .iter()
            .flat_map(|(k, vs)| vs.iter().map(move |v| (k, v))),
    ) {
        if let Some(key) = unknown_capture(value, regex) {
            return Err(ConfigError::InvalidHeaderTemplate {
                field,
                name: name.clone(),
                variable: format!("route.regex.{key}"),
            });
        }
    }
    Ok(())
}

pub fn validate_route_methods(
    vhost: &str,
    route: &str,
    methods: &[String],
) -> Result<(), ConfigError> {
    if methods.len() > MAX_ROUTE_METHODS {
        return Err(ConfigError::InvalidRouteMethods {
            vhost: vhost.to_owned(),
            route: route.to_owned(),
            reason: "at most 16 methods are allowed",
        });
    }

    let mut seen = HashSet::new();
    for method in methods {
        if method.is_empty()
            || method.len() > 32
            || !valid_http_token(method)
            || method.chars().any(char::is_lowercase)
        {
            return Err(ConfigError::InvalidRouteMethods {
                vhost: vhost.to_owned(),
                route: route.to_owned(),
                reason: "methods must be uppercase HTTP method tokens",
            });
        }
        if !seen.insert(method) {
            return Err(ConfigError::InvalidRouteMethods {
                vhost: vhost.to_owned(),
                route: route.to_owned(),
                reason: "contains duplicate methods",
            });
        }
    }
    Ok(())
}
