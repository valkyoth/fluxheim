use std::path::{Component, Path};

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PhpScriptName {
    pub script_name: String,
    pub path_info: String,
    pub explicit_php: bool,
}

pub fn php_fpm_script_filename(root: &Path, fpm_root: &Path, local_path: &Path) -> Option<String> {
    let relative = local_path.strip_prefix(root).ok()?;
    php_fpm_join_wire_path(
        fpm_root,
        relative.components().map(|component| match component {
            Component::Normal(segment) => segment.to_str(),
            _ => None,
        }),
        false,
    )
}

pub fn php_fpm_path_translated(fpm_root: &Path, path_info: &str) -> Option<String> {
    php_fpm_join_wire_path(
        fpm_root,
        path_info.trim_start_matches('/').split('/').map(Some),
        true,
    )
}

fn php_fpm_join_wire_path<'a>(
    fpm_root: &Path,
    segments: impl IntoIterator<Item = Option<&'a str>>,
    reject_hidden_segments: bool,
) -> Option<String> {
    let root = php_fpm_wire_root(fpm_root.to_str()?)?;
    if root.is_empty() || root.chars().any(char::is_control) {
        return None;
    }
    let separator = if root.contains('\\') && !root.contains('/') {
        '\\'
    } else {
        '/'
    };
    let mut translated = root;
    for segment in segments {
        let segment = segment?;
        if !valid_php_segment(segment, reject_hidden_segments) {
            return None;
        }
        if !translated.ends_with(['/', '\\']) {
            translated.push(separator);
        }
        translated.push_str(segment);
    }
    Some(translated)
}

pub fn php_fpm_wire_root(root: &str) -> Option<String> {
    // php-cgi expects DOS/UNC paths and rejects the Win32 verbatim namespace.
    let Some(verbatim) = root.strip_prefix(r#"\\?\"#) else {
        return (!root.starts_with(r#"\\.\"#)).then(|| root.to_owned());
    };
    if let Some(unc) = verbatim.strip_prefix(r#"UNC\"#) {
        let mut components = unc.split('\\');
        if components.next().is_none_or(str::is_empty)
            || components.next().is_none_or(str::is_empty)
        {
            return None;
        }
        return Some(format!(r"\\{unc}"));
    }
    let bytes = verbatim.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        return Some(verbatim.to_owned());
    }
    None
}

pub fn php_script_name_for_request(
    request_path: &str,
    index: &str,
    path_info: fluxheim_config::PhpPathInfoMode,
    allowed_extensions: &[String],
) -> Option<PhpScriptName> {
    let decoded = percent_encoding::percent_decode_str(request_path)
        .decode_utf8()
        .ok()?;
    // The decoded script name is a filesystem identity, never another encoded URL.
    if !decoded.starts_with('/') || decoded.contains('%') || decoded.chars().any(char::is_control) {
        return None;
    }

    if !valid_php_segment(index, true) {
        return None;
    }

    let mut segments = Vec::new();
    for segment in decoded.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if !valid_php_segment(segment, true) {
            return None;
        }
        segments.push(segment.to_owned());
    }

    if let Some((index, _)) = segments
        .iter()
        .enumerate()
        .find(|(_, segment)| php_segment_has_allowed_extension(segment, allowed_extensions))
    {
        let script_name = format!("/{}", segments[..=index].join("/"));
        let trailing = &segments[index + 1..];
        if !trailing.is_empty() && path_info == fluxheim_config::PhpPathInfoMode::Disabled {
            return None;
        }
        let path_info = if trailing.is_empty() {
            String::new()
        } else {
            format!("/{}", trailing.join("/"))
        };
        return Some(PhpScriptName {
            script_name,
            path_info,
            explicit_php: true,
        });
    }

    Some(PhpScriptName {
        script_name: format!("/{index}"),
        path_info: String::new(),
        explicit_php: false,
    })
}

pub fn php_script_name_denied(deny_path_prefixes: &[String], script_name: &str) -> bool {
    deny_path_prefixes.iter().any(|prefix| {
        script_name == prefix
            || script_name
                .strip_prefix(prefix)
                .is_some_and(|rest| prefix.ends_with('/') || rest.starts_with('/'))
    })
}

/// Compare a decoded, application-relative path to an already selected index.
/// Construct the actual redirect from the original public URL, not this path.
pub fn php_should_redirect_directory_index(
    request_path: &str,
    script_name: &str,
    index: &str,
) -> bool {
    if request_path.ends_with('/') || request_path.contains('\\') {
        return false;
    }
    let Some(parent) = script_name.strip_suffix(&format!("/{index}")) else {
        return false;
    };
    !parent.is_empty() && parent == request_path
}

pub fn php_static_file_script_name(
    root: &Path,
    local_path: &Path,
    allowed_extensions: &[String],
) -> Option<String> {
    let relative = local_path.strip_prefix(root).ok()?;
    let mut script_name = String::new();
    for component in relative.components() {
        let std::path::Component::Normal(segment) = component else {
            return None;
        };
        let segment = segment.to_str()?;
        if !valid_php_segment(segment, true) {
            return None;
        }
        script_name.push('/');
        script_name.push_str(segment);
    }
    if script_name.is_empty()
        || !php_segment_has_allowed_extension(&script_name, allowed_extensions)
    {
        return None;
    }
    Some(script_name)
}

pub fn php_segment_has_allowed_extension(segment: &str, allowed_extensions: &[String]) -> bool {
    segment.rsplit_once('.').is_some_and(|(_, extension)| {
        allowed_extensions
            .iter()
            .any(|allowed| extension.eq_ignore_ascii_case(allowed))
    })
}

pub fn valid_php_segment(segment: &str, reject_hidden: bool) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && !(reject_hidden && segment.starts_with('.'))
        && !segment.ends_with(['.', ' '])
        && !segment
            .chars()
            .any(|character| matches!(character, '/' | '\\' | ':') || character.is_control())
        && !windows_reserved_php_segment(segment)
}

fn windows_reserved_php_segment(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or_default();
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"))
        .is_some_and(|suffix| {
            (suffix.len() == 1 && matches!(suffix.as_bytes()[0], b'1'..=b'9'))
                || matches!(suffix, "\u{00b9}" | "\u{00b2}" | "\u{00b3}")
        })
}
