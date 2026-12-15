use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct DirectoryListing {
    pub path: String,
    pub entries: Vec<DirectoryEntry>,
    pub local_time: bool,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct DirectoryEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: Option<u64>,
    pub modified: Option<SystemTime>,
}

const MAX_SCANNED_NAMES: usize = 4096;
const MAX_RETAINED_NAME_BYTES: usize = 1024 * 1024;

/// Enumerate an already checked directory, never returning a truncated page.
pub fn read_directory_entries(
    directory: &Path,
    deny_dotfiles: bool,
    exact_size: bool,
) -> io::Result<Vec<DirectoryEntry>> {
    let before = std::fs::symlink_metadata(directory)?;
    if !before.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    let entries = collect_entries(std::fs::read_dir(directory)?, |entry| {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            return Ok(None);
        };
        if deny_dotfiles && name.starts_with('.') {
            return Ok(None);
        }
        let file_type = entry.file_type()?;
        if !file_type.is_file() && !file_type.is_dir() {
            return Ok(None);
        }
        let metadata = entry.metadata()?;
        if file_type != metadata.file_type() {
            return Err(io::Error::other("directory entry changed during listing"));
        }
        Ok(Some(DirectoryEntry {
            name: name.to_owned(),
            is_dir: file_type.is_dir(),
            size: (file_type.is_file() && exact_size).then_some(metadata.len()),
            modified: metadata.modified().ok(),
        }))
    })?;
    let after = std::fs::symlink_metadata(directory)?;
    if !after.is_dir() || before.modified().ok() != after.modified().ok() {
        return Err(io::Error::other("directory changed during listing"));
    }
    Ok(entries)
}

fn collect_entries<T>(
    source: impl Iterator<Item = io::Result<T>>,
    mut inspect: impl FnMut(T) -> io::Result<Option<DirectoryEntry>>,
) -> io::Result<Vec<DirectoryEntry>> {
    let mut entries = Vec::new();
    let mut remaining = MAX_RETAINED_NAME_BYTES;
    for (index, item) in source.enumerate() {
        // One lookahead detects overflow even if every preceding name was hidden.
        if index >= MAX_SCANNED_NAMES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "directory listing scan limit exceeded",
            ));
        }
        let Some(entry) = inspect(item?)? else {
            continue;
        };
        remaining = remaining.checked_sub(entry.name.len()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "directory listing name budget exceeded",
            )
        })?;
        entries.push(entry);
    }
    entries.sort_by(|left, right| {
        right
            .is_dir
            .cmp(&left.is_dir)
            .then_with(|| left.name.cmp(&right.name))
    });
    Ok(entries)
}

pub fn render_directory_listing(listing: &DirectoryListing) -> String {
    let mut html = String::new();
    html.push_str("<!doctype html><html><head><meta charset=\"utf-8\"><title>Index of ");
    html.push_str(&html_escape(&listing.path));
    html.push_str("</title></head><body><h1>Index of ");
    html.push_str(&html_escape(&listing.path));
    html.push_str(
        "</h1><table><thead><tr><th>Name</th><th>Size</th><th>Modified</th></tr></thead><tbody>",
    );
    for entry in &listing.entries {
        let display_name = if entry.is_dir {
            format!("{}/", entry.name)
        } else {
            entry.name.clone()
        };
        // Directory pages have a canonical slash. Relative links preserve
        // the browser's public path without repeating a long prefix in every row.
        let href = format!(
            "{}{}",
            utf8_percent_encode(&entry.name, NON_ALPHANUMERIC),
            if entry.is_dir { "/" } else { "" }
        );
        html.push_str("<tr><td><a href=\"");
        html.push_str(&html_escape(&href));
        html.push_str("\">");
        html.push_str(&html_escape(&display_name));
        html.push_str("</a></td><td>");
        html.push_str(
            &entry
                .size
                .map(|size| size.to_string())
                .unwrap_or_else(|| "-".to_owned()),
        );
        html.push_str("</td><td>");
        match entry
            .modified
            .and_then(|modified| format_directory_listing_time(modified, listing.local_time))
        {
            Some(timestamp) => html.push_str(&html_escape(&timestamp)),
            None => html.push('-'),
        }
        html.push_str("</td></tr>");
    }
    html.push_str("</tbody></table></body></html>");
    html
}

pub fn directory_listing_path(relative: &Path) -> String {
    let mut path = String::from("/");
    for component in relative.components() {
        let std::path::Component::Normal(segment) = component else {
            continue;
        };
        if path.len() > 1 {
            path.push('/');
        }
        path.push_str(&segment.to_string_lossy());
    }
    if !path.ends_with('/') {
        path.push('/');
    }
    path
}

fn format_directory_listing_time(modified: SystemTime, local_time: bool) -> Option<String> {
    const MAX_HTTP_DATE_SECONDS: u64 = 253_402_300_799;

    let duration = modified.duration_since(UNIX_EPOCH).ok()?;
    if duration.as_secs() > MAX_HTTP_DATE_SECONDS {
        return None;
    }
    if local_time {
        let timestamp = jiff::Timestamp::try_from(modified).ok()?;
        let local = timestamp.to_zoned(jiff::tz::TimeZone::system());
        return Some(local.strftime("%Y-%m-%d %H:%M:%S %z").to_string());
    }

    Some(httpdate::fmt_http_date(modified))
}

fn html_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: String) -> DirectoryEntry {
        DirectoryEntry {
            name,
            is_dir: false,
            size: None,
            modified: None,
        }
    }

    #[test]
    fn directory_listing_bounds_scans_before_filtering_and_stops_at_one_lookahead() {
        for size in [4095, 4096, 4097] {
            for filtered in [false, true] {
                let mut inspected = 0;
                let rows = collect_entries((0..size).map(Ok), |i| {
                    inspected += 1;
                    Ok((!filtered || i == 4094).then(|| row(i.to_string())))
                });
                assert_eq!(inspected, size.min(4096));
                if size > 4096 {
                    assert_eq!(rows.unwrap_err().kind(), io::ErrorKind::InvalidData);
                } else {
                    assert_eq!(rows.unwrap().len(), if filtered { 1 } else { size });
                }
            }
        }
        let mut reads = 0;
        let growing = std::iter::from_fn(|| {
            reads += 1;
            assert!(reads <= 4097);
            Some(Ok(()))
        });
        assert!(collect_entries(growing, |_| Ok(None)).is_err());
        assert_eq!(reads, 4097);
    }

    #[test]
    fn directory_listing_name_budget_and_enumeration_errors_discard_all_rows() {
        for extra in [0, 1] {
            let rows = collect_entries((0..4096).map(Ok), |i| {
                Ok(Some(row("&".repeat(256 + if i == 0 { extra } else { 0 }))))
            });
            if extra == 0 {
                let listing = DirectoryListing {
                    path: "/".into(),
                    entries: rows.unwrap(),
                    local_time: false,
                };
                assert!(render_directory_listing(&listing).len() < 12 * 1024 * 1024);
            } else {
                assert_eq!(rows.unwrap_err().kind(), io::ErrorKind::InvalidData);
            }
        }
        let mutating = [
            Ok("first"),
            Err(io::Error::from(io::ErrorKind::NotFound)),
            Ok("last"),
        ];
        let result = collect_entries(mutating.into_iter(), |name| Ok(Some(row(name.into()))));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotFound);
    }
}
