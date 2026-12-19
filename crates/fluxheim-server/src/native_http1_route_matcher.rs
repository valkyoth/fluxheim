use fluxheim_config::MAX_ROUTE_REGEX_CAPTURE_VALUES;

const MAX_ROUTE_REGEX_CAPTURE_VALUE_BYTES: usize = 256;
pub(crate) const MAX_CAPTURE_RENDER_BYTES: usize = 8192;

#[derive(Default)]
pub(crate) struct RouteCaptures<'a>(Vec<(Option<&'a str>, Option<&'a str>)>);

impl RouteCaptures<'_> {
    pub(crate) fn variable(&self, variable: &str) -> Option<&str> {
        let key = variable.strip_prefix("route.regex.")?;
        if key.bytes().all(|b| b.is_ascii_digit()) {
            self.0.get(key.parse::<usize>().ok()?)?.1
        } else {
            self.0.iter().find(|(name, _)| *name == Some(key))?.1
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum NativeHttp1RouteMatcher {
    Exact(String),
    Prefix(String),
    Regex(NativeRegexRouteMatcher),
    Fallback,
}

#[derive(Clone)]
pub(crate) struct NativeRegexRouteMatcher {
    pattern: String,
    regex: regex::Regex,
}

impl std::fmt::Debug for NativeRegexRouteMatcher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeRegexRouteMatcher")
            .field("pattern", &self.pattern)
            .finish_non_exhaustive()
    }
}

impl PartialEq for NativeRegexRouteMatcher {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl Eq for NativeRegexRouteMatcher {}

impl NativeRegexRouteMatcher {
    pub(crate) fn from_pattern(pattern: &str) -> Result<Self, regex::Error> {
        Ok(Self {
            pattern: pattern.to_owned(),
            regex: regex::RegexBuilder::new(pattern)
                .size_limit(fluxheim_config::MAX_ROUTE_REGEX_PROGRAM_BYTES)
                .dfa_size_limit(fluxheim_config::MAX_ROUTE_REGEX_PROGRAM_BYTES)
                .build()?,
        })
    }

    fn is_match(&self, path: &str) -> bool {
        self.regex.is_match(path)
    }
}

impl NativeHttp1RouteMatcher {
    pub(crate) fn is_match(&self, path: &str) -> bool {
        match self {
            Self::Regex(regex) => regex.is_match(path),
            Self::Exact(exact) => path == exact,
            Self::Prefix(prefix) => fluxheim_protocol::dispatch_prefix_matches_path(prefix, path),
            Self::Fallback => true,
        }
    }

    pub(crate) fn prefix_len(&self) -> usize {
        match self {
            Self::Prefix(prefix) => prefix.len(),
            _ => 0,
        }
    }

    pub(crate) fn captures<'a>(&'a self, path: &'a str) -> RouteCaptures<'a> {
        let Self::Regex(regex) = self else {
            return RouteCaptures::default();
        };
        let Some(captures) = regex.regex.captures(path) else {
            return RouteCaptures::default();
        };
        RouteCaptures(
            regex
                .regex
                .capture_names()
                .take(MAX_ROUTE_REGEX_CAPTURE_VALUES)
                .enumerate()
                .map(|(index, name)| {
                    let value = captures.get(index).map(|m| m.as_str()).filter(|s| {
                        !s.is_empty() && s.len() <= MAX_ROUTE_REGEX_CAPTURE_VALUE_BYTES
                    });
                    (name, value)
                })
                .collect(),
        )
    }
}
