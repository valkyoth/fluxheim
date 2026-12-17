use std::fmt::{self, Write as _};

const LIMIT: usize = 4096;
const SUFFIX: &str = " [truncated]";

#[derive(Default)]
struct Diagnostic(String);

impl fmt::Write for Diagnostic {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        for ch in value.chars() {
            let ch = if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                ch
            };
            if ch.len_utf8() > LIMIT.saturating_sub(self.0.len()) {
                return Err(fmt::Error);
            }
            self.0.push(ch);
        }
        Ok(())
    }
}

pub(super) fn bounded(error: impl fmt::Display) -> String {
    with_context(error, &[], &[])
}

pub(super) fn with_context(
    error: impl fmt::Display,
    domains: &[String],
    tokens: &[String],
) -> String {
    let mut output = Diagnostic::default();
    if render(&mut output, error, domains, tokens).is_err() {
        output
            .0
            .truncate(output.0.floor_char_boundary(LIMIT - SUFFIX.len()));
        output.0.push_str(SUFFIX);
    }
    output.0
}

fn render(
    output: &mut Diagnostic,
    error: impl fmt::Display,
    domains: &[String],
    tokens: &[String],
) -> fmt::Result {
    write!(output, "{error}")?;
    let mut separator = "; published_http_01=";
    for domain in domains {
        for token in tokens {
            write!(
                output,
                "{separator}http://{domain}/.well-known/acme-challenge/"
            )?;
            if token.is_empty() {
                output.write_str("<empty-token>")?;
            } else {
                write!(output, "<redacted:{}b>", token.len())?;
            }
            separator = ",";
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_messages_are_single_line_and_truncated_at_utf8_boundaries() {
        let text = bounded(format_args!(
            "bad\r\nline\0\x1b\u{2028}\u{2029}{}",
            "\u{20ac}".repeat(LIMIT)
        ));
        assert!(text.starts_with("bad  line    "));
        assert!(!text.chars().any(char::is_control));
        assert!(text.ends_with(SUFFIX));
        assert!(text.len() <= LIMIT);
        assert_eq!(bounded("a".repeat(LIMIT)).len(), LIMIT);
    }

    #[test]
    fn aborts_formatting_early_and_limits_the_combined_challenge_context() {
        struct Huge;
        impl fmt::Display for Huge {
            fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                for _ in 0..=LIMIT {
                    out.write_str("x")?;
                }
                panic!("formatted beyond budget")
            }
        }
        assert_eq!(bounded(Huge).len(), LIMIT);
        let text = with_context("error", &["domain".into()], &vec!["private".into(); 500]);
        assert!(!text.contains("private"));
        assert!(text.ends_with(SUFFIX));
        assert!(text.len() <= LIMIT);
    }
}
