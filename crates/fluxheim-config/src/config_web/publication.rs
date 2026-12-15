use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use super::{ConfigError, WebConfig, validate_config_list_len};

const ASSETS: &[&str] = &[
    "avif", "bmp", "css", "eot", "gif", "htm", "html", "ico", "jpeg", "jpg", "js", "mjs", "mp3",
    "mp4", "ogg", "otf", "pdf", "png", "svg", "ttf", "txt", "wav", "webm", "webp", "woff", "woff2",
];

fn reserved(suffix: &str) -> bool {
    suffix.starts_with("php")
        || matches!(
            suffix,
            "phtml"
                | "pht"
                | "phar"
                | "inc"
                | "env"
                | "ini"
                | "conf"
                | "config"
                | "key"
                | "pem"
                | "sql"
                | "sqlite"
                | "sqlite3"
                | "log"
                | "bak"
                | "backup"
                | "old"
                | "orig"
                | "save"
                | "swp"
                | "tmp"
                | "dist"
                | "disabled"
        )
}

pub(super) fn validate(list: Option<&[String]>) -> Result<(), ConfigError> {
    let Some(list) = list else {
        return Ok(());
    };
    validate_config_list_len("web.public_extensions", list.len(), 64)?;
    for (i, ext) in list.iter().enumerate() {
        if !(1..=32).contains(&ext.len())
            || !ext
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            || reserved(ext)
            || list[..i].contains(ext)
        {
            return Err(ConfigError::InvalidPublicExtension);
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StaticPublication {
    extensions: Option<Arc<Vec<String>>>,
    scripts: Option<Arc<HashSet<String>>>,
}

impl StaticPublication {
    pub fn from_config(web: &WebConfig) -> Result<Self, ConfigError> {
        validate(web.public_extensions.as_deref())?;
        Ok(Self {
            extensions: web.public_extensions.clone().map(Arc::new),
            scripts: None,
        })
    }

    /// An explicit site list is a ceiling. Otherwise the route may choose its
    /// own public file types in place of the conservative application default.
    pub fn restrict_application(
        &mut self,
        scripts: &Arc<HashSet<String>>,
        site: Option<&[String]>,
    ) -> Result<(), ConfigError> {
        validate(site)?;
        self.scripts = Some(Arc::clone(scripts));
        if let Some(site) = site {
            match &mut self.extensions {
                Some(local) => Arc::make_mut(local).retain(|ext| site.contains(ext)),
                None => self.extensions = Some(Arc::new(site.to_vec())),
            }
        }
        Ok(())
    }

    pub const fn restricted(&self) -> bool {
        self.extensions.is_some() || self.scripts.is_some()
    }

    /// Evaluate the final canonical, root-relative path, including any index.
    /// No match here ever authorizes PHP execution.
    pub fn allows(&self, relative: &Path) -> bool {
        if !self.restricted() {
            return true;
        }
        let Some(ext) = relative.extension().and_then(|ext| ext.to_str()) else {
            return false;
        };
        let allowed = match &self.extensions {
            Some(list) => list.iter().any(|entry| ext.eq_ignore_ascii_case(entry)),
            None => ASSETS.iter().any(|entry| ext.eq_ignore_ascii_case(entry)),
        };
        allowed
            && relative.iter().all(|component| {
                component.to_str().is_some_and(|name| {
                    if name.starts_with('.')
                        || name.ends_with([' ', '.'])
                        || name.contains(['~', ':'])
                    {
                        return false;
                    }
                    // A second extension does not make an application file public.
                    name.split('.').skip(1).all(|part| {
                        let part = part.trim().to_ascii_lowercase();
                        !reserved(&part)
                            && !self.scripts.as_ref().is_some_and(|set| set.contains(&part))
                    })
                })
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_web::WebConfigFragment;

    #[test]
    fn public_extensions_validate_and_merge_explicit_empty() {
        let mut web = WebConfig::default();
        for list in [
            vec![""],
            vec!["*"],
            vec!["CSS"],
            vec!["a/b"],
            vec![".php"],
            vec!["php"],
            vec!["php8"],
            vec!["bak"],
            vec!["a"; 65],
            vec!["js", "js"],
            vec!["a.b"],
            vec!["a"; 2],
        ] {
            web.public_extensions = Some(list.into_iter().map(str::to_owned).collect());
            assert!(web.validate().is_err());
            assert!(StaticPublication::from_config(&web).is_err());
        }
        web.public_extensions = Some(vec!["z".repeat(33)]);
        assert!(web.validate().is_err());
        web.public_extensions = Some((0..64).map(|i| format!("a{i}")).collect());
        web.validate().unwrap();
        web.merge(WebConfigFragment::default());
        assert_eq!(web.public_extensions.as_ref().unwrap().len(), 64);
        web.merge(toml::from_str("public_extensions = []").unwrap());
        web.validate().unwrap();
        assert!(
            !StaticPublication::from_config(&web)
                .unwrap()
                .allows(Path::new("x.jpg"))
        );
    }

    #[test]
    fn public_extensions_mixed_ceiling_and_compound_names() {
        let mut policy = StaticPublication::default();
        assert!(policy.allows(Path::new("standalone.php")));
        let scripts = Arc::new(HashSet::from(["template".to_string()]));
        policy.restrict_application(&scripts, None).unwrap();
        for path in ["app.min.JS", "photos/1.jpg", "file.txt"] {
            assert!(policy.allows(Path::new(path)), "{path}");
        }
        for path in [
            "app.PHP",
            "app.phtml.txt",
            "template.TEMPLATE.txt",
            "app.Php7.js",
            "a.bak.txt",
            "app.php /x.css",
            ".env.txt",
            "a.css~",
            "a~.jpg",
            "a:stream.gif",
            "archive.zip",
            "no-extension",
        ] {
            assert!(!policy.allows(Path::new(path)), "{path}");
        }
        let mut policy = StaticPublication::from_config(&WebConfig {
            public_extensions: Some(vec!["zip".into(), "template".into(), "jpg".into()]),
            ..WebConfig::default()
        })
        .unwrap();
        policy
            .restrict_application(&scripts, Some(&["zip".into(), "template".into()]))
            .unwrap();
        assert!(policy.allows(Path::new("news.zip")));
        assert!(!policy.allows(Path::new("x.jpg")));
        assert!(!policy.allows(Path::new("x.template")));
    }
}
