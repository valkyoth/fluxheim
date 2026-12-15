use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fluxheim_config::{PhpConfig, VhostConfig};

use super::NativeHttp1StaticWeb;
use crate::native_http1_route_action::NativeHttp1RouteAction;
use crate::{NativeHttp1Proxy, NativeHttp1RouteProxy, NativeHttp1RouteProxyConfigError as Error};

/// Build once per router. A second host publishing the same directory (or a
/// parent/child of it) must not bypass the application's file policy.
pub(crate) struct ApplicationRoots {
    roots: BTreeSet<PathBuf>,
    scripts: Arc<HashSet<String>>,
}

fn applications(host: &VhostConfig) -> impl Iterator<Item = &PhpConfig> {
    std::iter::once(&host.php)
        .chain(host.routes.iter().filter_map(|route| route.php.as_ref()))
        .filter(|php| php.enabled)
}

fn root_key(path: &Path) -> PathBuf {
    #[cfg(any(windows, target_os = "macos"))]
    if let Some(text) = path.to_str() {
        return PathBuf::from(text.to_lowercase());
    }
    path.to_owned()
}

impl ApplicationRoots {
    pub(crate) fn new(hosts: &[VhostConfig]) -> Result<Arc<Self>, Error> {
        let mut roots = BTreeSet::new();
        let mut scripts = HashSet::new();
        for php in hosts.iter().flat_map(applications) {
            let path = php
                .root
                .as_ref()
                .ok_or(Error::StaticWeb)?
                .canonicalize()
                .map_err(|_| Error::StaticWeb)?;
            roots.insert(root_key(&path));
            scripts.extend(
                php.allowed_extensions
                    .iter()
                    .map(|name| name.to_ascii_lowercase()),
            );
        }
        Ok(Arc::new(Self {
            roots,
            scripts: Arc::new(scripts),
        }))
    }

    fn overlaps(&self, web: &Path) -> bool {
        let key = root_key(web);
        key.ancestors().any(|parent| self.roots.contains(parent))
            || self
                .roots
                .range(key.clone()..)
                .next()
                .is_some_and(|path| path.starts_with(key))
    }

    pub(crate) fn apply(
        &self,
        host: &VhostConfig,
        mut proxy: NativeHttp1RouteProxy,
    ) -> Result<NativeHttp1RouteProxy, Error> {
        if self.roots.is_empty() {
            return Ok(proxy);
        }
        let mixed = applications(host).next().is_some();
        let protect = |web: &mut NativeHttp1StaticWeb| {
            if mixed || self.overlaps(&web.root) {
                web.publication
                    .restrict_application(&self.scripts, host.web.public_extensions.as_deref())
                    .map_err(|_| Error::StaticWeb)?;
            }
            Ok::<_, Error>(())
        };
        let protect_errors = |proxy: &mut NativeHttp1Proxy| {
            proxy
                .error_pages
                .iter_mut()
                .try_for_each(|page| protect(&mut page.web))
        };
        if let Some(web) = &mut proxy.fallback_web {
            protect(web)?;
        }
        if let Some(php) = &mut proxy.fallback_php {
            php.error_webs().try_for_each(protect)?;
        }
        if let Some(upstream) = &mut proxy.fallback {
            protect_errors(upstream)?;
        }
        for route in &mut proxy.routes {
            match &mut route.action {
                NativeHttp1RouteAction::StaticWeb(web) => protect(web)?,
                NativeHttp1RouteAction::PhpFpm(php) => php.error_webs().try_for_each(protect)?,
                NativeHttp1RouteAction::Proxy(upstream) => protect_errors(upstream)?,
                NativeHttp1RouteAction::Redirect(_) => {}
                #[cfg(feature = "acme")]
                NativeHttp1RouteAction::AcmeHttp01(_) => {}
            }
        }
        Ok(proxy)
    }
}
