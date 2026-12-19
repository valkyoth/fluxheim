use std::io;
use std::net::SocketAddr;

use super::{NativeHttp1ProxyListenerHandle, NativeHttp1ProxyRuntimeHandle};
use crate::NativeHttp1Error;

impl NativeHttp1ProxyRuntimeHandle {
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.listeners
            .iter()
            .map(|listener| listener.local_addr)
            .collect()
    }

    pub fn abort_all(&self) {
        for listener in &self.listeners {
            if let Some(handle) = &listener.handle {
                handle.abort();
            }
        }
    }

    pub async fn join(self) -> Vec<Result<(), NativeHttp1Error>> {
        let mut results = Vec::with_capacity(self.listeners.len());
        self.join_each(|result| results.push(result)).await;
        results
    }

    /// Report each joined listener before waiting on the next one so that
    /// a drain timeout cannot discard a failure already observed.
    pub async fn join_each(mut self, mut report: impl FnMut(Result<(), NativeHttp1Error>)) {
        for listener in std::mem::take(&mut self.listeners) {
            match listener.join().await {
                None => {}
                Some(Ok(result)) => report(result),
                Some(Err(error)) if error.is_cancelled() => {}
                Some(Err(error)) => {
                    report(Err(NativeHttp1Error::Io(io::Error::other(error))));
                }
            }
        }
    }
}

impl NativeHttp1ProxyListenerHandle {
    async fn join(
        mut self,
    ) -> Option<Result<Result<(), NativeHttp1Error>, tokio::task::JoinError>> {
        let handle = self.handle.as_mut()?;
        let result = handle.await;
        self.handle.take();
        Some(result)
    }
}

impl Drop for NativeHttp1ProxyListenerHandle {
    fn drop(&mut self) {
        if let Some(handle) = &self.handle {
            handle.abort();
        }
    }
}

impl Drop for NativeHttp1ProxyRuntimeHandle {
    fn drop(&mut self) {
        for listener in &mut self.listeners {
            if let Some(handle) = &listener.handle {
                handle.abort();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reports_failure_before_a_later_listener_stalls() {
        let (done, ready) = tokio::sync::oneshot::channel();
        let failed = tokio::spawn(async move {
            done.send(()).unwrap();
            Err(io::Error::other("listener failure").into())
        });
        ready.await.unwrap();
        let stalled = tokio::spawn(std::future::pending());
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let runtime = NativeHttp1ProxyRuntimeHandle {
            listeners: [failed, stalled]
                .into_iter()
                .map(|handle| NativeHttp1ProxyListenerHandle {
                    local_addr: addr,
                    handle: Some(handle),
                })
                .collect(),
        };
        let mut errors = Vec::new();
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            runtime.join_each(|result| errors.push(result.unwrap_err().to_string())),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(errors, ["HTTP/1 IO error: listener failure"]);
    }
}
