use super::{
    NativeBlockingWorkClass, NativeHttp1Request, NativeHttp1Response, NativeHttp1StaticWeb,
    NativeStaticFile, acquire_static_response_retention, static_response_capacity_unavailable,
    try_acquire_request_blocking_work, with_static_conditions,
};

impl NativeHttp1StaticWeb {
    #[cfg(feature = "php-fpm")]
    pub(crate) async fn php_download(
        &self,
        request: &NativeHttp1Request,
        path: String,
        limit: u64,
    ) -> Option<NativeHttp1Response> {
        let Ok(permit) = try_acquire_request_blocking_work(NativeBlockingWorkClass::Static) else {
            return Some(static_response_capacity_unavailable());
        };
        let web = self.clone();
        let file = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            web.resolve_php_download(&path, limit)
        })
        .await
        .ok()?
        .ok()?;
        self.serve_opened_file(request, file).await
    }

    pub(super) async fn serve_opened_file(
        &self,
        request: &NativeHttp1Request,
        file: NativeStaticFile,
    ) -> Option<NativeHttp1Response> {
        let bytes = with_static_conditions(request, |conditions| {
            self.file_response_reservation_bytes(request, &file, conditions, true)
        })?;
        let Ok(retention) = acquire_static_response_retention(bytes).await else {
            return Some(static_response_capacity_unavailable());
        };
        let Ok(blocking_permit) =
            try_acquire_request_blocking_work(NativeBlockingWorkClass::Static)
        else {
            return Some(static_response_capacity_unavailable());
        };
        let web = self.clone();
        let request = request.metadata_snapshot();
        match tokio::task::spawn_blocking(move || {
            let _blocking_permit = blocking_permit;
            // A cancelled read still accounts for the bytes held by its worker.
            web.cached_file_response(&request, &file)
                .with_retention(retention)
        })
        .await
        {
            Ok(response) => Some(response),
            Err(error) => {
                log::error!(target: "fluxheim::native_http1", "static response task failed: {error}");
                Some(
                    NativeHttp1Response::new(500, "Internal Server Error", b"internal error\n")
                        .close_connection(),
                )
            }
        }
    }
}

#[cfg(all(test, feature = "php-fpm"))]
mod tests {
    use crate::native_http1_route_static_web_tests::static_fixture_slot;
    use crate::{NativeHttp1Request, NativeHttp1StaticWeb};
    use std::fs;

    #[tokio::test]
    async fn php_download_uses_the_open_handle_if_replaced_before_body_read() {
        let _slot = static_fixture_slot().await;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("report.txt");
        fs::write(&path, b"first").unwrap();
        let web = NativeHttp1StaticWeb::from_config(&fluxheim_config::WebConfig {
            root: Some(temp.path().canonicalize().unwrap()),
            ..Default::default()
        })
        .unwrap()
        .unwrap();
        let file = web.resolve_php_download("/report.txt", 5).unwrap();
        match fs::rename(&path, temp.path().join("previous.txt")) {
            Ok(()) => fs::write(&path, b"later").unwrap(),
            #[cfg(windows)]
            Err(error) if matches!(error.raw_os_error(), Some(5 | 32)) => {
                assert_eq!(fs::read(&path).unwrap(), b"first")
            }
            Err(error) => panic!("rename failed: {error}"),
        }
        let request = NativeHttp1Request {
            method: "GET".into(),
            peer_addr: None,
            local_addr: None,
            effective_client_addr: None,
            downstream_tls: false,
            tls_identity: None,
            geo_context: None,
            target: "/index.php".into(),
            version: fluxheim_protocol::Http1Version::Http11,
            headers: vec![],
            body: Default::default(),
            trailers: vec![],
        };
        let response = web.serve_opened_file(&request, file).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.body(), b"first");
    }
}
