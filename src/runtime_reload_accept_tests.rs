use super::CertificateReloadControlBackgroundService;
use fluxheim_runtime::{FluxBackgroundReady, FluxBackgroundTask, NativeBackgroundSupervisor};
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn reload_accept_yields_with_queued_connections_and_backs_off_at_capacity() {
    for capacity in [0, 1] {
        let root = tempfile::tempdir_in(".").unwrap();
        // Keep the address short even under a deeply nested CI checkout.
        let path = std::path::Path::new(root.path().file_name().unwrap()).join("reload.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let service = CertificateReloadControlBackgroundService {
            listener,
            reloader: None,
            semaphore: Arc::new(tokio::sync::Semaphore::new(capacity)),
            read_timeout: Duration::from_secs(2),
        };
        let supervisor = NativeBackgroundSupervisor::new();
        let mut first = UnixStream::connect(&path).unwrap();
        let _queued = UnixStream::connect(&path).unwrap();
        if capacity != 0 {
            first.write_all(b"reload-certificates\n").unwrap();
        }
        let mut run = service.start(supervisor.shutdown_view(), FluxBackgroundReady::new(|| {}));
        assert!(futures::poll!(run.as_mut()).is_pending());
        if capacity == 0 {
            // Refuse the first caller immediately. A repoll must not accept
            // the next caller while the retry timer is pending.
            first.set_nonblocking(true).unwrap();
            assert_eq!(first.read(&mut [0]).unwrap(), 0);
            assert!(futures::poll!(run.as_mut()).is_pending());
        }
        let _second = service
            .listener
            .accept()
            .expect("second connection should still be queued");
        assert!(supervisor.shutdown());
        assert!(futures::poll!(run.as_mut()).is_ready());
        if capacity != 0 {
            first
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut response = String::new();
            first.read_to_string(&mut response).unwrap();
            assert_eq!(response, "error: certificate reload handle unavailable\n");
        }
    }
}
