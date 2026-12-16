use super::*;

#[test]
fn private_unix_listener_replaces_socket_and_rejects_files() {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let test_dir = tempfile::tempdir_in(".").unwrap();
    let socket_path = test_dir.path().join("reload.sock");

    let first = replace_private_unix_listener(&socket_path).unwrap();
    let metadata = std::fs::symlink_metadata(&socket_path).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

    assert_eq!(
        AdminOpsSocketPlan::new(socket_path.clone(), 0o660)
            .bind()
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::AddrInUse
    );
    drop(first);
    let second = replace_private_unix_listener(&socket_path).unwrap();
    drop(second);

    let file_path = test_dir.path().join("not-a-socket");
    std::fs::write(&file_path, b"nope").unwrap();
    let error = match replace_private_unix_listener(&file_path) {
        Ok(listener) => {
            drop(listener);
            panic!("non-socket path accepted")
        }
        Err(error) => error,
    };
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);

    assert_eq!(std::fs::read(&file_path).unwrap(), b"nope");
}

#[test]
fn operations_socket_applies_modes_without_changing_other_endpoints() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    let dir = tempfile::tempdir_in(".").unwrap();
    let path = dir.path().join("ops.sock");
    for mode in [0o600, 0o620, 0o640, 0o660, 0o770] {
        let listener = AdminOpsSocketPlan::new(path.clone(), mode).bind().unwrap();
        let client = UnixStream::connect(&path).unwrap();
        let _ = listener.accept().unwrap();
        drop(client);
        assert_eq!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            mode
        );
    }
    let _private = replace_private_unix_listener(&path).unwrap();
    for mode in [0o000, 0o440, 0o666, 0o1600] {
        assert!(AdminOpsSocketPlan::new(path.clone(), mode).bind().is_err());
    }
    assert_eq!(
        std::fs::symlink_metadata(&path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn operations_socket_preserves_non_sockets_and_rejects_untrusted_directories() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir_in(".").unwrap();
    let plan = AdminOpsSocketPlan::new(dir.path().join("ops.sock"), 0o660);
    let file = dir.path().join("keep");
    std::fs::write(&file, b"sentinel").unwrap();
    symlink("keep", plan.path()).unwrap();
    assert_eq!(
        plan.bind().unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert!(plan.path().is_symlink());
    assert_eq!(std::fs::read(&file).unwrap(), b"sentinel");
    std::fs::remove_file(plan.path()).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(
        plan.bind().unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}
