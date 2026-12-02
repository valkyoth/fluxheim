use fluxheim_tls::read_upstream_tls_file;
use std::io;

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let path = fluxheim_common::test_support::unique_temp_path(label);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn upstream_tls_file_reader_rejects_oversized_files() {
        let directory = unique_temp_dir("native-upstream-tls-large");
        let path = directory.join("ca.pem");
        std::fs::write(&path, vec![b'a'; 1024 * 1024 + 1]).unwrap();

        let error = read_upstream_tls_file(&path).unwrap_err();

        assert!(
            error.kind() == io::ErrorKind::InvalidData,
            "unexpected error: {error:?}"
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn upstream_tls_file_reader_rejects_final_symlink() {
        use std::os::unix::fs::symlink;

        let directory = unique_temp_dir("native-upstream-tls-symlink");
        let target = directory.join("target.pem");
        let link = directory.join("linked.pem");
        std::fs::write(&target, b"not a real certificate").unwrap();
        symlink(&target, &link).unwrap();

        let error = read_upstream_tls_file(&link).unwrap_err();

        assert!(
            error.kind() == io::ErrorKind::PermissionDenied,
            "unexpected error: {error:?}"
        );
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(all(test, unix))]
#[path = "file_contract_tests.rs"]
mod contract_tests;
