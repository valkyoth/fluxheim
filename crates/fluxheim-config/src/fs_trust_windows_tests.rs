use super::{
    create_confidential_file, create_private_directory_all, create_regular_file,
    existing_path_has_insecure_write_permissions, existing_path_is_non_regular_file,
    open_regular_file, open_regular_file_for_update,
    opened_file_has_insecure_confidential_permissions,
    opened_file_has_insecure_owner_or_write_permissions, sync_directory,
};
use windows_permissions::constants::{SeObjectType, SecurityInformation};
use windows_permissions::{LocalBox, SecurityDescriptor};

#[test]
fn default_temporary_file_is_trusted() {
    let file = tempfile::NamedTempFile::new().unwrap();
    assert!(!existing_path_has_insecure_write_permissions(file.path()).unwrap());
    assert!(!opened_file_has_insecure_owner_or_write_permissions(file.as_file()).unwrap());
}

#[test]
fn shared_fluxheim_test_root_and_missing_descendant_are_trusted() {
    let root = fluxheim_common::test_support::test_root();
    let missing = root.join("missing-security-test").join("config.toml");
    assert!(!existing_path_has_insecure_write_permissions(&root).unwrap());
    assert!(!existing_path_has_insecure_write_permissions(&missing).unwrap());
}

#[test]
fn canonical_executable_path_is_inspectable() {
    let executable = std::env::current_exe().unwrap().canonicalize().unwrap();
    existing_path_has_insecure_write_permissions(&executable).unwrap();
}

#[test]
fn retained_path_type_check_distinguishes_files_directories_and_missing_targets() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("token");
    std::fs::write(&file, b"secret").unwrap();

    assert!(existing_path_is_non_regular_file(directory.path()).unwrap());
    assert!(!existing_path_is_non_regular_file(&file).unwrap());
    assert!(!existing_path_is_non_regular_file(&directory.path().join("missing")).unwrap());
}

#[test]
fn newly_created_file_beside_executable_is_inspectable() {
    let executable = std::env::current_exe().unwrap().canonicalize().unwrap();
    let file = tempfile::NamedTempFile::new_in(executable.parent().unwrap()).unwrap();
    existing_path_has_insecure_write_permissions(file.path()).unwrap();
    opened_file_has_insecure_owner_or_write_permissions(file.as_file()).unwrap();
}

#[test]
fn missing_descendant_uses_trusted_existing_parent_handle() {
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing").join("config.toml");
    assert!(!existing_path_has_insecure_write_permissions(&missing).unwrap());
}

fn install_everyone_acl(path: &std::path::Path, access: &str) {
    let current = windows_permissions::utilities::current_process_sid().unwrap();
    let descriptor: LocalBox<SecurityDescriptor> = format!(
        "D:P(A;;FA;;;{})(A;;FA;;;SY)(A;;FA;;;BA)(A;;{access};;;WD)",
        current
    )
    .parse()
    .unwrap();
    windows_permissions::wrappers::SetNamedSecurityInfo(
        path,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl,
        None,
        None,
        descriptor.dacl(),
        None,
    )
    .unwrap();
}

#[test]
fn everyone_write_access_is_rejected() {
    let file = tempfile::NamedTempFile::new().unwrap();
    install_everyone_acl(file.path(), "FW");
    assert!(opened_file_has_insecure_owner_or_write_permissions(&file.reopen().unwrap()).unwrap());
    let error = open_regular_file(file.path()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
}

#[test]
fn everyone_read_access_is_only_rejected_for_confidential_files() {
    let file = tempfile::NamedTempFile::new().unwrap();
    install_everyone_acl(file.path(), "FR");
    let opened = file.reopen().unwrap();
    assert!(!opened_file_has_insecure_owner_or_write_permissions(&opened).unwrap());
    assert!(opened_file_has_insecure_confidential_permissions(&opened).unwrap());
}

#[test]
fn confidential_hardening_removes_inherited_everyone_access() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("secret.key");
    let opened = create_confidential_file(&path).unwrap();
    assert!(!opened_file_has_insecure_confidential_permissions(&opened).unwrap());
}

#[test]
fn confidential_creation_is_exclusive_until_the_protected_acl_is_installed() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("secret.key");
    let created = create_confidential_file(&path).unwrap();

    let error = std::fs::File::open(&path).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(32));

    drop(created);
    super::open_confidential_file(&path).unwrap();
}

#[test]
fn confidential_removal_requires_an_exclusive_single_link_handle() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("pending");
    let alias = directory.path().join("other");
    drop(create_confidential_file(&path).unwrap());
    std::fs::hard_link(&path, &alias).unwrap();
    assert_eq!(
        super::open_confidential_file_for_removal(&path, true)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );
    std::fs::remove_file(alias).unwrap();
    let opened = super::open_confidential_file_for_removal(&path, true).unwrap();
    assert!(std::fs::File::open(&path).is_err());
    fluxheim_windows_security::remove_open_regular_file(&opened).unwrap();
    drop(opened);
    assert!(!path.exists());
}

#[test]
fn private_creation_rejects_ambiguous_verbatim_inputs_before_normalizing() {
    let temp = tempfile::tempdir().unwrap();
    let parent = temp.path().canonicalize().unwrap();
    std::fs::create_dir(parent.join("nested")).unwrap();
    for suffix in [r"nested/leaf", r"nested\."] {
        let mut path = parent.clone().into_os_string();
        path.push(r"\");
        path.push(suffix);
        assert_eq!(
            create_confidential_file(std::path::Path::new(&path))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
    assert!(!parent.join("leaf").exists());
    assert_eq!(std::fs::read_dir(parent.join("nested")).unwrap().count(), 0);
}

#[test]
fn confidential_reopen_allows_readable_integrity_safe_parent() {
    let directory = tempfile::tempdir().unwrap();
    install_everyone_acl(directory.path(), "FR");
    let path = directory.path().join("secret.key");

    drop(create_confidential_file(&path).unwrap());

    super::open_confidential_file(&path).unwrap();
}

#[test]
fn integrity_file_create_and_update_use_the_retained_trusted_path() {
    use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.json");
    let mut created = create_regular_file(&path, true).unwrap();
    created.write_all(b"state").unwrap();
    drop(created);

    let mut opened = open_regular_file_for_update(&path).unwrap();
    opened.seek(SeekFrom::End(0)).unwrap();
    opened.write_all(b"-updated").unwrap();
    drop(opened);

    let mut contents = String::new();
    std::fs::File::open(path)
        .unwrap()
        .read_to_string(&mut contents)
        .unwrap();
    assert_eq!(contents, "state-updated");
}

#[test]
fn rejected_integrity_creation_removes_the_new_child() {
    let directory = tempfile::tempdir().unwrap();
    install_everyone_acl(directory.path(), "FW");
    let child = directory.path().join("rejected-state.json");

    let error = create_regular_file(&child, false).unwrap_err();

    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(!child.exists(), "rejected child was left on disk");
}

#[test]
fn inherit_only_everyone_write_access_blocks_child_creation() {
    let directory = tempfile::tempdir().unwrap();
    let current = windows_permissions::utilities::current_process_sid().unwrap();
    let descriptor: LocalBox<SecurityDescriptor> =
        format!("D:P(A;;FA;;;{current})(A;;FA;;;SY)(A;;FA;;;BA)(A;OIIO;FW;;;WD)")
            .parse()
            .unwrap();
    windows_permissions::wrappers::SetNamedSecurityInfo(
        directory.path(),
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl,
        None,
        None,
        descriptor.dacl(),
        None,
    )
    .unwrap();

    let child = directory.path().join("secret.key");
    assert!(existing_path_has_insecure_write_permissions(&child).unwrap());
    let error = create_confidential_file(&child).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
}

#[test]
fn everyone_delete_child_access_on_directory_is_rejected() {
    let directory = tempfile::tempdir().unwrap();
    install_everyone_acl(directory.path(), "DC");

    assert!(existing_path_has_insecure_write_permissions(directory.path()).unwrap());
}

#[test]
fn real_directory_flush_succeeds() {
    let directory = tempfile::tempdir().unwrap();

    sync_directory(directory.path()).unwrap();
}

#[test]
fn private_directory_tree_uses_protected_acl_creation() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("one").join("two");

    create_private_directory_all(&directory).unwrap();

    assert!(directory.is_dir());
    assert!(!existing_path_has_insecure_write_permissions(&directory).unwrap());
    let child = directory.join("child");
    std::fs::write(&child, b"private").unwrap();
    let file = std::fs::File::open(&child).unwrap();
    assert!(!opened_file_has_insecure_confidential_permissions(&file).unwrap());
    let acl = windows_permissions::wrappers::GetNamedSecurityInfo(
        &child,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl,
    )
    .unwrap();
    let dacl = acl.dacl().unwrap();
    let system = fluxheim_windows_security::process_sid().unwrap() == "S-1-5-18";
    assert!(dacl.len() == 3 || (system && dacl.len() == 2));
    for index in 0..dacl.len() {
        use windows_permissions::constants::{AccessRights, AceFlags, AceType};
        let ace = dacl.get_ace(index).unwrap();
        assert_eq!(ace.ace_type(), AceType::ACCESS_ALLOWED_ACE_TYPE);
        assert_eq!(ace.flags(), AceFlags::Inherited);
        assert_eq!(ace.mask(), AccessRights::FileAllAccess);
    }
}
