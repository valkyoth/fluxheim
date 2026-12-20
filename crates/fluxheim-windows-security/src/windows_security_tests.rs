use std::io::Read as _;

use super::*;

#[test]
fn rejects_non_relative_components_before_native_open() {
    assert!(validated_relative_components(Path::new("../outside")).is_err());
    assert!(validated_relative_components(Path::new("file:stream")).is_err());
    assert!(validated_relative_components(Path::new("")).is_err());
}

#[test]
fn static_open_does_not_require_parent_listing() {
    use windows_permissions::constants::{SeObjectType, SecurityInformation};
    use windows_permissions::wrappers::SetNamedSecurityInfo;
    use windows_sys::Win32::Storage::FileSystem::FILE_LIST_DIRECTORY;
    let temp = tempfile::tempdir().unwrap();
    let parent = temp.path().join("parent");
    let root = parent.join("site");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("asset"), b"content").unwrap();
    let staging = root.join("staging");
    let published = root.join("published");
    let link = parent.join("linked");
    let private = parent.join("private");
    let secret = parent.join("secret");
    std::fs::write(&staging, b"initial").unwrap();
    let set = |sddl: &str| {
        let descriptor: windows_permissions::LocalBox<windows_permissions::SecurityDescriptor> =
            sddl.parse().unwrap();
        SetNamedSecurityInfo(
            &parent,
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
            None,
            None,
            descriptor.dacl(),
            None,
        )
        .unwrap();
    };
    let user = process_sid().unwrap();
    // Probe the exact right on the same native open path as traversal.
    // read_dir uses FindFirstFileExW, which can succeed on hosted runners.
    let list_access = || {
        open_existing_directory_with_ancestors(&parent, ANCESTOR_ACCESS | FILE_LIST_DIRECTORY)
            .map(drop)
    };
    let grant = format!("(A;OICI;FA;;;{user})");
    set(&format!(
        "D:P(D;;0x{FILE_LIST_DIRECTORY:x};;;{user}){grant}"
    ));
    let listing = list_access();
    let inspected = inspect_absolute_path(&root);
    let opened = open_regular_file_beneath(&root, Path::new("asset"));
    // Test both a restricted ancestor and a restricted immediate parent.
    // Restore listing before making assertions so the fixture can be removed.
    let renamed = rename_regular_file(&staging, &published);
    let linked = create_hard_link_regular_file(&root.join("asset"), &link);
    let created = create_private_directory(&private);
    let exclusive = create_new_exclusive_regular_file_with_ancestors(&secret);
    let replaced = replace_regular_file(&root.join("asset"), &published);
    set(&format!("D:P{grant}"));
    assert_eq!(listing.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    list_access().expect("listing must succeed once the explicit deny is removed");
    assert!(inspected.unwrap().target_exists());
    let mut body = String::new();
    opened.unwrap().read_to_string(&mut body).unwrap();
    assert_eq!(body, "content");
    renamed.unwrap();
    linked.unwrap();
    created.unwrap();
    drop(exclusive.unwrap());
    replaced.unwrap();
    assert!(private.is_dir());
    assert_private_acl(&secret, false);
    assert_eq!(std::fs::read(&link).unwrap(), b"content");
    assert_eq!(std::fs::read(&published).unwrap(), b"content");
    assert!(!staging.exists());
}

#[test]
fn private_creation_uses_one_validated_verbatim_path() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let nested = root.join("nested");
    std::fs::create_dir(&nested).unwrap();
    for suffix in [r"nested/leaf", r"nested\."] {
        let mut path = root.clone().into_os_string();
        path.push(r"\");
        path.push(suffix);
        assert!(
            matches!(create_new_exclusive_regular_file_with_ancestors(Path::new(&path)),
            Err(error) if error.kind() == io::ErrorKind::InvalidInput)
        );
    }
    assert!(!root.join("leaf").exists());
    assert_eq!(std::fs::read_dir(&nested).unwrap().count(), 0);
    let valid = nested.join("leaf");
    drop(create_new_exclusive_regular_file_with_ancestors(&valid).unwrap());
    assert_private_acl(&valid, false);
    let shared = nested.join("bin");
    let opened = create_new_shared_private_file_with_ancestors(&shared).unwrap();
    assert_private_acl(&shared, false);
    assert_eq!(
        file_identity(opened.target().unwrap()).unwrap(),
        file_identity(&File::open(&shared).unwrap()).unwrap()
    );
}

#[test]
fn opens_nested_regular_file_relative_to_retained_directories() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("nested")).unwrap();
    std::fs::write(root.path().join("nested").join("asset.txt"), b"asset").unwrap();

    let mut file = open_regular_file_beneath(root.path(), Path::new("nested/asset.txt"))
        .expect("handle-relative open should succeed");
    let mut body = String::new();
    file.read_to_string(&mut body).unwrap();

    assert_eq!(body, "asset");
}

#[test]
fn absolute_inspection_retains_each_opened_component_handle() {
    let root = tempfile::tempdir().unwrap();
    let nested = root.path().join("nested");
    let target = nested.join("asset.txt");
    std::fs::create_dir(&nested).unwrap();
    std::fs::write(&target, b"asset").unwrap();

    let absolute = target.canonicalize().unwrap();
    let inspected = inspect_absolute_path(&absolute).unwrap();

    assert!(inspected.target_exists());
    assert!(inspected.handles().len() >= 3);
    assert!(inspected.target().unwrap().metadata().unwrap().is_file());
}

#[test]
fn absolute_inspection_stops_at_the_retained_parent_of_a_missing_path() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let inspected = inspect_absolute_path(&root.join("missing").join("asset.txt")).unwrap();

    assert!(!inspected.target_exists());
    assert!(inspected.target().is_err());
    assert!(
        inspected
            .handles()
            .last()
            .unwrap()
            .metadata()
            .unwrap()
            .is_dir()
    );
}

#[test]
fn absolute_create_rename_open_and_remove_stay_handle_relative() {
    use std::io::Write as _;

    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    assert!(
        root.as_os_str().to_string_lossy().starts_with(r"\\?\"),
        "Windows canonical paths must exercise verbatim path handling"
    );
    let source = root.join("source.bin");
    let destination = root.join("destination.bin");
    let mut created = create_new_regular_file(&source, true).unwrap();
    created.write_all(b"state").unwrap();
    drop(created);

    rename_regular_file(&source, &destination).unwrap();
    assert!(!source.exists());
    let mut opened = open_existing_regular_file(&destination, false).unwrap();
    let mut contents = Vec::new();
    opened.read_to_end(&mut contents).unwrap();
    assert_eq!(contents, b"state");
    drop(opened);

    remove_regular_file(&destination).unwrap();
    assert!(!destination.exists());
}

#[test]
fn newly_created_regular_file_handle_supports_rejection_cleanup() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().canonicalize().unwrap().join("rejected.bin");
    let opened = create_new_regular_file_with_ancestors(&target, false).unwrap();

    remove_open_regular_file(opened.target().unwrap()).unwrap();
    drop(opened);

    assert!(!target.exists(), "rejected creation was not removed");
}

#[test]
fn hard_link_is_created_from_the_retained_source_handle() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source.bin");
    let destination = root.path().join("linked.bin");
    std::fs::write(&source, b"state").unwrap();

    let handle = open_existing_regular_file(&source, false).unwrap();
    assert!(regular_file_has_single_link(&handle).unwrap());

    create_hard_link_regular_file(&source, &destination).unwrap();
    assert!(!regular_file_has_single_link(&handle).unwrap());

    assert_eq!(std::fs::read(destination).unwrap(), b"state");
}

#[test]
fn private_directory_is_created_with_a_protected_acl() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("private");

    create_private_directory(&directory).unwrap();
    let child = directory.join("child");
    std::fs::write(&child, b"private").unwrap();
    assert_private_acl(&child, true);
    let nested = directory.join("nested");
    std::fs::create_dir(&nested).unwrap();
    let grandchild = nested.join("child");
    std::fs::write(&grandchild, b"private").unwrap();
    assert_private_acl(&grandchild, true);

    let descriptor = windows_permissions::wrappers::GetNamedSecurityInfo(
        &directory,
        windows_permissions::constants::SeObjectType::SE_FILE_OBJECT,
        windows_permissions::constants::SecurityInformation::Dacl,
    )
    .unwrap();
    assert!(
        descriptor
            .as_sddl()
            .unwrap()
            .to_string_lossy()
            .contains("D:P")
    );
}

fn assert_private_acl(path: &Path, inherited: bool) {
    let descriptor = windows_permissions::wrappers::GetNamedSecurityInfo(
        path,
        windows_permissions::constants::SeObjectType::SE_FILE_OBJECT,
        windows_permissions::constants::SecurityInformation::Dacl,
    )
    .unwrap();
    let current = private_acl::process_sid().unwrap();
    assert!(
        matches_private_acl(&descriptor, &current, inherited),
        "{descriptor:?}"
    );
}

fn matches_private_acl(
    descriptor: &windows_permissions::SecurityDescriptor,
    current: &str,
    inherited: bool,
) -> bool {
    use windows_permissions::constants::{AccessRights, AceFlags, AceType};
    use windows_permissions::{LocalBox, Sid};

    let Some(acl) = descriptor.dacl() else {
        return false;
    };
    // SDDL can abbreviate the account name. Compare binary SIDs instead.
    let user: LocalBox<Sid> = current.parse().unwrap();
    let system: LocalBox<Sid> = "S-1-5-18".parse().unwrap();
    let admins: LocalBox<Sid> = "S-1-5-32-544".parse().unwrap();
    let mut expected = vec![system.as_ref(), admins.as_ref()];
    // Windows may keep both identical SYSTEM grants or merge them.
    if user.as_ref() != system.as_ref() || acl.len() != 2 {
        expected.push(user.as_ref());
    }
    let flags = if inherited {
        AceFlags::Inherited
    } else {
        AceFlags::empty()
    };
    for index in 0..acl.len() {
        let ace = acl.get_ace(index).unwrap();
        if ace.ace_type() != AceType::ACCESS_ALLOWED_ACE_TYPE
            || ace.flags() != flags
            || ace.mask() != AccessRights::FileAllAccess
        {
            return false;
        }
        let Some(pos) = expected.iter().position(|sid| Some(*sid) == ace.sid()) else {
            return false;
        };
        expected.swap_remove(pos);
    }
    expected.is_empty()
        && descriptor
            .as_sddl()
            .unwrap()
            .to_string_lossy()
            .contains("D:P")
            != inherited
}

#[test]
fn private_acl_matches_sids_and_only_allows_system_coalescing() {
    let matches = |sddl: &str, user: &str, inherited| {
        let descriptor: windows_permissions::LocalBox<windows_permissions::SecurityDescriptor> =
            sddl.parse().unwrap();
        matches_private_acl(&descriptor, user, inherited)
    };
    let system = "S-1-5-18";
    let merged = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";
    assert!(matches(merged, system, false));
    assert!(matches(
        "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;SY)",
        system,
        false
    ));
    assert!(matches(
        "D:(A;ID;FA;;;BA)(A;ID;FA;;;LS)(A;ID;FA;;;SY)",
        "S-1-5-19",
        true
    ));
    let admin = "S-1-5-21-1-2-3-500";
    let grants = "D:P(A;;FA;;;SY)(A;;FA;;;S-1-5-21-1-2-3-500)(A;;FA;;;BA)";
    assert!(matches(grants, admin, false));
    assert!(!matches(grants, "S-1-5-21-4-5-6-500", false));
    assert!(!matches(merged, admin, false));
    assert!(!matches(merged, system, true));
    assert!(!matches(
        "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)",
        system,
        false
    ));
    assert!(!matches("D:P(A;;FA;;;SY)(A;;FR;;;BA)", system, false));
    assert!(!matches(
        "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BA)",
        system,
        false
    ));
}

#[test]
fn private_creation_is_protected_and_exclusive_before_first_write() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("private");
    let opened = create_new_exclusive_regular_file_with_ancestors(&path).unwrap();
    assert!(std::fs::File::open(&path).is_err());
    assert!(opened.target().unwrap().metadata().unwrap().is_file());
    drop(opened);
    assert_private_acl(&path, false);
}

#[test]
fn rename_requires_explicit_replacement_and_supports_single_character_names() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("s");
    let dest = root.path().join("d");
    let link = root.path().join("l");
    std::fs::write(&source, b"new").unwrap();
    std::fs::write(&dest, b"existing").unwrap();
    let mut previous = open_existing_regular_file(&dest, false).unwrap();
    let before = file_identity(&previous).unwrap();
    assert_eq!(
        rename_regular_file(&source, &dest).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(std::fs::read(&dest).unwrap(), b"existing");
    let handle = open_regular_file_for_mutation(&source).unwrap();
    let id = file_identity(&handle).unwrap();
    assert_ne!(id, before);
    create_hard_link_open_regular_file(&handle, &link).unwrap();
    assert_eq!(file_identity(&File::open(&link).unwrap()).unwrap(), id);
    assert!(create_hard_link_open_regular_file(&handle, &dest).is_err());
    replace_open_regular_file(&handle, &dest).unwrap();
    assert_eq!(file_identity(&File::open(&dest).unwrap()).unwrap(), id);
    let mut old = String::new();
    previous.read_to_string(&mut old).unwrap();
    assert_eq!(old, "existing");
    remove_open_regular_file(&handle).unwrap();
    drop(handle);
    assert!(!dest.exists());
    assert_eq!(std::fs::read(link).unwrap(), b"new");
}

#[test]
fn pinned_source_is_not_reopened_for_link_rename_or_delete() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let moved = root.path().join("moved");
    let dest = root.path().join("destination");
    let link = root.path().join("link");
    std::fs::write(&source, b"original").unwrap();
    let handle = open_regular_file_for_mutation(&source).unwrap();
    std::fs::rename(&source, &moved).unwrap();
    std::fs::write(&source, b"replacement").unwrap();
    create_hard_link_open_regular_file(&handle, &link).unwrap();
    rename_open_regular_file(&handle, &dest).unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), b"original");
    assert_eq!(std::fs::read(&link).unwrap(), b"original");
    let reader = File::open(&dest).unwrap();
    remove_open_regular_file(&handle).unwrap();
    drop(handle);
    assert!(!dest.exists());
    assert_eq!(std::fs::read(source).unwrap(), b"replacement");
    drop(reader);
}

#[test]
fn rejects_aliases_devices_network_paths_wildcards_and_excess_depth() {
    let root = tempfile::tempdir().unwrap();
    for name in ["HTPASS~1", "PROGRA~1.TXT", "ab~123.X", "a\u{e9}bcde~1.ext"] {
        std::fs::write(root.path().join(name), b"not published").unwrap();
        assert!(open_regular_file_beneath(root.path(), Path::new(name)).is_err());
    }
    for name in ["a~text", "verylong~1", "file~1.long"] {
        assert!(!looks_like_short_name(OsStr::new(name)));
    }
    for path in [
        r"\\host\share\file",
        r"\\?\UNC\host\share\file",
        r"\\.\pipe\name",
    ] {
        assert!(absolute_root_and_optional_relative(Path::new(path)).is_err());
    }
    for pattern in ["a*", "a?", "a<", "a>", "a\""] {
        assert_eq!(
            is_local_socket(&root.path().join(pattern))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    let plain = root.path().join("plain");
    std::fs::write(&plain, b"not a socket").unwrap();
    assert!(!is_local_socket(&plain).unwrap());
    let deep: PathBuf = std::iter::repeat_n("x", 256).collect();
    assert_eq!(validated_relative_components(&deep).unwrap().len(), 256);
    assert_eq!(
        open_regular_file_beneath(root.path(), &deep)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let too_deep = deep.join("x");
    assert!(validated_relative_components(&too_deep).is_err());
    assert!(open_absolute_parent(&root.path().join(&too_deep)).is_err());
    assert_eq!(
        open_regular_file_beneath(root.path(), &too_deep)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn root_targets_use_the_requested_access_without_changing_the_acl() {
    let dir = tempfile::tempdir().unwrap();
    let (drive, _) = absolute_root_and_optional_relative(dir.path()).unwrap();
    for root in [&drive, &drive.canonicalize().unwrap()] {
        assert_eq!(
            open_existing_directory_for_acl_update(root)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    for access in [READ_CONTROL, GENERIC_WRITE | READ_CONTROL] {
        let expected = open_root_directory(&drive, access | FILE_READ_ATTRIBUTES | SYNCHRONIZE);
        let actual = open_existing_directory_with_ancestors(&drive, access);
        assert_eq!(
            actual.err().map(|e| e.kind()),
            expected.err().map(|e| e.kind())
        );
    }
    assert!(open_existing_regular_file(&drive, false).is_err());
}

#[test]
fn recognizes_bound_local_socket_by_handle() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("s");
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
    socket
        .bind(&socket2::SockAddr::unix(dunce::simplified(&path)).unwrap())
        .unwrap();
    assert!(is_local_socket(&path).unwrap());
}

#[test]
fn private_directory_creation_rejects_a_junction_parent() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let junction = root.path().join("junction");
    let status = std::process::Command::new("cmd.exe")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(dunce::simplified(&junction))
        .arg(dunce::simplified(outside.path()))
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "failed to create test directory junction");

    let result = create_private_directory(&junction.join("private"));
    std::fs::remove_dir(&junction).unwrap();

    assert!(result.is_err(), "directory creation traversed a junction");
    assert!(!outside.path().join("private").exists());
}

#[test]
fn acl_update_opener_retains_parent_handles_and_requires_a_directory() {
    let root = tempfile::tempdir().unwrap();
    let nested = root.path().join("nested");
    let file = root.path().join("file.txt");
    std::fs::create_dir(&nested).unwrap();
    std::fs::write(&file, b"not-a-directory").unwrap();

    let opened = open_existing_directory_for_acl_update(&nested)
        .expect("directory ACL-update open should succeed");
    assert!(opened.metadata().unwrap().is_dir());
    assert!(open_existing_directory_for_acl_update(&file).is_err());
}

#[test]
fn rejects_directory_junction_component() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), b"outside").unwrap();
    let junction = root.path().join("junction");
    let status = std::process::Command::new("cmd.exe")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(dunce::simplified(&junction))
        .arg(dunce::simplified(outside.path()))
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "failed to create test directory junction");

    let result = open_regular_file_beneath(root.path(), Path::new("junction/secret.txt"));
    std::fs::create_dir(outside.path().join("site")).unwrap();
    std::fs::write(outside.path().join("site/public"), b"fixture").unwrap();
    let above = open_regular_file_beneath(&junction.join("site"), Path::new("public"));
    let absolute_result = inspect_absolute_path(&junction.join("secret.txt"));
    std::fs::remove_dir(&junction).unwrap();

    assert!(result.is_err(), "directory junction traversal was accepted");
    assert!(above.is_err(), "junction above the root was followed");
    assert!(
        absolute_result.is_err(),
        "absolute inspection accepted a directory junction"
    );
}
