# Windows Filesystem Security Audit

Audit date: 2026-12-15

This record covers the Windows filesystem security boundary used by Fluxheim
1.9.0 development. The original dependency review was recorded on 2026-09-12.
It is a scoped source audit, not a claim that every public API in the
dependency is safe for arbitrary use.

## windows-permissions 0.2.4

- Registry source: crates.io
- Cargo.lock checksum:
  `9e2ccdc3c6bf4d4a094e031b63fadd08d8e42abd259940eb8aa5fdc09d4bf9be`
- Reviewed criterion: safe to deploy for the exact API graph used by Fluxheim

The review followed every production call from
`crates/fluxheim-config/src/fs_trust_windows.rs` through:

- `LocalBox` allocation ownership and `LocalFree` destruction;
- current-process token opening, bounded `GetTokenInformation`, SID copying,
  and handle closure;
- SDDL-to-descriptor and string-to-SID allocations;
- handle-based `GetSecurityInfo` and `SetSecurityInfo`;
- owner and DACL references whose lifetime remains bounded by the owning
  security descriptor;
- `GetAclInformation` ACE counts and `GetAce` bounds;
- ACE header, mask, flags, and SID extraction;
- SID equality; and
- the conditional `Send` and `Sync` implementations on `LocalBox<T>`.

The reviewed allocation APIs return memory documented for `LocalFree`; each
successful allocation is owned by one `LocalBox`. ACL and SID references point
inside the live descriptor allocation and are not retained. ACE indexes are
bounded by the count returned by `GetAclInformation`. Process token handles are
closed on success and non-resize error paths. `LocalBox<T>` only implements
`Send` or `Sync` when `T` does, and Windows serializes the process local heap.

Fluxheim does not use the dependency's name-based descriptor lookup in
production. Name-based `SetNamedSecurityInfo` is confined to Windows tests.
APIs outside this call graph are not approved by this review and must not be
introduced without extending this record.

The trusted owner set includes the fixed Windows Modules Installer
(`TrustedInstaller`) service SID
`S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464`. This is a
well-known service identity defined by Windows, not a deployment-specific
account. Any change to that value requires a fresh ACL-policy review.

## Fluxheim Windows capability helper

`crates/fluxheim-windows-security` is the only first-party crate permitted to
use unsafe Rust for handle-relative Windows path traversal and mutation. The
reviewed source digest is
`90c12bc95f7d168c7d1b63b3fb727ad8878960ebde0f369c950c9ac127302223`.
It covers, in this order, each UTF-8 path, a NUL delimiter, the complete file,
and another NUL delimiter for:

- `crates/fluxheim-windows-security/src/lib.rs`;
- `crates/fluxheim-windows-security/src/file_mutation.rs`;
- `crates/fluxheim-windows-security/src/path_handles.rs`;
- `crates/fluxheim-windows-security/src/relative_open.rs`; and
- `crates/fluxheim-windows-security/src/listener.rs`.

First-party unsafe operations and their reviewed invariants are:

- The optional foreground handoff supervisor passes the PID of the child it
  just started to [WSADuplicateSocketW](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-wsaduplicatesocketw).
  It borrows a live listener and supplies a fully initialized, aligned
  `WSAPROTOCOL_INFOW`. Only the private child pipe carries this record. The
  public upgrade command cannot supply protocol records, PIDs or binary paths.
  The compile-time layout assertion checks the sum of all fixed-width
  integer fields (628 bytes, no pointers or padding). The receiver validates
  the address family, TCP stream type, protocol chain and terminated name.
- [WSASocketW](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-wsasocketw)
  receives the local aligned record, after Winsock initialization. An invalid
  socket takes the immediate last-error path; a valid socket transfers
  exactly once to a non-inheritable, overlapped `TcpListener`. The two
  `getsockopt` outputs are initialized and sized for `SO_ACCEPTCONN`; both
  the returned length and listening flag are checked. The worker checks the
  configured local address before activation. Rust drops rejected listeners.
  Native tests cover original-handle closure and a live two-listener switch.

- The ACME socket probe uses `FindFirstFileW` on the fixed socket name in
  the private publication directory. The UTF-16 input is NUL-terminated;
  embedded NULs and wildcard leaf names are rejected. Its aligned
  `WIN32_FIND_DATAW` is inspected only on success. Each successful search
  handle is closed once with `FindClose`. Both the reparse attribute and
  the exact AF_UNIX tag must match, so ordinary files and other reparse tags
  are not classified as sockets. This is classification, not an ACL check
  or an atomic delete: the directory is service-private and the gateway
  holds its exclusive ownership lock during stale-socket removal;
- `NtCreateFile` receives live, aligned `OBJECT_ATTRIBUTES`, `UNICODE_STRING`,
  and status storage; every relative open is rooted in a live parent handle,
  disables reparse traversal, and requests an explicit object type;
- successful native handles are transferred exactly once into
  `std::fs::File`, while failed calls never construct an owning Rust handle;
- `RtlNtStatusToDosError` is called only with the status returned by the
  immediately preceding native operation;
- `NtSetInformationFile` receives live source and destination-directory
  handles plus bounded, aligned rename or hard-link structures whose UTF-16
  payload lengths are checked before allocation and raw writes;
- `SetFileInformationByHandle` receives a live file handle opened with delete
  access and an exact `FILE_DISPOSITION_INFO` value;
- `GetFileInformationByHandle` receives a borrowed live `File` handle and a
  correctly aligned, initialized `BY_HANDLE_FILE_INFORMATION` output. Failure
  returns the OS error before inspecting output. The single-link caller requires
  a regular file and exactly one link. The helper does not close or transfer ownership of
  the borrowed handle, follow a new pathname, or allocate variable-size storage;
- private-directory creation retains the inspected parent handle and uses
  `NtCreateFile` with `FILE_CREATE`, `FILE_DIRECTORY_FILE`,
  `OBJ_DONT_REPARSE`, and the live protected DACL supplied through
  `OBJECT_ATTRIBUTES.SecurityDescriptor`, avoiding a second absolute path
  resolution; and
- raw writes into variable-length rename and link structures stay within the
  checked allocation and use the Windows-declared field layout.

The helper validates relative components, rejects alternate data stream and
separator syntax, retains each parent handle, and combines
`OBJ_DONT_REPARSE`, `FILE_OPEN_REPARSE_POINT`, and explicit directory/file type
requirements. Returned handles are checked again for reparse attributes and
object type before exposure to safe crates.

The configuration trust checker consumes the retained handle chain directly:
it evaluates the target, creation parent, and ancestors without reopening
their names between inspection and use.

The reviewed public surface comprises regular-file open/create/update,
handle-relative traversal, retained path inspection, exclusive confidential
creation, directory ACL-update and synchronization opens, private-directory
creation, regular-file rename/hard-link/removal, handle-based removal, and the
`RetainedPathHandles` target/ancestor accessors and retained-handle single-link
and file identity inspection. New ordinary-file creation
handles include delete access because callers may reject and remove a file
after evaluating its retained parent ACLs.

Any expansion of this crate's unsafe API or any `windows-permissions` lockfile
change requires a new dated review and updated checksum evidence. The normal
validator hashes the complete first-party boundary, so any source change also
requires an explicit review-date and digest update.

## November 14 Review Follow-Up

Commit 24 added `regular_file_has_single_link` for conservative recovery cleanup
but left this validator's prior fingerprint unchanged. The scoped delta is the
safe wrapper and its single Windows FFI call described above. Native Windows
tests check one link, then create a hard link and recheck the same retained
handle. The check is an observation, not a claim to atomically exclude changes
by the trusted filesystem owner. No dependency version or existing traversal,
ACL, rename or deletion primitive changed. Commit 25 updates this record and
the pinned validator after review; it does not alter that helper's runtime code.

## December 15 File Identity Review

Commit 55 shares the existing `GetFileInformationByHandle` call between the
single-link check and `file_identity`. Neither caller reopens the path.
The new caller widens the two unsigned 32-bit file index fields before
shifting the high half by 32 and combining them, and keeps the volume serial
number separately. This tuple distinguishes opened files for local static
caching; it is not a content digest or an authorization decision. File IDs
may be reused after deletion. The API does not change the FFI surface, access
rights, or handle ownership. The native Windows tests cover replacement while
the original handle remains open, cache misses for the new file and continued
access to the original bytes. The single-link tests remain unchanged.
