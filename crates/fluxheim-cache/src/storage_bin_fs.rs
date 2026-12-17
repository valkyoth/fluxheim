use rustix::fs::{self, AtFlags, Mode, OFlags};
use rustix::io::Errno;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

fn denied() -> io::Error {
    io::Error::new(
        ErrorKind::PermissionDenied,
        "cache path requires trusted ownership and permissions",
    )
}

fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn verify_directory(file: &File, leaf: bool) -> io::Result<()> {
    let stat = fs::fstat(file)?;
    // A root-owned sticky temporary ancestor cannot replace a trusted child.
    // Never allow the cache directory itself to be shared in this way.
    let sticky = !leaf && stat.st_uid == 0 && stat.st_mode & 0o1000 != 0;
    if (stat.st_uid != uid() && (leaf || stat.st_uid != 0))
        || (stat.st_mode & 0o022 != 0 && !sticky)
    {
        return Err(denied());
    }
    Ok(())
}

fn directory_flags(leaf: bool) -> OFlags {
    let flags = OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    #[cfg(target_os = "linux")]
    if !leaf {
        return flags | OFlags::PATH;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = leaf;
    flags | OFlags::RDONLY
}

fn child_directory(parent: &File, name: &OsStr, create: bool, leaf: bool) -> io::Result<File> {
    let open = || fs::openat(parent, name, directory_flags(leaf), Mode::empty());
    let fd = match open() {
        Err(Errno::NOENT) if create => {
            match fs::mkdirat(parent, name, Mode::RWXU) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(error) => return Err(error.into()),
            }
            open()?
        }
        result => result?,
    };
    let file = File::from(fd);
    verify_directory(&file, leaf)?;
    Ok(file)
}

/// Walk and pin a service-owned cache directory, optionally creating missing
/// components only below already verified handles.
pub fn open_cache_directory(path: &Path, create: bool) -> io::Result<File> {
    let path = std::path::absolute(path)?;
    if path.components().any(|c| matches!(c, Component::ParentDir)) || path.file_name().is_none() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut dir = File::from(fs::open("/", directory_flags(false), Mode::empty())?);
    verify_directory(&dir, false)?;
    let mut components = path.components().peekable();
    while let Some(component) = components.next() {
        if let Component::Normal(name) = component {
            dir = child_directory(&dir, name, create, components.peek().is_none())?;
        }
    }
    Ok(dir)
}

fn private_directory(file: File) -> io::Result<File> {
    if fs::fstat(&file)?.st_mode & 0o077 != 0 {
        return Err(denied());
    }
    Ok(file)
}

/// Open the private storage-bin root, including before taking its lease.
pub fn open_storage_bin_root(root: &Path, create: bool) -> io::Result<File> {
    private_directory(open_cache_directory(root, create)?)
}

#[derive(Debug)]
pub(crate) struct BinDirectory {
    root: File,
    bins: Arc<File>,
    path: PathBuf,
}

impl BinDirectory {
    pub(crate) fn open(root: &Path, create: bool) -> io::Result<Self> {
        let name = crate::storage_bin::STORAGE_BIN_DATA_DIR;
        let path = root.join(name);
        let root = open_storage_bin_root(root, create)?;
        let bins = private_directory(child_directory(&root, OsStr::new(name), create, true)?)?;
        Ok(Self {
            root,
            bins: Arc::new(bins),
            path,
        })
    }

    pub(crate) fn entries(&self) -> io::Result<fs::Dir> {
        Ok(fs::Dir::read_from(&*self.bins)?)
    }

    pub(crate) fn leaf(&self, path: &Path) -> io::Result<StorageBinSafePath> {
        for dir in [&self.root, self.bins.as_ref()] {
            let stat = fs::fstat(dir)?;
            if stat.st_uid != uid() || stat.st_mode & 0o077 != 0 {
                return Err(denied());
            }
        }
        StorageBinSafePath::in_directory(self.bins.clone(), &self.path, path)
    }
}

pub(crate) fn prepare_storage_bin_data_dir(root: &Path, path: &Path) -> io::Result<PathBuf> {
    if path != root.join(crate::storage_bin::STORAGE_BIN_DATA_DIR) {
        return Err(denied());
    }
    BinDirectory::open(root, true)?;
    Ok(path.to_owned())
}

pub(crate) fn storage_bin_temp_path(parent: &Path, label: &str) -> std::io::Result<PathBuf> {
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|error| {
        std::io::Error::other(format!("generate storage-bin {label} temp nonce: {error}"))
    })?;
    let mut encoded = String::with_capacity(nonce.len() * 2);
    for byte in nonce {
        use std::fmt::Write as _;
        let _ = write!(&mut encoded, "{byte:02x}");
    }
    Ok(parent.join(format!(
        ".fluxheim-storage-bin-{label}.{}.{}.tmp",
        std::process::id(),
        encoded
    )))
}

#[derive(Debug, Clone)]
pub(crate) struct StorageBinSafePath {
    parent: Arc<File>,
    directory: PathBuf,
    name: OsString,
}

impl StorageBinSafePath {
    pub(crate) fn checked(path: PathBuf) -> io::Result<Self> {
        let directory = path.parent().ok_or_else(denied)?;
        let parent = open_storage_bin_root(directory, false)?;
        Self::in_directory(Arc::new(parent), directory, &path)
    }

    fn in_directory(parent: Arc<File>, directory: &Path, path: &Path) -> io::Result<Self> {
        if path.parent() != Some(directory) {
            return Err(denied());
        }
        let name = path.file_name().ok_or_else(denied)?.to_owned();
        let leaf = Self {
            parent,
            directory: directory.to_owned(),
            name,
        };
        leaf.validate_existing()?;
        Ok(leaf)
    }

    pub(crate) fn sibling(&self, path: PathBuf) -> io::Result<Self> {
        Self::in_directory(self.parent.clone(), &self.directory, &path)
    }

    fn validate_existing(&self) -> io::Result<()> {
        match fs::statat(&*self.parent, &self.name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => check_file(&stat),
            Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    fn open(&self, access: OFlags) -> io::Result<File> {
        let fd = fs::openat(
            &*self.parent,
            &self.name,
            access | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        )?;
        check_file(&fs::fstat(&fd)?)?;
        Ok(fd.into())
    }

    pub(crate) fn create_new_file(&self) -> io::Result<File> {
        self.open(OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY)
    }
    pub(crate) fn create_new_read_write_file(&self) -> io::Result<File> {
        self.open(OFlags::CREATE | OFlags::EXCL | OFlags::RDWR)
    }
    pub(crate) fn open_existing_file(&self) -> io::Result<File> {
        self.open(OFlags::RDONLY)
    }
    pub(crate) fn open_read_write_file(&self) -> io::Result<File> {
        self.open(OFlags::RDWR)
    }
    pub(crate) fn rename_from(&self, source: &Self) -> io::Result<()> {
        self.validate_existing()?;
        fs::renameat(&*source.parent, &source.name, &*self.parent, &self.name)?;
        Ok(())
    }
    pub(crate) fn remove_file(&self) -> io::Result<()> {
        fs::unlinkat(&*self.parent, &self.name, AtFlags::empty())?;
        Ok(())
    }
    pub(crate) fn sync_parent_directory(&self) -> io::Result<()> {
        self.parent.sync_all()
    }
}

fn check_file(stat: &fs::Stat) -> io::Result<()> {
    let kind = fs::FileType::from_raw_mode(stat.st_mode);
    if kind.is_dir() || kind.is_symlink() {
        return Err(denied());
    }
    if !kind.is_file() {
        return Err(ErrorKind::InvalidData.into());
    }
    if stat.st_nlink != 1 || stat.st_uid != uid() || stat.st_mode & 0o077 != 0 {
        return Err(denied());
    }
    Ok(())
}
