use crate::cpio::{Cpio, pack_cpio};
use alloc::{string::ToString, vec::Vec};
use uefi::{
    CString16, cstr16,
    fs::{Path, PathBuf},
    proto::device_path::{
        DevicePath,
        text::{AllowShortcuts, DisplayOnly},
    },
};

/// Locate files with ASCII filenames and matching the suffix passed as a parameter.
/// Returns a list of their paths.
pub fn find_files(
    fs: &mut uefi::fs::FileSystem,
    search_path: &Path,
    suffix: &str,
    exclude_suffix: Option<&str>,
) -> uefi::Result<Vec<PathBuf>> {
    let mut results = Vec::new();
    let suffix_lower = suffix.to_ascii_lowercase();
    let exclude_lower = exclude_suffix.map(str::to_ascii_lowercase);

    let dir = fs
        .read_dir(search_path)
        .map_err(|_| uefi::Status::NOT_FOUND)?;
    for maybe_entry in dir {
        let entry = maybe_entry?;
        if entry.is_regular_file() {
            let fname = entry.file_name();
            let name_lower = fname.to_string().to_ascii_lowercase();
            let excluded = exclude_lower
                .as_ref()
                .is_some_and(|ex| name_lower.ends_with(ex));
            if fname.is_ascii() && name_lower.ends_with(&suffix_lower) && !excluded {
                let mut full_path = CString16::from(search_path.to_cstr16());
                full_path.push_str(cstr16!("\\"));
                full_path.push_str(fname);
                results.push(full_path.into());
            }
        }
    }

    Ok(results)
}

/// Returns the "default" drop-in directory if it exists.
/// This will be in general $loaded_image_path.extra/
pub fn get_default_dropin_directory(
    loaded_image_file_path: &DevicePath,
    fs: &mut uefi::fs::FileSystem,
) -> uefi::Result<Option<PathBuf>> {
    // We could use LoadedImageDevicePath to get the full device path
    // and perform replacement of the last node before END_ENTIRE
    // by another node containing the filename + .extra
    // But this is as much tedious as performing a conversion to string
    // then opening the root directory and finding the new directory.
    let mut target_directory = loaded_image_file_path
        .to_string16(DisplayOnly(false), AllowShortcuts(false))
        .map_err(|_dpp_error| {
            log::warn!("Failed to obtain string representation of the loaded image file path");
            uefi::Error::new(uefi::Status::NOT_FOUND, ())
        })?;
    target_directory.push_str(cstr16!(".extra"));

    Ok(fs
        .metadata(target_directory.as_ref())
        .ok()
        .and_then(|metadata| {
            metadata
                .is_directory()
                .then(|| PathBuf::from(target_directory))
        }))
}

pub enum CompanionInitrdType {
    Credentials,
    GlobalCredentials,
    SystemExtension,
    PcrSignature,
    PcrPublicKey,
}

/// Potential companion initrd assembled on the fly
/// during discovery workflows, e.g. finding files in drop-in directories.
pub struct CompanionInitrd {
    pub r#type: CompanionInitrdType,
    pub cpio: Cpio,
}

/// Collect all credentials and return them as CPIO archives.
///
/// Order matches `systemd-stub`'s initrd merge order (local before global):
///   - image-specific: `$path_to_image.extra/*.cred`
///   - global: `$ESP/loader/credentials/*.cred`
///
/// Caller measures the archives into PCR 12.
pub fn discover_credentials(
    fs: &mut uefi::fs::FileSystem,
    default_dropin_dir: Option<&Path>,
) -> uefi::Result<Vec<CompanionInitrd>> {
    let mut companions = Vec::new();

    if let Some(default_dropin_dir) = default_dropin_dir {
        let local_credentials: Vec<PathBuf> = find_files(fs, default_dropin_dir, ".cred", None)?;

        if !local_credentials.is_empty() {
            companions.push(CompanionInitrd {
                r#type: CompanionInitrdType::Credentials,
                cpio: pack_cpio(fs, local_credentials, ".extra/credentials", 0o500, 0o400)
                    .map_err(|_err| uefi::Status::LOAD_ERROR)?,
            });
        }
    }

    let default_global_dropin_dir = cstr16!("\\loader\\credentials");
    if fs.try_exists(default_global_dropin_dir).unwrap_or(false) {
        let metadata = fs.metadata(default_global_dropin_dir).map_err(|_err| {
            log::warn!("Failed to obtain metadata on `\\loader\\credentials` path (which is supposed to exist)");
            uefi::Error::new(uefi::Status::VOLUME_CORRUPTED, ())
        })?;
        if metadata.is_directory() {
            let global_credentials: Vec<PathBuf> =
                find_files(fs, default_global_dropin_dir.as_ref(), ".cred", None)?;

            if !global_credentials.is_empty() {
                companions.push(CompanionInitrd {
                    r#type: CompanionInitrdType::GlobalCredentials,
                    cpio: pack_cpio(
                        fs,
                        global_credentials,
                        ".extra/global_credentials",
                        0o500,
                        0o400,
                    )
                    .map_err(|_err| uefi::Status::LOAD_ERROR)?,
                });
            }
        }
    }

    Ok(companions)
}

/// Discover system extension images (`*.raw` excluding `*.confext.raw`).
///
/// Order matches `systemd-stub`'s initrd merge order (local before global):
///   - image-specific: `$path_to_image.extra/*.raw`
///   - global: `$ESP/loader/extensions/*.raw`
///
/// Caller measures the archives into PCR 13.
pub fn discover_system_extensions(
    fs: &mut uefi::fs::FileSystem,
    default_dropin_dir: Option<&Path>,
) -> uefi::Result<Vec<CompanionInitrd>> {
    let mut companions = Vec::new();

    if let Some(default_dropin_dir) = default_dropin_dir {
        let sysexts = find_files(fs, default_dropin_dir, ".raw", Some(".confext.raw"))?;
        if !sysexts.is_empty() {
            companions.push(CompanionInitrd {
                r#type: CompanionInitrdType::SystemExtension,
                cpio: pack_cpio(fs, sysexts, ".extra/sysext", 0o555, 0o444)
                    .map_err(|_err| uefi::Status::LOAD_ERROR)?,
            });
        }
    }

    let global_sysext_dir = cstr16!("\\loader\\extensions");
    if fs.try_exists(global_sysext_dir).unwrap_or(false)
        && fs
            .metadata(global_sysext_dir)
            .map(|m| m.is_directory())
            .unwrap_or(false)
    {
        let global_sysexts =
            find_files(fs, global_sysext_dir.as_ref(), ".raw", Some(".confext.raw"))?;
        if !global_sysexts.is_empty() {
            companions.push(CompanionInitrd {
                r#type: CompanionInitrdType::SystemExtension,
                cpio: pack_cpio(fs, global_sysexts, ".extra/global_sysext", 0o555, 0o444)
                    .map_err(|_err| uefi::Status::LOAD_ERROR)?,
            });
        }
    }

    Ok(companions)
}
