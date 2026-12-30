#![no_main]
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod common;
mod random_seed;
mod random_seed_uefi;
mod thin;

use crate::{common::get_cmdline, thin::UkiComponents};
use alloc::vec::Vec;
use linux_bootloader::companions::{
    discover_credentials, discover_system_extensions, get_default_dropin_directory,
};
use linux_bootloader::efivars::{EfiStubFeatures, export_efi_variables};
use linux_bootloader::measure::{export_pcr_variables, measure_companion_initrds, measure_image};
use linux_bootloader::tpm::tpm_available;
use linux_bootloader::uefi_helpers::booted_image_file;
use log::{info, warn};
use uefi::boot;
use uefi::prelude::*;

/// Lanzaboote stub name
pub static STUB_NAME: &str = concat!("lanzastub ", env!("CARGO_PKG_VERSION"));

/// Print the startup logo on boot.
fn print_logo() {
    info!(
        "
  _                      _                 _
 | |                    | |               | |
 | | __ _ _ __  ______ _| |__   ___   ___ | |_ ___
 | |/ _` | '_ \\|_  / _` | '_ \\ / _ \\ / _ \\| __/ _ \\
 | | (_| | | | |/ / (_| | |_) | (_) | (_) | ||  __/
 |_|\\__,_|_| |_/___\\__,_|_.__/ \\___/ \\___/ \\__\\___|

"
    );
}

#[entry]
fn main() -> Status {
    uefi::helpers::init().unwrap();

    print_logo();

    let is_tpm_available = tpm_available();
    let pe_in_memory = booted_image_file()
        .expect("Failed to extract the in-memory information about our own image");

    let components = UkiComponents::load_from_pe(&pe_in_memory)
        .expect("Failed to extract configuration from binary and load kernel/initrd from disk. Did you run lzbt?");

    let sections_measured = if is_tpm_available {
        info!("TPM available, will proceed to measurements.");
        // Iterate over unified sections and measure them
        // For now, ignore failures during measurements.
        // TODO: in the future, devise a threat model where this can fail
        // and ensure this hard-fail correctly.
        measure_image(
            &pe_in_memory,
            &components.kernel_data,
            &components.initrd_data,
        )
        .unwrap_or(0)
    } else {
        0
    };

    let stub_features = EfiStubFeatures::ReportBootPartition
        | EfiStubFeatures::ReportStubPartition
        | EfiStubFeatures::PickUpCredentials
        | EfiStubFeatures::PickUpSysExts
        | EfiStubFeatures::ThreePcrs
        | EfiStubFeatures::RandomSeed;

    if export_efi_variables(STUB_NAME, stub_features).is_err() {
        warn!(
            "Failed to export stub EFI variables, some features related to measured boot will not be available"
        );
    }

    // A list of dynamically assembled initrds, e.g. credential initrds or system extension
    // initrds.
    let mut dynamic_initrds: Vec<Vec<u8>> = Vec::new();
    let mut credentials_measured = 0;
    let mut sysext_measured = 0;

    {
        // This is a block for doing filesystem operations once and for all, related to companion
        // files, nothing can open the LoadedImage protocol here.
        // Everything must use `filesystem`.
        let mut companions = Vec::new();
        let image_fs = uefi::boot::get_image_file_system(boot::image_handle());

        if let Ok(image_fs) = image_fs {
            let mut filesystem = uefi::fs::FileSystem::new(image_fs);

            random_seed_uefi::refresh_random_seed(&mut filesystem);

            let default_dropin_directory = pe_in_memory.file_path().and_then(|p| {
                match get_default_dropin_directory(p, &mut filesystem) {
                    Ok(dir) => dir,
                    Err(_) => {
                        warn!(
                            "Failed to discover the default drop-in directory for companion files"
                        );
                        None
                    }
                }
            });

            if let Ok(mut system_credentials) =
                discover_credentials(&mut filesystem, default_dropin_directory.as_deref())
            {
                companions.append(&mut system_credentials);
            } else {
                warn!("Failed to discover any system credential");
            }

            if let Ok(mut system_extensions) =
                discover_system_extensions(&mut filesystem, default_dropin_directory.as_deref())
            {
                companions.append(&mut system_extensions);
            } else {
                warn!("Failed to discover any system extension");
            }

            if is_tpm_available {
                // TODO: in the future, devise a threat model where this can fail, see above
                // measurements to understand the context.
                if let Ok((p, s)) = measure_companion_initrds(&companions) {
                    credentials_measured = p;
                    sysext_measured = s;
                }
            }

            dynamic_initrds.append(
                &mut companions
                    .into_iter()
                    .map(|initrd| initrd.cpio.into_inner())
                    .collect(),
            );
        } else {
            warn!(
                "Failed to open the simple filesystem for the booted image, this is expected for netbooted systems, skipping companion extension..."
            );
        }
    }

    // Resolve cmdline outside the filesystem block: it opens LoadedImage.
    let (cmdline, cmdline_measured) = get_cmdline(&components.cmdline);
    export_pcr_variables(
        sections_measured,
        credentials_measured + cmdline_measured,
        sysext_measured,
    );

    thin::boot_linux(boot::image_handle(), components, &cmdline, dynamic_initrds).status()
}
