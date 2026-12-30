use crate::{
    companions::{CompanionInitrd, CompanionInitrdType},
    efivars::BOOT_LOADER_VENDOR_UUID,
    encoding::pcr_efivar_bytes,
    tpm::{tpm_log_event, tpm_log_event_ascii},
    uefi_helpers::{ParsedPe, PeInMemory},
    unified_sections::UnifiedSection,
};
use alloc::vec::Vec;
use log::info;
use uefi::{
    cstr16,
    proto::tcg::PcrIndex,
    runtime::{self, VariableAttributes},
};

const TPM_PCR_INDEX_BOOT_LOADER: PcrIndex = PcrIndex(4);
/// This is where any stub payloads are extended, e.g. kernel ELF image, embedded initrd
/// and so on.
/// Compared to PCR4, this contains only the unified sections rather than the whole PE image as-is.
///
/// Per the [UKI specification](https://uapi-group.org/specifications/specs/unified_kernel_image/#uki-tpm-pcr-measurements):
/// "For each section two measurements shall be made into PCR 11 with the event code EV_IPL:
///
/// 1. The section name in ASCII (including one trailing NUL byte)
/// 2. The (binary) section contents"
///
/// Measurements are made in canonical order, interleaved: section name, section data, next section name, etc.
const TPM_PCR_INDEX_KERNEL_IMAGE: PcrIndex = PcrIndex(11);
/// This is where lanzastub extends the kernel command line and any passed credentials into
const TPM_PCR_INDEX_KERNEL_CONFIG: PcrIndex = PcrIndex(12);
/// This is where we extend the initrd sysext images into which we pass to the booted kernel
const TPM_PCR_INDEX_SYSEXTS: PcrIndex = PcrIndex(13);

/// Measure arbitrary data into PCR 4 via an IPL event.
pub fn measure_boot_loader(buffer: &[u8], description: &str) -> uefi::Result<()> {
    tpm_log_event_ascii(TPM_PCR_INDEX_BOOT_LOADER, buffer, description)
}

pub fn measure_image(
    image: &PeInMemory,
    kernel_data: &[u8],
    initrd_data: &[u8],
) -> uefi::Result<u32> {
    let pe = ParsedPe::from_pe_in_memory(image)?;
    // Build a list of unified_sections and sort by canonical order.
    // Per UKI spec: "shall measure the sections listed above, starting from the .linux section,
    // in the order as listed (which should be considered the canonical order)."
    let mut sections_to_measure = Vec::new();
    for section_name in pe.sections() {
        if let Ok(unified_section) = UnifiedSection::try_from(section_name) {
            if unified_section.should_be_measured() {
                sections_to_measure.push(unified_section);
            }
        }
    }
    sections_to_measure.sort();

    let mut measurements = 0;
    for unified_section in sections_to_measure {
        let section_name = unified_section.name();

        let section_data = pe.section_data(section_name);
        let data = match unified_section {
            // Use kernel/initrd data that were loaded from file system to match systemd-stub's measuring
            UnifiedSection::Linux => Some(kernel_data),
            UnifiedSection::Initrd => Some(initrd_data),
            _ => section_data.as_deref(),
        };

        if let Some(data) = data {
            info!("Measuring section `{}`...", section_name);

            // Per UKI spec: "For each section two measurements shall be made into PCR 11"
            // 1. "The section name in ASCII (including one trailing NUL byte)"
            let section_name_ascii = alloc::format!("{}\0", section_name);
            if tpm_log_event_ascii(
                TPM_PCR_INDEX_KERNEL_IMAGE,
                section_name_ascii.as_bytes(),
                section_name,
            )
            .is_ok()
            {
                measurements += 1;
            }

            // 2. "The (binary) section contents"
            if tpm_log_event_ascii(TPM_PCR_INDEX_KERNEL_IMAGE, data, section_name).is_ok() {
                measurements += 1;
            }
        }
    }

    Ok(measurements)
}

/// Measure a kernel command line (UTF-16LE bytes including trailing NUL) into PCR 12,
/// matching `systemd-stub`'s `tpm_log_load_options()`.
pub fn measure_load_options(cmdline_utf16le_nul: &[u8]) -> uefi::Result<()> {
    tpm_log_event(
        TPM_PCR_INDEX_KERNEL_CONFIG,
        cmdline_utf16le_nul,
        cmdline_utf16le_nul,
    )
}

fn set_pcr_efivar(name: &uefi::CStr16, pcr: u32) -> uefi::Result<()> {
    runtime::set_variable(
        name,
        &BOOT_LOADER_VENDOR_UUID,
        VariableAttributes::BOOTSERVICE_ACCESS | VariableAttributes::RUNTIME_ACCESS,
        &pcr_efivar_bytes(pcr),
    )
}

/// Export `StubPcr*` variables as NUL-terminated UTF-16LE decimal strings,
/// mirroring `systemd-stub`'s `export_pcr_variables()`.
pub fn export_pcr_variables(
    sections_measured: u32,
    parameters_measured: u32,
    sysext_measured: u32,
) {
    if sections_measured > 0 {
        set_pcr_efivar(cstr16!("StubPcrKernelImage"), TPM_PCR_INDEX_KERNEL_IMAGE.0).ok();
    }
    if parameters_measured > 0 {
        set_pcr_efivar(
            cstr16!("StubPcrKernelParameters"),
            TPM_PCR_INDEX_KERNEL_CONFIG.0,
        )
        .ok();
    }
    if sysext_measured > 0 {
        set_pcr_efivar(cstr16!("StubPcrInitRDSysExts"), TPM_PCR_INDEX_SYSEXTS.0).ok();
    }
}

/// Performs all the expected measurements for any list of
/// companion initrds of any form.
///
/// Relies on the passed order of `companions` for measurements in the same PCR.
/// A stable order is expected for measurement stability.
///
/// Returns `(parameters_measured, sysext_measured)` counts for PCR 12 and PCR 13.
pub fn measure_companion_initrds(companions: &[CompanionInitrd]) -> uefi::Result<(u32, u32)> {
    let mut credentials_measured = 0;
    let mut sysext_measured = 0;

    for initrd in companions {
        match initrd.r#type {
            CompanionInitrdType::PcrSignature | CompanionInitrdType::PcrPublicKey => {
                continue;
            }
            CompanionInitrdType::Credentials => {
                if tpm_log_event_ascii(
                    TPM_PCR_INDEX_KERNEL_CONFIG,
                    initrd.cpio.as_ref(),
                    "Credentials initrd",
                )
                .is_ok()
                {
                    credentials_measured += 1;
                }
            }
            CompanionInitrdType::GlobalCredentials => {
                if tpm_log_event_ascii(
                    TPM_PCR_INDEX_KERNEL_CONFIG,
                    initrd.cpio.as_ref(),
                    "Global credentials initrd",
                )
                .is_ok()
                {
                    credentials_measured += 1;
                }
            }
            CompanionInitrdType::SystemExtension => {
                if tpm_log_event_ascii(
                    TPM_PCR_INDEX_SYSEXTS,
                    initrd.cpio.as_ref(),
                    "System extension initrd",
                )
                .is_ok()
                {
                    sysext_measured += 1;
                }
            }
        }
    }

    Ok((credentials_measured, sysext_measured))
}
