use log::warn;
use uefi::{
    ResultExt,
    boot::{self, ScopedProtocol},
    proto::tcg::{EventType, PcrIndex, v2},
};

use crate::encoding::utf16le_nul_bytes;

fn open_capable_tpm2() -> uefi::Result<ScopedProtocol<v2::Tcg>> {
    let tpm_handle = boot::get_handle_for_protocol::<v2::Tcg>()?;
    let mut tpm_protocol = boot::open_protocol_exclusive::<v2::Tcg>(tpm_handle)?;

    let capabilities = tpm_protocol.get_capability()?;

    /*
     * Here's systemd-stub perform a cast to EFI_TCG_BOOT_SERVICE_CAPABILITY
     * indicating there could be some quirks to workaround.
     * It should probably go to uefi-rs?
    if capabilities.structure_version.major == 1 && capabilities.structure_version.minor == 0 {

    }*/

    if !capabilities.tpm_present() {
        warn!("Capability `TPM present` is not there for the existing TPM TCGv2 protocol");
        return Err(uefi::Status::UNSUPPORTED.into());
    }

    Ok(tpm_protocol)
}

pub fn tpm_available() -> bool {
    open_capable_tpm2().is_ok()
}

/// Log an `EV_IPL` event with `event_data` as the event log payload and `buffer` as hashed data.
/// Only `buffer` is hashed into the PCR; `event_data` is stored in the event log.
pub fn tpm_log_event(pcr_index: PcrIndex, buffer: &[u8], event_data: &[u8]) -> uefi::Result<()> {
    if pcr_index.0 == u32::MAX {
        return Err(uefi::Status::UNSUPPORTED.into());
    }
    let mut tpm2 = open_capable_tpm2()?;
    let event =
        v2::PcrEventInputs::new_in_box(pcr_index, EventType::IPL, event_data).discard_errdata()?;
    tpm2.hash_log_extend_event(Default::default(), buffer, &event)?;

    Ok(())
}

/// Log an `EV_IPL` event with a NUL-terminated UTF-16LE description in the event log,
/// matching `systemd-stub`'s `tpm_log_ipl_event_ascii()` event layout (`strsize16`).
pub fn tpm_log_event_ascii(
    pcr_index: PcrIndex,
    buffer: &[u8],
    description: &str,
) -> uefi::Result<()> {
    let description_encoded = utf16le_nul_bytes(description);
    tpm_log_event(pcr_index, buffer, &description_encoded)
}
