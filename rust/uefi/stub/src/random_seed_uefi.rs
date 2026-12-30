use crate::{
    common::get_secure_boot_status,
    random_seed::{DESIRED_SEED_SIZE, LinuxEfiRandomSeed, can_derive_seed, derive_seeds},
};
use alloc::vec::Vec;
use linux_bootloader::efivars::{BOOT_LOADER_VENDOR_UUID, EfiLoaderFeatures, get_loader_features};
use log::{info, warn};
use uefi::{Guid, boot, cstr16, guid, proto::rng::Rng, runtime};

/// Configuration table GUID consumed by the Linux EFI stub for early boot entropy.
static LINUX_EFI_RANDOM_SEED_TABLE_GUID: Guid = guid!("1ce1e5bc-7ceb-42f2-81e5-8aadf180f57b");

fn find_previous_seed_table() -> Option<Vec<u8>> {
    let st_ptr = uefi::table::system_table_raw()?;
    // SAFETY: system table is initialized before calling our entry point.
    let st = unsafe { st_ptr.as_ref() };
    if st.configuration_table.is_null() {
        return None;
    }
    // SAFETY: configuration_table points to an array of number_of_configuration_table_entries entries.
    let tables = unsafe {
        core::slice::from_raw_parts(
            st.configuration_table,
            st.number_of_configuration_table_entries,
        )
    };
    for table in tables {
        if table.vendor_guid == LINUX_EFI_RANDOM_SEED_TABLE_GUID && !table.vendor_table.is_null() {
            // SAFETY: vendor_table points to a struct linux_efi_random_seed { uint32_t size; uint8_t seed[]; }.
            let size = unsafe { table.vendor_table.cast::<u32>().read_unaligned() } as usize;
            if (DESIRED_SEED_SIZE..=32 * 1024).contains(&size) {
                let seed_ptr = unsafe {
                    table
                        .vendor_table
                        .cast::<u8>()
                        .add(core::mem::size_of::<u32>())
                };
                // SAFETY: size is bounded to a sane seed length above.
                return Some(unsafe { core::slice::from_raw_parts(seed_ptr, size) }.to_vec());
            }
        }
    }
    None
}

fn acquire_rng(buf: &mut [u8]) -> bool {
    boot::get_handle_for_protocol::<Rng>()
        .and_then(boot::open_protocol_exclusive::<Rng>)
        .and_then(|mut rng| rng.get_rng(None, buf))
        .is_ok()
}

fn get_monotonic_count() -> Option<u64> {
    let st_ptr = uefi::table::system_table_raw()?;
    // SAFETY: system table is valid before ExitBootServices.
    let st = unsafe { st_ptr.as_ref() };
    if st.boot_services.is_null() {
        return None;
    }
    // SAFETY: boot_services is non-null and valid before ExitBootServices.
    let bt = unsafe { st.boot_services.as_ref()? };
    let mut count = 0u64;
    // SAFETY: count points to a valid u64 out parameter.
    let status = unsafe { (bt.get_next_monotonic_count)(&mut count) };
    status.is_success().then_some(count)
}

fn process_random_seed(filesystem: &mut uefi::fs::FileSystem) -> uefi::Result<()> {
    let previous_table_seed = find_previous_seed_table();
    let mut rng_buf = [0u8; DESIRED_SEED_SIZE];
    let rng_bytes = if acquire_rng(&mut rng_buf) {
        Some(rng_buf)
    } else {
        None
    };

    let mut token_buf = [0u8; 1024];
    let system_token = runtime::get_variable(
        cstr16!("LoaderSystemToken"),
        &BOOT_LOADER_VENDOR_UUID,
        &mut token_buf,
    )
    .map(|(data, _)| data.to_vec())
    .unwrap_or_default();

    let monotonic = get_monotonic_count();
    let time_vec: Vec<u8> = runtime::get_time()
        .map(|t| {
            // SAFETY: Time is a plain C struct of POD scalars.
            unsafe {
                core::slice::from_raw_parts(&t as *const _ as *const u8, core::mem::size_of_val(&t))
            }
            .to_vec()
        })
        .unwrap_or_default();

    let prev_len = previous_table_seed.as_ref().map_or(0, |s| s.len());
    if !can_derive_seed(
        get_secure_boot_status(),
        rng_bytes.is_some(),
        prev_len,
        system_token.len(),
        monotonic.is_some(),
    ) {
        warn!("Not enough entropy to generate a random seed, skipping");
        return Ok(());
    }

    let seed_path = cstr16!("\\loader\\random-seed");
    let disk_seed_file = filesystem
        .read(seed_path)
        .map_err(|_| uefi::Status::NOT_FOUND)?;
    let seeds = derive_seeds(
        previous_table_seed.as_deref(),
        rng_bytes.as_ref(),
        &system_token,
        &disk_seed_file,
        monotonic,
        &time_vec,
    );

    if let Err(err) = filesystem.write(seed_path, seeds.disk_seed) {
        warn!("Failed to update random-seed on disk: {err:?}");
    }

    let table = LinuxEfiRandomSeed::from_seed(seeds.kernel_seed);
    let size = core::mem::size_of::<LinuxEfiRandomSeed>();
    let ptr = boot::allocate_pool(boot::MemoryType::RUNTIME_SERVICES_DATA, size)?;
    // SAFETY: ptr is a valid RUNTIME_SERVICES_DATA pool allocation of size_of::<LinuxEfiRandomSeed>()
    // bytes and is never modified or freed after installation.
    unsafe { ptr.as_ptr().cast::<LinuxEfiRandomSeed>().write(table) };
    unsafe {
        boot::install_configuration_table(&LINUX_EFI_RANDOM_SEED_TABLE_GUID, ptr.as_ptr().cast())
    }?;
    info!("Installed random seed EFI configuration table");

    Ok(())
}

/// Ensure the kernel receives a random seed via `LINUX_EFI_RANDOM_SEED_TABLE`.
/// When the boot loader already handled the seed (e.g. `systemd-boot`), leave its table untouched.
pub fn refresh_random_seed(filesystem: &mut uefi::fs::FileSystem) {
    if let Ok(loader_features) = get_loader_features()
        && loader_features.contains(EfiLoaderFeatures::RandomSeed)
    {
        return;
    }

    if let Err(err) = process_random_seed(filesystem) {
        // Non-fatal, matching systemd-stub's refresh_random_seed().
        warn!("Failed to process random seed from ESP: {err:?}");
    }
}
