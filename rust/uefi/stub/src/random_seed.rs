use sha2::{Digest, Sha256};

pub const DESIRED_SEED_SIZE: usize = 32;
const HASH_LABEL: &[u8] = b"systemd-boot random seed label v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerivedSeeds {
    pub disk_seed: [u8; DESIRED_SEED_SIZE],
    pub kernel_seed: [u8; DESIRED_SEED_SIZE],
}

/// EFI configuration table payload for `LINUX_EFI_RANDOM_SEED_TABLE_GUID`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxEfiRandomSeed {
    pub size: u32,
    pub seed: [u8; DESIRED_SEED_SIZE],
}

impl LinuxEfiRandomSeed {
    pub fn from_seed(seed: [u8; DESIRED_SEED_SIZE]) -> Self {
        Self {
            size: DESIRED_SEED_SIZE as u32,
            seed,
        }
    }
}

/// Entropy sufficiency policy from systemd-boot's `process_random_seed()`.
pub fn can_derive_seed(
    secure_boot: bool,
    rng_ok: bool,
    prev_table_seed_len: usize,
    system_token_len: usize,
    monotonic_ok: bool,
) -> bool {
    let seeded_by_efi = rng_ok || prev_table_seed_len >= DESIRED_SEED_SIZE;
    if !rng_ok && !seeded_by_efi && secure_boot {
        return false;
    }
    if system_token_len < DESIRED_SEED_SIZE && !seeded_by_efi {
        return false;
    }
    if !monotonic_ok && !seeded_by_efi {
        return false;
    }
    true
}

fn hash_field(h: &mut Sha256, bytes: &[u8]) {
    h.update(bytes.len().to_le_bytes());
    h.update(bytes);
}

pub fn derive_seeds(
    previous_table_seed: Option<&[u8]>,
    rng_bytes: Option<&[u8; DESIRED_SEED_SIZE]>,
    system_token: &[u8],
    disk_seed_file: &[u8],
    monotonic_count: Option<u64>,
    time_bytes: &[u8],
) -> DerivedSeeds {
    let mut h = Sha256::new();
    h.update(HASH_LABEL);
    hash_field(&mut h, previous_table_seed.unwrap_or(&[]));
    hash_field(&mut h, rng_bytes.map(|r| r.as_slice()).unwrap_or(&[]));
    hash_field(&mut h, system_token);
    hash_field(&mut h, disk_seed_file);
    let mono_bytes = monotonic_count.map(|c| c.to_le_bytes());
    hash_field(
        &mut h,
        mono_bytes.as_ref().map(|b| b.as_slice()).unwrap_or(&[]),
    );
    hash_field(&mut h, time_bytes);
    let hash_key: [u8; DESIRED_SEED_SIZE] = h.finalize().into();

    let mut h0 = Sha256::new();
    h0.update(hash_key);
    h0.update([0u8]);
    let disk_seed = h0.finalize().into();

    let mut h1 = Sha256::new();
    h1.update(hash_key);
    h1.update([1u8]);
    let kernel_seed = h1.finalize().into();

    DerivedSeeds {
        disk_seed,
        kernel_seed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn hex32(hex_str: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex_str[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn derive_seeds_matches_sha256_reference_vector() {
        let prev = b"0123456789abcdef0123456789abcdef";
        let mut rng = [0u8; DESIRED_SEED_SIZE];
        rng.copy_from_slice(b"fedcba9876543210fedcba9876543210");
        let token = b"tokentokentokentokentokentoken32";
        let diskf: Vec<u8> = (0..64u8).collect();
        let seeds = derive_seeds(
            Some(prev),
            Some(&rng),
            token,
            &diskf,
            Some(42),
            &[1, 2, 3, 4],
        );
        assert_eq!(
            seeds.disk_seed,
            hex32("a844cc893db792e1e636cb50331b83690220876c3d4927cbf0cc760739eed78d")
        );
        assert_eq!(
            seeds.kernel_seed,
            hex32("ccd8d79a1930a5b0a2f82cc66c41050499ced91e1bea7676c4351cc9f14dacdf")
        );
    }

    #[test]
    fn entropy_policy_matches_systemd() {
        // UEFI RNG alone is sufficient even under Secure Boot without token or disk seed.
        assert!(can_derive_seed(true, true, 0, 0, false));
        // Loader-provided table >= 32 bytes also counts as EFI seed.
        assert!(can_derive_seed(true, false, 32, 0, false));
        // Without RNG and without a prior EFI seed, Secure Boot refuses disk-only entropy.
        assert!(!can_derive_seed(true, false, 0, 64, true));
        // Without Secure Boot and without EFI entropy, system token must be >= 32 bytes.
        assert!(!can_derive_seed(false, false, 0, 16, true));
        assert!(can_derive_seed(false, false, 0, 32, true));
        // Monotonic counter failure is fatal only when there is no EFI entropy.
        assert!(!can_derive_seed(false, false, 0, 32, false));
        assert!(can_derive_seed(false, true, 0, 32, false));
    }

    #[test]
    fn table_layout_matches_linux_header() {
        assert_eq!(
            core::mem::size_of::<LinuxEfiRandomSeed>(),
            4 + DESIRED_SEED_SIZE
        );
        let t = LinuxEfiRandomSeed::from_seed([7; DESIRED_SEED_SIZE]);
        assert_eq!(t.size, 32);
    }
}
