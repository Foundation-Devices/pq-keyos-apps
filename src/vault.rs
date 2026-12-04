// SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: MIT

use serde::{Deserialize, Serialize};
use slint_keyos_platform::fs::{DurableFilePermissions, FileSystem, Location};
use slint_keyos_platform::server::CheckedPermissions;

use crate::shrincs::{
    expected_signature_size, shrincs_keygen, FxmssStructure, ShrincsError, TreeShape,
    SHRINCS_PUBKEY_SIZE, SHRINCS_SECKEY_SIZE, SHRINCS_SEED_SIZE,
};

const VAULT_FILE: &str = "shrincs_vault_v1.json";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum KeyProfile {
    Uxmss15,
    #[default]
    Uxmss31,
    Bxmss5,
}

impl KeyProfile {
    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => Self::Uxmss31,
            2 => Self::Bxmss5,
            _ => Self::Uxmss15,
        }
    }

    pub fn to_index(self) -> i32 {
        match self {
            Self::Uxmss15 => 0,
            Self::Uxmss31 => 1,
            Self::Bxmss5 => 2,
        }
    }

    pub fn structure(self) -> FxmssStructure {
        match self {
            Self::Uxmss15 => FxmssStructure::new(TreeShape::Unbalanced, 15).unwrap(),
            Self::Uxmss31 => FxmssStructure::new(TreeShape::Unbalanced, 31).unwrap(),
            Self::Bxmss5 => FxmssStructure::new(TreeShape::Balanced, 5).unwrap(),
        }
    }

    pub fn badge(self) -> &'static str {
        match self {
            Self::Uxmss15 => "UXMSS · d=15",
            Self::Uxmss31 => "UXMSS · d=31",
            Self::Bxmss5 => "BXMSS · d=5",
        }
    }
}

const SETTINGS_FILE: &str = "signing_profile_v1.json";

pub fn load_profile<P>(fs: &FileSystem<P>) -> Result<KeyProfile, slint_keyos_platform::fs::Error>
where
    P: CheckedPermissions + DurableFilePermissions,
{
    use slint_keyos_platform::fs::Error;
    match fs.durable_file_read(SETTINGS_FILE, Location::AppData) {
        Ok(data) => serde_json::from_slice(&data).map_err(|_| Error::InvalidBufferLength),
        Err(Error::FileNotFound) => Ok(KeyProfile::default()),
        Err(error) => Err(error),
    }
}

pub fn save_profile<P>(
    fs: &FileSystem<P>,
    profile: KeyProfile,
) -> Result<(), slint_keyos_platform::fs::Error>
where
    P: CheckedPermissions + DurableFilePermissions,
{
    let data = serde_json::to_vec(&profile)
        .map_err(|_| slint_keyos_platform::fs::Error::InvalidBufferLength)?;
    fs.durable_file_write(SETTINGS_FILE, Location::AppData, &data)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultRecord {
    pub seckey_hex: String,
    pub pubkey_hex: String,
    pub shape: u8,
    pub depth: u8,
    pub state_ctr: u64,
    pub state_lost: bool,
    pub keygen_ms: u64,
}

impl VaultRecord {
    pub fn structure(&self) -> Result<FxmssStructure, ShrincsError> {
        FxmssStructure::from_bytes([self.shape, self.depth])
    }

    pub fn pubkey_bytes(&self) -> Option<[u8; SHRINCS_PUBKEY_SIZE]> {
        let raw = hex::decode(&self.pubkey_hex).ok()?;
        raw.try_into().ok()
    }

    pub fn seckey_bytes(&self) -> Option<[u8; SHRINCS_SECKEY_SIZE]> {
        let raw = hex::decode(&self.seckey_hex).ok()?;
        raw.try_into().ok()
    }

    pub fn stateful_budget(&self) -> u64 {
        self.structure().map(|s| s.stateful_budget()).unwrap_or(0)
    }

    pub fn is_state_exhausted(&self) -> bool {
        self.state_ctr >= self.stateful_budget()
    }

    pub fn is_stateless_mode(&self) -> bool {
        self.state_lost || self.is_state_exhausted()
    }

    pub fn next_state_ctr(&self) -> Option<u64> {
        if self.is_stateless_mode() {
            None
        } else {
            Some(self.state_ctr)
        }
    }

    pub fn next_signature_size(&self) -> usize {
        let structure = self
            .structure()
            .unwrap_or_else(|_| KeyProfile::Uxmss15.structure());
        expected_signature_size(structure, self.next_state_ctr())
    }

    pub fn generate(profile: KeyProfile) -> Result<(Self, u64), ShrincsError> {
        let mut seed = [0u8; SHRINCS_SEED_SIZE];
        getrandom::getrandom(&mut seed).expect("hardware TRNG seed");

        let structure = profile.structure();
        let started = std::time::Instant::now();
        let (seckey, pubkey) = shrincs_keygen(&seed, structure)?;
        let elapsed_ms = started.elapsed().as_millis() as u64;

        let record = Self {
            seckey_hex: hex::encode(seckey),
            pubkey_hex: hex::encode(pubkey),
            shape: structure.shape.to_byte(),
            depth: structure.depth,
            state_ctr: 0,
            state_lost: false,
            keygen_ms: elapsed_ms,
        };
        Ok((record, elapsed_ms))
    }
}

pub fn load_vault<P>(
    fs: &FileSystem<P>,
) -> Result<Option<VaultRecord>, slint_keyos_platform::fs::Error>
where
    P: CheckedPermissions + DurableFilePermissions,
{
    use slint_keyos_platform::fs::Error;
    let data = match fs.durable_file_read(VAULT_FILE, Location::AppData) {
        Ok(data) => data,
        Err(Error::FileNotFound) => return Ok(None),
        Err(error) => return Err(error),
    };
    let record: VaultRecord =
        serde_json::from_slice(&data).map_err(|_| Error::InvalidBufferLength)?;
    let public = record.pubkey_bytes().ok_or(Error::InvalidBufferLength)?;
    let secret = record.seckey_bytes().ok_or(Error::InvalidBufferLength)?;
    record.structure().map_err(|_| Error::InvalidBufferLength)?;
    if crate::shrincs::shrincs_pubkey_from_seckey(&secret) != public
        || secret[64..66] != [record.shape, record.depth]
    {
        return Err(Error::InvalidBufferLength);
    }
    Ok(Some(record))
}

pub fn save_vault<P>(fs: &FileSystem<P>, record: &VaultRecord) -> bool
where
    P: CheckedPermissions + DurableFilePermissions,
{
    let Ok(bytes) = serde_json::to_vec(record) else {
        return false;
    };
    fs.durable_file_write(VAULT_FILE, Location::AppData, &bytes)
        .is_ok()
}
