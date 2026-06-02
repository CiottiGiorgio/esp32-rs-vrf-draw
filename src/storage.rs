use core::fmt::{Debug, Formatter};
use core::ops::Deref;
use embedded_storage::{ReadStorage, Storage};
use esp_hal::sha::Sha256Context;
use esp_storage::FlashStorage;
use postcard::{take_from_bytes, to_vec};
use serde::{Deserialize, Serialize};

const UPPER_BOUND_SIZE: usize = 64;
const STORAGE_PARTITION_OFFSET: u32 = 0x110000;

#[derive(Serialize, Deserialize)]
pub struct StorageStructure {
    pub secret_key_bytes: [u8; 32],
}

impl Debug for StorageStructure {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        let mut hasher = Sha256Context::new();
        let mut digest = [0u8; 32];
        hasher.update(&self.secret_key_bytes).wait_blocking();
        hasher.finalize(&mut digest).wait_blocking();

        write!(
            f,
            "StorageStructure: {{ \
        private_key: SHA-256(***)[..4] = {:?} \
        }}",
            &digest[..4],
        )
    }
}

use thiserror::Error;

#[derive(Error, Debug)]
pub enum StorageError {
    #[error("Failed to read from flash storage: {0:?}")]
    Read(<FlashStorage<'static> as ReadStorage>::Error),
    #[error("Failed to write to flash storage: {0:?}")]
    Write(<FlashStorage<'static> as ReadStorage>::Error),
    #[error("Failed to deserialize storage structure: {0}")]
    Deserialize(#[from] postcard::Error),
    #[error("Flash storage is uninitialized")]
    Uninitialized,
}

pub fn read_storage(flash: &mut FlashStorage) -> Result<StorageStructure, StorageError> {
    let mut buffer = [0u8; UPPER_BOUND_SIZE];
    flash.read(STORAGE_PARTITION_OFFSET, &mut buffer).map_err(StorageError::Read)?;

    // Check if the flash is completely uninitialized (e.g. all 0xFF)
    if buffer.iter().all(|&b| b == 0xFF) {
        return Err(StorageError::Uninitialized);
    }

    let (storage_struct, _) = take_from_bytes::<StorageStructure>(&buffer)?;
    Ok(storage_struct)
}

pub fn write_storage(
    flash: &mut FlashStorage,
    storage_struct: &StorageStructure,
) -> Result<(), StorageError> {
    let ser = to_vec::<_, UPPER_BOUND_SIZE>(storage_struct)?;
    flash.write(STORAGE_PARTITION_OFFSET, ser.deref()).map_err(StorageError::Write)?;
    Ok(())
}
