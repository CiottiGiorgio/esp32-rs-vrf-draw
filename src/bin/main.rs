#![no_std]
#![no_main]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
#![deny(clippy::large_stack_frames)]

use coin_toss::storage;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use embassy_executor::Spawner;
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::channel::{Channel, Receiver, Sender};
use embassy_time::{Duration, Timer};
use esp_backtrace as _;
use esp_hal::clock::CpuClock;
use esp_hal::rng::{Trng, TrngSource};
use esp_hal::sha::ShaBackend;
use esp_hal::timer::timg::TimerGroup;
use esp_storage::FlashStorage;
use log::{error, info};
use static_cell::StaticCell;

// This creates a default app-descriptor required by the esp-idf bootloader.
// For more information see: <https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/system/app_image_format.html#application-description>
esp_bootloader_esp_idf::esp_app_desc!();

static CHANNEL: StaticCell<Channel<NoopRawMutex, Signature, 3>> = StaticCell::new();

#[allow(
    clippy::large_stack_frames,
    reason = "it's not unusual to allocate larger buffers etc. in main"
)]
#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    // generator version: 1.3.0
    // generator parameters: --chip esp32 -o esp32-wroom-32 -o esp-backtrace -o log -o unstable-hal -o embassy -o esp

    esp_println::logger::init_logger_from_env();

    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(config);

    // The following pins are used to bootstrap the chip. They are available
    // for use, but check the datasheet of the module for more information on them.
    // - GPIO0
    // - GPIO2
    // - GPIO5
    // - GPIO12
    // - GPIO15
    // These GPIO pins are in use by some feature of the module and should not be used.
    let _ = peripherals.GPIO6;
    let _ = peripherals.GPIO7;
    let _ = peripherals.GPIO8;
    let _ = peripherals.GPIO9;
    let _ = peripherals.GPIO10;
    let _ = peripherals.GPIO11;
    let _ = peripherals.GPIO16;
    let _ = peripherals.GPIO20;

    let mut flash = FlashStorage::new(peripherals.FLASH);
    info!("Initialized storage driver");

    let _trng_source = TrngSource::new(peripherals.RNG, peripherals.ADC1);
    let trng = Trng::try_new().unwrap();
    // TODO: Make sure we have enough entropy at this point.
    //  We might wanna wait 2 secs if we don't (provided the ADC pushes entropy in the TRNG).
    info!("Initialized rng driver");

    let mut sha = ShaBackend::new(peripherals.SHA);
    let _backend = sha.start();
    info!("Initialized SHA driver");

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    let sw_interrupt =
        esp_hal::interrupt::software::SoftwareInterruptControl::new(peripherals.SW_INTERRUPT);
    esp_rtos::start(timg0.timer0, sw_interrupt.software_interrupt0);

    info!("Embassy initialized!");

    // Read structure from flash storage:
    // If successful -> proceed using the existing key
    // If failed/uninitialized -> generate a new key and write it to flash
    let storage_struct = match storage::read_storage(&mut flash) {
        Ok(storage_struct) => {
            info!("Read a StorageStruct: {:?}", storage_struct);
            storage_struct
        }
        Err(err) => {
            error!("Failed to read storage: {:?}", err);
            // TODO: Maybe we want to consider zeroizing this?
            let mut sk = [0u8; 32];
            trng.read(&mut sk);
            let signing_key = SigningKey::from_bytes(&sk);
            let storage_struct = storage::StorageStructure { signing_key };
            storage::write_storage(&mut flash, &storage_struct).unwrap();
            info!(
                "Generated and wrote a new StorageStruct: {:?}",
                &storage_struct
            );

            storage_struct
        }
    };

    let verifying_key = storage_struct.signing_key.verifying_key();
    info!("Verifying Key: {:?}", &verifying_key);

    let channel = CHANNEL.init(Channel::new());

    // TODO: Spawn some tasks
    let _ = spawner.spawn(signer(channel.sender(), storage_struct).unwrap());
    let _ = spawner.spawn(verifier(channel.receiver(), verifying_key).unwrap());

    loop {
        Timer::after(Duration::from_secs(1)).await;
    }

    // for inspiration have a look at the examples at https://github.com/esp-rs/esp-hal/tree/esp-hal-v1.1.0/examples
}

#[embassy_executor::task]
async fn signer(
    tx: Sender<'static, NoopRawMutex, Signature, 3>,
    storage_structure: storage::StorageStructure,
) -> ! {
    let signing_key = storage_structure.signing_key;
    let mut counter: usize = 0;

    loop {
        let signature = signing_key.sign(&counter.to_be_bytes());
        tx.send(signature).await;
        counter += 1;
        Timer::after(Duration::from_secs(1)).await;
    }
}

#[embassy_executor::task]
async fn verifier(
    rx: Receiver<'static, NoopRawMutex, Signature, 3>,
    verifying_key: VerifyingKey,
) -> ! {
    let msg = "Hello, World!".as_bytes();
    let mut counter: usize = 0;

    loop {
        let signature = rx.receive().await;
        info!(
            "Signature verification: {}",
            verifying_key
                .verify(&counter.to_be_bytes(), &signature)
                .is_ok()
        );
        counter += 1;
    }
}
