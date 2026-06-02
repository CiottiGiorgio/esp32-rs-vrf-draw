#![no_std]
#![no_main]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
#![deny(clippy::large_stack_frames)]
#![feature(impl_trait_in_assoc_type)]

use coin_toss::storage;
use defmt::{error, info};
use embassy_executor::Spawner;
use embassy_time::{Duration, Timer};
use esp_backtrace as _;
use esp_hal::{
    clock::CpuClock,
    rng::{Trng, TrngSource},
    sha::ShaBackend,
    timer::timg::TimerGroup,
};
use esp_println as _;
use esp_storage::FlashStorage;
use schnorrkel::{ExpansionMode, MiniSecretKey};

extern crate alloc;

// This creates a default app-descriptor required by the esp-idf bootloader.
// For more information see: <https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/system/app_image_format.html#application-description>
esp_bootloader_esp_idf::esp_app_desc!();

// Define the custom provider for getrandom v0.2
fn esp32_getrandom(buf: &mut [u8]) -> Result<(), getrandom::Error> {
    let trng = Trng::try_new().expect("TRNG hardware source is not initialized!");
    trng.read(buf);
    Ok(())
}
getrandom::register_custom_getrandom!(esp32_getrandom);

#[allow(
    clippy::large_stack_frames,
    reason = "it's not unusual to allocate larger buffers etc. in main"
)]
#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    // generator version: 1.3.0
    // generator parameters: --chip esp32 -o esp32-wroom-32 -o esp-backtrace -o log -o unstable-hal -o embassy -o esp
    // THE PREVIOUS IS INVALID.

    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(config);

    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 64 * 1024);
    esp_alloc::heap_allocator!(size: 32 * 1024);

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

    let storage_struct = match storage::read_storage(&mut flash) {
        Ok(storage_struct) => {
            info!(
                "Read a StorageStruct: {:?}",
                defmt::Debug2Format(&storage_struct)
            );
            storage_struct
        }
        Err(err) => {
            error!("Failed to read storage: {:?}", defmt::Debug2Format(&err));
            // TODO: Maybe we want to consider zeroizing this?
            let mut secret_key_bytes = [0u8; 32];
            trng.read(&mut secret_key_bytes);
            let storage_struct = storage::StorageStructure { secret_key_bytes };
            storage::write_storage(&mut flash, &storage_struct).unwrap();
            info!(
                "Generated and wrote a new StorageStruct: {:?}",
                defmt::Debug2Format(&storage_struct)
            );

            storage_struct
        }
    };

    let mini_sk = MiniSecretKey::from_bytes(&storage_struct.secret_key_bytes).unwrap();
    let keypair = mini_sk.expand_to_keypair(ExpansionMode::Ed25519);
    let public_key = keypair.public;
    info!("Verifying Key: {:?}", defmt::Debug2Format(&public_key));

    let stack = coin_toss::wifi::init_wifi(spawner, peripherals.WIFI, &trng).await;

    coin_toss::web::start_web_server(
        spawner,
        stack,
        keypair,
        peripherals.CPU_CTRL,
        sw_interrupt.software_interrupt1,
    );

    loop {
        Timer::after(Duration::from_secs(1)).await;
    }

    // for inspiration have a look at the examples at https://github.com/esp-rs/esp-hal/tree/esp-hal-v1.1.0/examples
}
