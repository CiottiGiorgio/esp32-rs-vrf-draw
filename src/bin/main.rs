#![no_std]
#![no_main]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
#![deny(clippy::large_stack_frames)]

use coin_toss::storage;
use defmt::{error, info};
use embassy_executor::Spawner;
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::channel::{Channel, Receiver, Sender};
use embassy_time::{Duration, Timer};
use esp_backtrace as _;
use esp_hal::clock::CpuClock;
use esp_hal::rng::{Rng, Trng, TrngSource};
use esp_hal::sha::ShaBackend;
use esp_hal::timer::timg::TimerGroup;
use esp_println as _;
use esp_storage::FlashStorage;
use schnorrkel::{
    ExpansionMode, Keypair, MiniSecretKey, PublicKey, signing_context,
    vrf::{VRFInOut, VRFProof},
};
use static_cell::StaticCell;

extern crate alloc;

// This creates a default app-descriptor required by the esp-idf bootloader.
// For more information see: <https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/system/app_image_format.html#application-description>
esp_bootloader_esp_idf::esp_app_desc!();

// Define the custom provider for getrandom v0.2
fn esp32_getrandom(buf: &mut [u8]) -> Result<(), getrandom::Error> {
    unsafe { Rng::new().read_into_raw(buf.as_mut_ptr(), buf.len()) };
    Ok(())
}
getrandom::register_custom_getrandom!(esp32_getrandom);

static CHANNEL: StaticCell<Channel<NoopRawMutex, (VRFInOut, VRFProof), 3>> = StaticCell::new();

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

    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 98768);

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

    let (mut _wifi_controller, _interfaces) =
        esp_radio::wifi::new(peripherals.WIFI, Default::default())
            .expect("Failed to initialize Wi-Fi controller");

    let channel = CHANNEL.init(Channel::new());

    // TODO: Spawn some tasks
    let _ = spawner.spawn(prover(channel.sender(), keypair).unwrap());
    let _ = spawner.spawn(verifier(channel.receiver(), public_key).unwrap());

    loop {
        Timer::after(Duration::from_secs(1)).await;
    }

    // for inspiration have a look at the examples at https://github.com/esp-rs/esp-hal/tree/esp-hal-v1.1.0/examples
}

#[embassy_executor::task]
async fn prover(tx: Sender<'static, NoopRawMutex, (VRFInOut, VRFProof), 3>, keypair: Keypair) -> ! {
    let mut counter: usize = 0;
    let ctx = signing_context(b"coin-toss-vrf");

    loop {
        let transcript = ctx.bytes(&counter.to_be_bytes());
        let (output, proof, _) = keypair.vrf_sign(transcript);
        tx.send((output, proof)).await;
        counter += 1;
        Timer::after(Duration::from_secs(1)).await;
    }
}

#[embassy_executor::task]
async fn verifier(
    rx: Receiver<'static, NoopRawMutex, (VRFInOut, VRFProof), 3>,
    public_key: PublicKey,
) -> ! {
    let mut counter: usize = 0;
    let ctx = signing_context(b"coin-toss-vrf");

    loop {
        let (vrf_inout, vrf_proof) = rx.receive().await;
        let transcript = ctx.bytes(&counter.to_be_bytes());

        let verified = public_key
            .vrf_verify(transcript, &vrf_inout.to_preout(), &vrf_proof)
            .map(|(inout, _)| inout == vrf_inout)
            .is_ok();

        info!("Signature verification: {}", verified);
        info!(
            "Verifiable Random Output: {:?}",
            defmt::Debug2Format(&vrf_inout.output)
        );
        counter += 1;
    }
}
