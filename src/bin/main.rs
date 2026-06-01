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
use embassy_net::{Runner, StackResources};
use embassy_time::{Duration, Timer};
use esp_backtrace as _;
use esp_hal::{
    clock::CpuClock,
    rng::{Rng, Trng, TrngSource},
    sha::ShaBackend,
    timer::timg::TimerGroup,
};
use esp_println as _;
use esp_radio::wifi::{
    Config, ControllerConfig, Interface, WifiController, scan::ScanConfig, sta::StationConfig,
};
use esp_storage::FlashStorage;
use schnorrkel::{ExpansionMode, MiniSecretKey};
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

static STACK_RESOURCES: StaticCell<StackResources<12>> = StaticCell::new();

const SSID: &str = env!("SSID");
const PASSWORD: &str = env!("PASSWORD");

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

    let station_config = Config::Station(
        StationConfig::default()
            .with_ssid(SSID)
            .with_password(PASSWORD.into()),
    );

    info!("Starting wi-fi");
    let (mut controller, interfaces) = esp_radio::wifi::new(
        peripherals.WIFI,
        ControllerConfig::default().with_initial_config(station_config),
    )
    .expect("Failed to initialize Wi-Fi controller");

    let wifi_interface = interfaces.station;

    let config = embassy_net::Config::dhcpv4(Default::default());

    let seed = (trng.random() as u64) << 32 | trng.random() as u64;

    let (stack, runner) = embassy_net::new(
        wifi_interface,
        config,
        STACK_RESOURCES.init(StackResources::<12>::new()),
        seed,
    );

    info!("Scan wi-fi");
    let scan_config = ScanConfig::default().with_max(10);
    let result = controller.scan_async(&scan_config).await.unwrap();
    for ap in result {
        info!("{:?}", defmt::Debug2Format(&ap))
    }

    spawner.spawn(connection(controller).unwrap());
    spawner.spawn(net_task(runner).unwrap());

    stack.wait_config_up().await;

    if let Some(config) = stack.config_v4() {
        info!("Got IP: {}", config.address);
    }

    coin_toss::web::start_web_server(spawner, stack, keypair);

    loop {
        Timer::after(Duration::from_secs(1)).await;
    }

    // for inspiration have a look at the examples at https://github.com/esp-rs/esp-hal/tree/esp-hal-v1.1.0/examples
}

#[embassy_executor::task]
async fn connection(mut controller: WifiController<'static>) {
    info!("start connection task");

    loop {
        info!("About to connect...");

        match controller.connect_async().await {
            Ok(info) => {
                info!("Wifi connected to {:?}", info);

                // wait until we're no longer connected
                let info = controller.wait_for_disconnect_async().await.ok();
                info!("Disconnected: {:?}", info);
            }
            Err(e) => {
                info!("Failed to connect to wifi: {:?}", e);
            }
        }

        Timer::after(Duration::from_millis(5000)).await
    }
}

#[embassy_executor::task]
async fn net_task(mut runner: Runner<'static, Interface<'static>>) {
    runner.run().await
}
