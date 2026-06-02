use defmt::info;
use embassy_executor::Spawner;
use embassy_net::{Runner, StackResources};
use embassy_time::{Duration, Timer};
use esp_hal::rng::Trng;
use esp_radio::wifi::{
    Config, ControllerConfig, Interface, WifiController, scan::ScanConfig, sta::StationConfig,
};
use static_cell::StaticCell;

const SSID: &str = env!("SSID");
const PASSWORD: &str = env!("PASSWORD");
const FALLBACK_SSID: Option<&str> = option_env!("FALLBACK_SSID");
const FALLBACK_PASSWORD: Option<&str> = option_env!("FALLBACK_PASSWORD");

static STACK_RESOURCES: StaticCell<StackResources<12>> = StaticCell::new();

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

pub async fn init_wifi(
    spawner: Spawner,
    wifi_peripheral: esp_hal::peripherals::WIFI<'static>,
    trng: &Trng,
) -> embassy_net::Stack<'static> {
    let station_config = Config::Station(StationConfig::default());

    info!("Starting wi-fi");
    let (mut controller, interfaces) = esp_radio::wifi::new(
        wifi_peripheral,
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
    for ap in &result {
        info!("{:?}", defmt::Debug2Format(ap))
    }

    let mut selected_ssid = SSID;
    let mut selected_password = PASSWORD;

    if let Some(fallback_ssid) = FALLBACK_SSID {
        let home_ssid: esp_radio::wifi::Ssid = SSID.try_into().unwrap_or_else(|_| panic!("Invalid home SSID"));
        let fallback_ssid_obj: esp_radio::wifi::Ssid = fallback_ssid.try_into().unwrap_or_else(|_| panic!("Invalid fallback SSID"));

        let home_found = result.iter().any(|ap| ap.ssid == home_ssid);

        if !home_found && result.iter().any(|ap| ap.ssid == fallback_ssid_obj) {
            info!("Home network not found, but fallback network '{}' found. Switching.", fallback_ssid);
            selected_ssid = fallback_ssid;
            selected_password = FALLBACK_PASSWORD.unwrap_or("");
        } else {
            info!("Using home network '{}' (found: {}).", SSID, home_found);
        }
    }

    let target_config = Config::Station(
        StationConfig::default()
            .with_ssid(selected_ssid)
            .with_password(selected_password.into()),
    );
    controller.set_config(&target_config).expect("Failed to set configuration");

    spawner.spawn(connection(controller).unwrap());
    spawner.spawn(net_task(runner).unwrap());

    stack.wait_config_up().await;

    let config = stack.config_v4().expect("DHCPv4 configuration went up but IPv4 config is missing!");
    info!("Got IP: {}", config.address);

    stack
}
