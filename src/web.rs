use embassy_executor::Spawner;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use picoserve::extract::{Query, State};
use picoserve::response::Json;
use picoserve::{AppBuilder, AppRouter, Router, routing::get};
use schnorrkel::{Keypair, signing_context};
use serde::{Deserialize, Serialize};
use static_cell::StaticCell;

#[derive(Deserialize)]
struct RandomnessQuery {
    input: alloc::string::String,
}

#[derive(Serialize)]
struct RandomnessResponse {
    output: alloc::string::String,
    proof: alloc::string::String,
}

#[derive(Serialize)]
struct PublicKeyResponse {
    public_key: alloc::string::String,
}

struct AppState {
    task_id: usize,
    public_key_hex: alloc::string::String,
    keypair: &'static Keypair,
}

struct CryptoRequest {
    input: alloc::string::String,
}

struct CryptoResponse {
    output: alloc::string::String,
    proof: alloc::string::String,
}

const WEB_TASK_POOL_SIZE: usize = 4;

static CRYPTO_REQUESTS: [Signal<CriticalSectionRawMutex, CryptoRequest>; WEB_TASK_POOL_SIZE] = [
    Signal::new(),
    Signal::new(),
    Signal::new(),
    Signal::new(),
];

static CRYPTO_RESPONSES: [Signal<CriticalSectionRawMutex, CryptoResponse>; WEB_TASK_POOL_SIZE] = [
    Signal::new(),
    Signal::new(),
    Signal::new(),
    Signal::new(),
];

struct AppProps {
    state: &'static AppState,
}

async fn serve_index() -> impl picoserve::response::IntoResponse {
    let html = include_str!("bin/index.html");
    (("Content-Type", "text/html"), html)
}

async fn serve_wasm() -> impl picoserve::response::IntoResponse {
    let wasm = include_bytes!(
        "../schnorrkel-verifier-wasm/target/wasm32-unknown-unknown/release/schnorrkel_verifier_wasm.wasm"
    );
    (("Content-Type", "application/wasm"), &wasm[..])
}

async fn serve_public_key(State(state): State<&'static AppState>) -> Json<PublicKeyResponse> {
    Json(PublicKeyResponse {
        public_key: state.public_key_hex.clone(),
    })
}

async fn serve_randomness(
    State(state): State<&'static AppState>,
    Query(query): Query<RandomnessQuery>,
) -> Json<RandomnessResponse> {
    let req = CryptoRequest {
        input: query.input,
    };
    CRYPTO_REQUESTS[state.task_id].signal(req);
    let res = CRYPTO_RESPONSES[state.task_id].wait().await;

    Json(RandomnessResponse {
        output: res.output,
        proof: res.proof,
    })
}

impl AppBuilder for AppProps {
    type PathRouter = impl picoserve::routing::PathRouter;

    fn build_app(self) -> Router<Self::PathRouter> {
        Router::new()
            .route("/", get(serve_index))
            .route("/schnorrkel_verifier.wasm", get(serve_wasm))
            .route("/api/public-key", get(serve_public_key))
            .route("/api/randomness", get(serve_randomness))
            .with_state(self.state)
    }
}

static CONFIG: picoserve::Config = picoserve::Config::const_default().keep_connection_alive();

#[embassy_executor::task(pool_size = WEB_TASK_POOL_SIZE)]
async fn web_task(
    task_id: usize,
    stack: embassy_net::Stack<'static>,
    app: &'static AppRouter<AppProps>,
) -> ! {
    let port = 80;
    let mut tcp_rx_buffer = [0; 1024];
    let mut tcp_tx_buffer = [0; 1024];
    let mut http_buffer = [0; 2048];

    picoserve::Server::new(app, &CONFIG, &mut http_buffer)
        .listen_and_serve(task_id, stack, port, &mut tcp_rx_buffer, &mut tcp_tx_buffer)
        .await
        .into_never()
}

#[embassy_executor::task(pool_size = WEB_TASK_POOL_SIZE)]
async fn crypto_worker_task(task_id: usize, state: &'static AppState) {
    loop {
        let req = CRYPTO_REQUESTS[task_id].wait().await;

        let ctx = signing_context(b"coin-toss-vrf");
        let transcript = ctx.bytes(req.input.as_bytes());
        let (inout, proof, _) = state.keypair.vrf_sign(transcript);

        let bytes = &inout.to_preout().to_bytes();
        let output = hex::encode(bytes);
        let bytes = &proof.to_bytes();
        let proof = hex::encode(bytes);

        CRYPTO_RESPONSES[task_id].signal(CryptoResponse { output, proof });
    }
}

pub fn start_web_server(
    spawner: Spawner,
    stack: embassy_net::Stack<'static>,
    keypair: Keypair,
    cpu_ctrl: esp_hal::peripherals::CPU_CTRL,
    software_interrupt1: esp_hal::interrupt::software::SoftwareInterrupt<'static, 1>,
) {
    static APP_STATES: StaticCell<[AppState; WEB_TASK_POOL_SIZE]> = StaticCell::new();
    static APP_ROUTERS: StaticCell<[AppRouter<AppProps>; WEB_TASK_POOL_SIZE]> = StaticCell::new();
    static EXECUTOR_CORE1: StaticCell<esp_rtos::embassy::Executor> = StaticCell::new();
    static KEYPAIR: StaticCell<Keypair> = StaticCell::new();
    static mut APP_CORE_STACK: esp_hal::system::Stack<8192> = esp_hal::system::Stack::new();

    let public_key = keypair.public;
    let bytes = &public_key.to_bytes();
    let public_key_hex = hex::encode(bytes);

    let keypair_ref = KEYPAIR.init(keypair);

    let app_states: &'static [AppState; WEB_TASK_POOL_SIZE] = APP_STATES.init([
        AppState {
            task_id: 0,
            public_key_hex: public_key_hex.clone(),
            keypair: keypair_ref,
        },
        AppState {
            task_id: 1,
            public_key_hex: public_key_hex.clone(),
            keypair: keypair_ref,
        },
        AppState {
            task_id: 2,
            public_key_hex: public_key_hex.clone(),
            keypair: keypair_ref,
        },
        AppState {
            task_id: 3,
            public_key_hex: public_key_hex.clone(),
            keypair: keypair_ref,
        },
    ]);

    let app_routers = APP_ROUTERS.init([
        AppProps { state: &app_states[0] }.build_app(),
        AppProps { state: &app_states[1] }.build_app(),
        AppProps { state: &app_states[2] }.build_app(),
        AppProps { state: &app_states[3] }.build_app(),
    ]);

    // Start Core 1 Executor
    esp_rtos::start_second_core(
        cpu_ctrl,
        software_interrupt1,
        unsafe { &mut *core::ptr::addr_of_mut!(APP_CORE_STACK) },
        move || {
            let executor = EXECUTOR_CORE1.init(esp_rtos::embassy::Executor::new());
            executor.run(|spawner| {
                for task_id in 0..WEB_TASK_POOL_SIZE {
                    spawner.spawn(crypto_worker_task(task_id, &app_states[task_id]).unwrap());
                }
            });
        },
    );

    for task_id in 0..WEB_TASK_POOL_SIZE {
        spawner.spawn(web_task(task_id, stack, &app_routers[task_id]).unwrap());
    }
}
