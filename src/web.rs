use embassy_executor::Spawner;
use picoserve::extract::{Query, State};
use picoserve::{AppBuilder, AppRouter, Router, make_static, routing::get};
use schnorrkel::{signing_context, Keypair};
use serde::Deserialize;
use static_cell::StaticCell;

#[derive(Deserialize)]
struct RandomnessQuery {
    input: alloc::string::String,
}

fn bytes_to_hex(bytes: &[u8]) -> alloc::string::String {
    let mut s = alloc::string::String::with_capacity(bytes.len() * 2);
    const CHARS: &[u8] = b"0123456789abcdef";
    for &b in bytes {
        s.push(CHARS[(b >> 4) as usize] as char);
        s.push(CHARS[(b & 0xf) as usize] as char);
    }
    s
}

struct AppState {
    public_key_hex: alloc::string::String,
    keypair: Keypair,
}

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

async fn serve_public_key(
    State(state): State<&'static AppState>,
) -> impl picoserve::response::IntoResponse {
    let body = alloc::format!(r#"{{"public_key":"{}"}}"#, state.public_key_hex);
    (("Content-Type", "application/json"), body)
}

async fn serve_randomness(
    State(state): State<&'static AppState>,
    Query(query): Query<RandomnessQuery>,
) -> impl picoserve::response::IntoResponse {
    let ctx = signing_context(b"coin-toss-vrf");
    let transcript = ctx.bytes(query.input.as_bytes());
    let (inout, proof, _) = state.keypair.vrf_sign(transcript);

    let output_hex = bytes_to_hex(&inout.to_preout().to_bytes());
    let proof_hex = bytes_to_hex(&proof.to_bytes());

    let body = alloc::format!(r#"{{"output":"{}","proof":"{}"}}"#, output_hex, proof_hex);
    (("Content-Type", "application/json"), body)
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
const WEB_TASK_POOL_SIZE: usize = 8;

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

pub fn start_web_server(
    spawner: Spawner,
    stack: embassy_net::Stack<'static>,
    keypair: Keypair,
) {
    static APP_STATE: StaticCell<AppState> = StaticCell::new();

    let public_key = keypair.public;
    let public_key_hex = bytes_to_hex(&public_key.to_bytes());

    let state = APP_STATE.init(AppState {
        public_key_hex,
        keypair,
    });

    let app = make_static!(AppRouter<AppProps>, AppProps { state }.build_app());

    for task_id in 0..WEB_TASK_POOL_SIZE {
        spawner.spawn(web_task(task_id, stack, app).unwrap());
    }
}
