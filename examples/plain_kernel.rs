//! The kernel without features (`Features::none()`: one background service
//! per environment, the plain provider handling) under the AITP names. Not
//! a distribution: tests run it to compare that behavior across versions
//! (`tests/plain_uninstall.rs`).

#[path = "../src/bin/aitp/brand.rs"]
mod brand;

fn main() -> anyhow::Result<()> {
    proxy_cli::run_with(
        &brand::AITP_BRAND,
        proxy_cli::RuntimeContext {
            version: env!("CARGO_PKG_VERSION"),
            gateway: &proxy_cli::NoGatewayExtension,
        },
        proxy_cli::Features::none(),
    )
}
