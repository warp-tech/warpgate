use std::sync::Arc;

use anyhow::{Context, Result};
use time::{UtcOffset, format_description};
use tracing_log::LogTracer;
use tracing_subscriber::filter::dynamic_filter_fn;
use tracing_subscriber::fmt::time::OffsetTime;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};
use warpgate_common::{LogFormat, WarpgateConfig};
#[cfg(unix)]
use warpgate_core::logging::make_socket_logger_layer;
use warpgate_core::logging::{make_database_logger_layer, make_json_console_logger_layer};

use crate::Cli;

pub async fn init_logging(config: Option<&WarpgateConfig>, cli: &Cli) -> Result<()> {
    if std::env::var("RUST_LOG").is_err() {
        // IronRDP warns about dropped graphics updates and protocol trouble on target
        // connections. `ironrdp_server` is held to errors because its bitmap encoder warns
        // about every frame that takes longer than 10 ms, except for the one line per native
        // RDP activation that says which graphics the viewer negotiated; its per-update
        // timings are at debug and trace under the same target.
        const IRONRDP: &str = "ironrdp=warn,ironrdp_server=error,ironrdp_server::graphics=info";
        let filter = match cli.debug {
            0 => format!("audit=info,warpgate=info,{IRONRDP}"),
            1 => format!("audit=info,warpgate=debug,{IRONRDP}"),
            2 => format!("audit=info,warpgate=debug,russh=debug,{IRONRDP}"),
            _ => "debug".to_owned(),
        };
        #[allow(unsafe_code)]
        unsafe {
            std::env::set_var("RUST_LOG", filter);
        }
    }

    LogTracer::init().context("Failed to initialize log compatibility layer")?;

    let offset = UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC);

    let env_filter = Arc::new(EnvFilter::from_default_env());
    let enable_colors = console::user_attended();

    // Determine effective log format (CLI overrides config)
    let log_format = cli
        .log_format
        .or_else(|| config.map(|c| c.store.log.format))
        .unwrap_or_default();

    let registry = tracing_subscriber::registry();

    #[cfg(unix)]
    let socket_layer = match config {
        Some(config) => Some(make_socket_logger_layer(config).await),
        None => None,
    };
    // Log forwarding uses a Unix datagram socket. Ignoring `log.send_to`
    // would silently drop those logs
    #[cfg(windows)]
    let socket_layer = {
        if config.is_some_and(|config| config.store.log.send_to.is_some()) {
            anyhow::bail!(
                "log.send_to is not supported on Windows (log forwarding uses a Unix datagram socket); remove it from the config"
            );
        }
        None::<tracing_subscriber::layer::Identity>
    };

    // Create JSON console layer (only active when format is JSON)
    let json_layer = (log_format == LogFormat::Json).then(|| {
        let env_filter = env_filter.clone();
        make_json_console_logger_layer().with_filter(dynamic_filter_fn(move |m, c| {
            env_filter.enabled(m, c.clone())
        }))
    });

    // Create text console layers (only active when format is Text)
    let text_layer_non_interactive = (log_format == LogFormat::Text && !console::user_attended())
        .then({
            let env_filter = env_filter.clone();
            || {
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_ansi(enable_colors)
                    .with_timer(OffsetTime::new(
                        offset,
                        #[allow(clippy::unwrap_used)]
                        format_description::parse_borrowed::<1>(
                            "[day].[month].[year] [hour]:[minute]:[second]",
                        )
                        .unwrap(),
                    ))
                    .with_filter(dynamic_filter_fn(move |m, c| {
                        env_filter.enabled(m, c.clone())
                    }))
            }
        });

    let text_layer_interactive =
        (log_format == LogFormat::Text && console::user_attended()).then(|| {
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .compact()
                .with_ansi(enable_colors)
                .with_target(false)
                .with_timer(OffsetTime::new(
                    offset,
                    #[allow(clippy::unwrap_used)]
                    format_description::parse_borrowed::<1>("[hour]:[minute]:[second]").unwrap(),
                ))
                .with_filter(dynamic_filter_fn(move |m, c| {
                    env_filter.enabled(m, c.clone())
                }))
        });

    let registry = registry
        .with(json_layer)
        .with(text_layer_non_interactive)
        .with(text_layer_interactive);

    let registry = registry
        .with(make_database_logger_layer())
        .with(socket_layer);

    registry.init();
    Ok(())
}
