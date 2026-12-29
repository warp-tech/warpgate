//! Server-side auto-detect (RTT and bandwidth measurement) per [MS-RDPBCGR 2.2.14].
//!
//! The server periodically sends RTT Measure Request PDUs and records the
//! round-trip time from the client's response, and brackets ordinary traffic
//! with a Bandwidth Measure Start/Stop pair so the client can report the
//! bandwidth it observed: around a single large graphics write where there is
//! one (see [`AutoDetectManager::begin_bandwidth_measure()`]), otherwise over
//! a fixed window of RTT ticks. RTT results are exposed via
//! [`AutoDetectManager::snapshot()`]; both RTT and bandwidth are reported to
//! the client via [`AutoDetectManager::build_netchar_result()`].
//!
//! [MS-RDPBCGR 2.2.14]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/dc672839-4f4e-40b1-a71c-cd6a959baa38

use core::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use ironrdp_server_session::AutoDetectMeasurement;
pub use ironrdp_server_session::autodetect::{AutoDetectManager, AutoDetectOutcome, RttSnapshot};
use tracing::warn;

/// The latest auto-detect measurements of one connection, written by the server
/// as they arrive.
///
/// [`Default`] creates handles at their initial values: no measurement yet,
/// generation 0. The server creates them that way for each connection, so a
/// new connection never sees the figures of the one before it. They stay at
/// those values while auto-detect is disabled (see
/// [`RdpServer::enable_autodetect`](crate::RdpServer::enable_autodetect)).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AutoDetectHandles {
    /// Latest round-trip time in milliseconds, or `u32::MAX` until the first
    /// measurement. Updated on each RTT Measure Response, so a reader gets a
    /// fresh, frame-traffic-independent network RTT for flow control.
    pub rtt: Arc<AtomicU32>,

    /// Lowest RTT of the connection in milliseconds (`baseRTT` per
    /// [MS-RDPBCGR] 2.2.14.1.5), or `u32::MAX` until the first measurement.
    /// Updated at the same point as [`Self::rtt`], but unlike it this figure
    /// never rises: pair it with that figure to derive queueing delay
    /// (`averageRTT - baseRTT`), which `rtt` alone cannot give since it is a
    /// sliding-window value that rises as low samples age out.
    pub baseline_rtt: Arc<AtomicU32>,

    /// Latest measured bandwidth in kilobits per second, or `u32::MAX` until
    /// the first measurement completes. Updated whenever a Bandwidth Measure
    /// Results response completes a measurement, with the figure the server
    /// also reports to the client on the wire; a measurement without a usable
    /// figure sets it back to `u32::MAX`.
    pub bandwidth: Arc<AtomicU32>,

    /// Pairs with [`Self::bandwidth`]: increments every time that figure is
    /// republished, since the figure itself repeats too often to be its own
    /// freshness signal. Load this with `Ordering::Acquire` to detect a fresh
    /// measurement window, then read the bandwidth: the server increments this
    /// with `Ordering::Release` after storing the value, so the bandwidth read
    /// is at least as new as the generation observed. It is not an exact pair:
    /// if the next window closes between the two reads, the value can already
    /// belong to that later window.
    ///
    /// Starts at 0 with each connection, so compare it only with generations
    /// read from this same handle.
    pub bandwidth_generation: Arc<AtomicU32>,
}

impl Default for AutoDetectHandles {
    fn default() -> Self {
        Self {
            rtt: Arc::new(AtomicU32::new(u32::MAX)),
            baseline_rtt: Arc::new(AtomicU32::new(u32::MAX)),
            bandwidth: Arc::new(AtomicU32::new(u32::MAX)),
            bandwidth_generation: Arc::new(AtomicU32::new(0)),
        }
    }
}

impl AutoDetectHandles {
    /// Publishes a measurement the connection's session reported.
    pub(crate) fn publish(&self, measurement: AutoDetectMeasurement) {
        match measurement {
            AutoDetectMeasurement::Rtt {
                rtt_ms,
                baseline_rtt_ms,
            } => {
                self.rtt.store(rtt_ms, Ordering::Relaxed);
                self.baseline_rtt.store(baseline_rtt_ms, Ordering::Relaxed);
            }
            AutoDetectMeasurement::Bandwidth { bandwidth_kbps } => {
                // A measurement without a usable figure clears the published one rather than leave a stale figure
                // the session no longer reports.
                self.bandwidth
                    .store(bandwidth_kbps.unwrap_or(u32::MAX), Ordering::Relaxed);
                self.bandwidth_generation.fetch_add(1, Ordering::Release);
            }
            measurement => warn!(?measurement, "Unhandled auto-detect measurement"),
        }
    }
}
