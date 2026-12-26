use std::future::Future;
use std::pin::Pin;

use crate::error::{LanlabError, Result};
use crate::lab::simulator::{run_loopback_shaping_benchmark, ThroughputMeasurement};
use crate::shaping::capabilities::{is_effective_root, read_macos_ip_forwarding};
use crate::shaping::policies::{PolicyStatus, ShapingMode, TrafficPolicy};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Provider-independent, ISP-agnostic traffic-control backend abstraction.
pub trait TrafficControlBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn mode(&self) -> ShapingMode;
    fn apply<'a>(&'a self, policy: &'a mut TrafficPolicy) -> BoxFuture<'a, Result<()>>;
    fn verify<'a>(
        &'a self,
        policy: &'a mut TrafficPolicy,
    ) -> BoxFuture<'a, Result<Option<ThroughputMeasurement>>>;
    fn remove<'a>(&'a self, policy_id: &'a str) -> BoxFuture<'a, Result<()>>;
}

/// Generic, ISP-agnostic router management trait for Mode 1.
/// Specific router drivers may implement this trait only when their protocol and API are documented.
pub trait RouterControlBackend: Send + Sync {
    fn provider_name(&self) -> &'static str;
    fn is_configured(&self) -> bool;
}

/// Default Mode 1 backend when no documented, authorized router API is configured.
#[derive(Debug, Default)]
pub struct UnconfiguredRouterBackend;

impl RouterControlBackend for UnconfiguredRouterBackend {
    fn provider_name(&self) -> &'static str {
        "Generic ISP-Agnostic Router Interface (Unconfigured)"
    }

    fn is_configured(&self) -> bool {
        false
    }
}

impl TrafficControlBackend for UnconfiguredRouterBackend {
    fn name(&self) -> &'static str {
        self.provider_name()
    }

    fn mode(&self) -> ShapingMode {
        ShapingMode::RouterManaged
    }

    fn apply<'a>(&'a self, policy: &'a mut TrafficPolicy) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            policy.status = PolicyStatus::Unsupported;
            policy.notes = "No documented router QoS API is configured. LANLAB does not assume ISP-specific router endpoints.".to_string();
            Err(LanlabError::Unsupported(policy.notes.clone()))
        })
    }

    fn verify<'a>(
        &'a self,
        policy: &'a mut TrafficPolicy,
    ) -> BoxFuture<'a, Result<Option<ThroughputMeasurement>>> {
        Box::pin(async move {
            policy.status = PolicyStatus::Unsupported;
            Err(LanlabError::Unsupported(
                "Router-managed verification unavailable without a configured router backend."
                    .to_string(),
            ))
        })
    }

    fn remove<'a>(&'a self, _policy_id: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// Mode 2 backend: macOS PF/Dummynet gateway shaping.
/// Strictly refuses to claim `Applied` unless the Mac is root, has IP forwarding enabled,
/// and is actually in the forwarding path.
#[derive(Debug)]
pub struct MacOsGatewayBackend {
    pub host_is_gateway: bool,
}

impl TrafficControlBackend for MacOsGatewayBackend {
    fn name(&self) -> &'static str {
        "macOS PF/Dummynet Gateway"
    }

    fn mode(&self) -> ShapingMode {
        ShapingMode::MacOsGateway
    }

    fn apply<'a>(&'a self, policy: &'a mut TrafficPolicy) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if !cfg!(target_os = "macos") {
                policy.status = PolicyStatus::Unsupported;
                policy.notes = "macOS PF/Dummynet backend is only available on macOS.".to_string();
                return Err(LanlabError::Unsupported(policy.notes.clone()));
            }

            let is_root = is_effective_root();
            let forwarding = read_macos_ip_forwarding();

            if !self.host_is_gateway && !forwarding {
                policy.status = PolicyStatus::Unsupported;
                policy.notes = "This Mac is not in the forwarding path (net.inet.ip.forwarding=0 and host is not the default gateway). Shared-Wi-Fi peers do not route through this Mac.".to_string();
                return Err(LanlabError::Unsupported(policy.notes.clone()));
            }

            if !is_root {
                policy.status = PolicyStatus::Unsupported;
                policy.notes =
                    "PF/Dummynet configuration requires root privileges (`sudo`).".to_string();
                return Err(LanlabError::PermissionDenied(policy.notes.clone()));
            }

            // Even when root + forwarding=1, require explicit PF/dnctl anchor validation before claiming Applied.
            policy.status = PolicyStatus::Unsupported;
            policy.notes = "Direct PF/dnctl rule mutation is disabled in safe default mode until an explicit forwarding anchor is configured.".to_string();
            Err(LanlabError::Unsupported(policy.notes.clone()))
        })
    }

    fn verify<'a>(
        &'a self,
        policy: &'a mut TrafficPolicy,
    ) -> BoxFuture<'a, Result<Option<ThroughputMeasurement>>> {
        Box::pin(async move {
            policy.status = PolicyStatus::Unsupported;
            Err(LanlabError::Unsupported(
                "macOS gateway verification requires an active forwarding topology.".to_string(),
            ))
        })
    }

    fn remove<'a>(&'a self, _policy_id: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// Mode 3 backend: Isolated Research Lab using real local loopback TCP token-bucket shaping.
#[derive(Debug, Default)]
pub struct IsolatedLabBackend;

impl TrafficControlBackend for IsolatedLabBackend {
    fn name(&self) -> &'static str {
        "Isolated Research Lab (Token-Bucket TCP)"
    }

    fn mode(&self) -> ShapingMode {
        ShapingMode::IsolatedLab
    }

    fn apply<'a>(&'a self, policy: &'a mut TrafficPolicy) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            policy.validate()?;
            policy.status = PolicyStatus::Applied;
            policy.notes = format!(
                "Policy active in Isolated Lab (target {}, down {} bps, up {} bps).",
                policy.target, policy.download_limit_bps, policy.upload_limit_bps
            );
            Ok(())
        })
    }

    fn verify<'a>(
        &'a self,
        policy: &'a mut TrafficPolicy,
    ) -> BoxFuture<'a, Result<Option<ThroughputMeasurement>>> {
        Box::pin(async move {
            policy.validate()?;
            let dl = run_loopback_shaping_benchmark(policy.download_limit_bps, 128 * 1024).await?;
            let ul = run_loopback_shaping_benchmark(policy.upload_limit_bps, 64 * 1024).await?;
            policy.verified_download_bps = Some(dl.shaped_bps);
            policy.verified_upload_bps = Some(ul.shaped_bps);
            if dl.verified && ul.verified {
                policy.status = PolicyStatus::Verified;
                policy.notes = format!(
                    "Verified via loopback TCP: down {:.0} bps (unshaped {:.0} bps), up {:.0} bps.",
                    dl.shaped_bps, dl.unshaped_bps, ul.shaped_bps
                );
            } else {
                policy.status = PolicyStatus::Applied;
                policy.notes = format!(
                    "Measured outside tolerance: down {:.0} bps vs target {} bps.",
                    dl.shaped_bps, policy.download_limit_bps
                );
            }
            Ok(Some(dl))
        })
    }

    fn remove<'a>(&'a self, _policy_id: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}
