use crate::error::{LanlabError, Result};
use crate::lab::simulator::ThroughputMeasurement;
use crate::shaping::backend::{
    IsolatedLabBackend, MacOsGatewayBackend, TrafficControlBackend, UnconfiguredRouterBackend,
};
use crate::shaping::policies::{PolicyStatus, ShapingMode, TrafficPolicy};

/// Coordinates policy validation, confirmation checks, and backend dispatch.
pub struct ShapingEngine {
    pub policies: Vec<TrafficPolicy>,
    pub host_is_gateway: bool,
    pub require_confirmation: bool,
}

impl ShapingEngine {
    pub fn new(host_is_gateway: bool, require_confirmation: bool) -> Self {
        Self {
            policies: Vec::new(),
            host_is_gateway,
            require_confirmation,
        }
    }

    pub fn add_policy(&mut self, mut policy: TrafficPolicy) -> Result<()> {
        policy.validate()?;
        self.policies.push(policy);
        Ok(())
    }

    pub fn remove_policy(&mut self, id: &str) -> bool {
        let before = self.policies.len();
        self.policies.retain(|p| p.id != id);
        self.policies.len() < before
    }

    fn backend_for(&self, mode: ShapingMode) -> Box<dyn TrafficControlBackend> {
        match mode {
            ShapingMode::RouterManaged => Box::new(UnconfiguredRouterBackend),
            ShapingMode::MacOsGateway => Box::new(MacOsGatewayBackend {
                host_is_gateway: self.host_is_gateway,
            }),
            ShapingMode::IsolatedLab => Box::new(IsolatedLabBackend),
        }
    }

    /// Apply a policy by index, requiring explicit user confirmation when configured.
    pub async fn apply_policy(&mut self, index: usize, user_confirmed: bool) -> Result<()> {
        let mode = self
            .policies
            .get(index)
            .ok_or_else(|| LanlabError::Policy("policy index out of range".to_string()))?
            .mode;

        if self.require_confirmation && !user_confirmed {
            return Err(LanlabError::Policy(
                "explicit user confirmation is required before applying a policy".to_string(),
            ));
        }

        let backend = self.backend_for(mode);
        let policy = &mut self.policies[index];
        let res = backend.apply(policy).await;
        if res.is_err() && policy.status == PolicyStatus::Configured {
            policy.status = PolicyStatus::Unsupported;
        }
        res
    }

    /// Verify a policy by index using its backend's measurement mechanism.
    pub async fn verify_policy(&mut self, index: usize) -> Result<Option<ThroughputMeasurement>> {
        let mode = self
            .policies
            .get(index)
            .ok_or_else(|| LanlabError::Policy("policy index out of range".to_string()))?
            .mode;
        let backend = self.backend_for(mode);
        let policy = &mut self.policies[index];
        backend.verify(policy).await
    }
}
