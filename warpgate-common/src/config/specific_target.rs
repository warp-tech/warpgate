use super::target::{
    Target, TargetHTTPOptions, TargetKubernetesOptions, TargetMySqlOptions, TargetOptions,
    TargetPostgresOptions, TargetRdpOptions, TargetSSHOptions, TargetTcpOptions, TargetVncOptions,
};
use crate::{PostQuantumPolicy, WarpgateError};

/// [`TargetOptions`] or the inner value of one of its variants
pub trait FromTargetOptions: Clone {
    fn extract(options: &TargetOptions) -> Option<Self>;
}

impl FromTargetOptions for TargetOptions {
    fn extract(options: &TargetOptions) -> Option<Self> {
        Some(options.clone())
    }
}

macro_rules! from_target_options {
    ($variant:ident, $options:ty) => {
        impl FromTargetOptions for $options {
            fn extract(options: &TargetOptions) -> Option<Self> {
                match options {
                    TargetOptions::$variant(options) => Some(options.clone()),
                    _ => None,
                }
            }
        }
    };
}

from_target_options!(Ssh, TargetSSHOptions);
from_target_options!(Http, TargetHTTPOptions);
from_target_options!(Kubernetes, TargetKubernetesOptions);
from_target_options!(MySql, TargetMySqlOptions);
from_target_options!(Postgres, TargetPostgresOptions);
from_target_options!(Vnc, TargetVncOptions);
from_target_options!(Rdp, TargetRdpOptions);
from_target_options!(Tcp, TargetTcpOptions);

/// A [`Target`], optionally narrowed down to a specific protocol/type
#[derive(Debug, Clone)]
pub struct SpecificTarget<O = TargetOptions> {
    target: Target,
    /// A copy of the matching variant, so `options()` is direct field access.
    options: O,
}

impl<O> SpecificTarget<O> {
    pub const fn options(&self) -> &O {
        &self.options
    }

    pub fn into_parts(self) -> (Target, O) {
        (self.target, self.options)
    }
}

impl<O: FromTargetOptions> SpecificTarget<O> {
    /// Narrows a freshly resolved target, fails when it is of another kind.
    pub fn try_new(target: Target) -> Result<Self, WarpgateError> {
        let options = O::extract(&target.options).ok_or(WarpgateError::InvalidTarget)?;
        Ok(Self { target, options })
    }

    /// See [`TargetOptions::for_connection`]
    pub fn for_connection(mut self, policy: &PostQuantumPolicy) -> Result<Self, WarpgateError> {
        self.target.options = self.target.options.for_connection(policy);
        Self::try_new(self.target)
    }
}

impl SpecificTarget<TargetOptions> {
    pub fn new(target: Target) -> Self {
        Self {
            options: target.options.clone(),
            target,
        }
    }

    pub fn narrow<O: FromTargetOptions>(self) -> Result<SpecificTarget<O>, WarpgateError> {
        SpecificTarget::try_new(self.target)
    }
}

impl<O> std::ops::Deref for SpecificTarget<O> {
    type Target = Target;
    fn deref(&self) -> &Target {
        &self.target
    }
}
