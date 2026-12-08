//! The admin-API auth gate: a `SecurityScheme` that both *checks* admin access and *extracts*
//! the request context + the caller's permission set at once. Obtaining an [`AdminContext`]
//! (or [`ClusterOrAdminContext`]) IS the admin check — a handler cannot be reached without it,
//! so the gate can't be forgotten the way a hand-written first line can. This is the admin
//! counterpart to the gateway's `AuthedSession`.

use poem::{Endpoint, EndpointExt, Request};
use poem_openapi::SecurityScheme;
use poem_openapi::auth::ApiKey;
use warpgate_common::{AdminPermission, AdminPermissionSet, TargetId, WarpgateError};
use warpgate_common_http::AuthenticatedRequestContext;
use warpgate_core::resources::audit::ChangedBy;

use super::common::{
    AdminTargetScope, admin_permission_set, admin_target_scope, user_admin_permission_set,
};

/// Proof that a specific [`AdminPermission`] was checked. Minted only by
/// [`AdminContext::require`]; take it where a permission must have been verified so
/// "checked before acting" is enforced by the type rather than by convention.
#[must_use = "obtain from AdminContext::require to prove the permission was checked"]
pub struct PermissionGranted(());

/// The authenticated context plus the resolved admin permission set, shared by both gates.
#[derive(Clone)]
struct AdminAccess {
    ctx: AuthenticatedRequestContext,
    permissions: AdminPermissionSet,
}

impl AdminAccess {
    const fn has_permission(&self, permission: AdminPermission) -> bool {
        self.permissions.contains(permission)
    }

    const fn require(&self, permission: AdminPermission) -> Result<(), WarpgateError> {
        if self.has_permission(permission) {
            Ok(())
        } else {
            Err(WarpgateError::NoAdminPermission(permission))
        }
    }

    async fn target_scope(
        &self,
        permission: AdminPermission,
    ) -> Result<AdminTargetScope, WarpgateError> {
        self.require(permission)?;
        if self.ctx.auth.is_cluster_peer() {
            // Only the cluster gate accepts peers; the origin already authorized the request.
            return Ok(AdminTargetScope::Global);
        }
        admin_target_scope(&self.ctx, permission).await
    }

    async fn require_target(
        &self,
        permission: AdminPermission,
        target_id: TargetId,
    ) -> Result<(), WarpgateError> {
        self.target_scope(permission)
            .await?
            .require_target(target_id, WarpgateError::NoAdminPermission(permission))
    }
}

/// Checker for [`AdminContext`]: authenticated **and** holding at least one admin permission.
/// A DB error resolving the permission set rejects (fail closed).
async fn admin_access(req: &Request, _key: ApiKey) -> Option<AdminAccess> {
    let ctx = req.data::<AuthenticatedRequestContext>().cloned()?;
    let permissions = admin_permission_set(&ctx).await.ok()?;
    if permissions.is_admin() {
        Some(AdminAccess { ctx, permissions })
    } else {
        None
    }
}

/// Checker for [`ClusterOrAdminContext`]: as above, but a cluster peer (a node that proved its
/// pinned TLS identity at the listener) is also accepted — the origin node has already
/// authorized the admin before forwarding, so it gets every permission.
async fn cluster_or_admin_access(req: &Request, _key: ApiKey) -> Option<AdminAccess> {
    let ctx = req.data::<AuthenticatedRequestContext>().cloned()?;
    if ctx.auth.is_cluster_peer() {
        return Some(AdminAccess {
            ctx,
            permissions: AdminPermissionSet::all(),
        });
    }
    let permissions = admin_permission_set(&ctx).await.ok()?;
    if permissions.is_admin() {
        Some(AdminAccess { ctx, permissions })
    } else {
        None
    }
}

#[derive(Clone, SecurityScheme)]
#[oai(
    rename = "TokenSecurityScheme",
    ty = "api_key",
    key_name = "X-Warpgate-Token",
    key_in = "header",
    checker = "admin_access"
)]
pub struct AdminTokenAuth(AdminAccess);

#[derive(Clone, SecurityScheme)]
#[oai(
    rename = "CookieSecurityScheme",
    ty = "api_key",
    key_name = "warpgate-http-session",
    key_in = "cookie",
    checker = "admin_access"
)]
pub struct AdminCookieAuth(AdminAccess);

/// Admin gate + context extractor. Obtaining it proves the caller is an administrator;
/// per-permission gating goes through [`AdminContext::require`].
#[derive(Clone, SecurityScheme)]
pub enum AdminContext {
    Token(AdminTokenAuth),
    Cookie(AdminCookieAuth),
}

impl AdminContext {
    const fn access(&self) -> &AdminAccess {
        match self {
            Self::Token(t) => &t.0,
            Self::Cookie(c) => &c.0,
        }
    }

    pub(crate) const fn has_permission(&self, permission: AdminPermission) -> bool {
        self.access().has_permission(permission)
    }

    /// Resolve scope for this permission; DB errors deny access.
    pub(crate) async fn target_scope(
        &self,
        permission: AdminPermission,
    ) -> Result<AdminTargetScope, WarpgateError> {
        self.access().target_scope(permission).await
    }

    pub(crate) async fn require_target(
        &self,
        permission: AdminPermission,
        target_id: TargetId,
    ) -> Result<(), WarpgateError> {
        self.access().require_target(permission, target_id).await
    }

    /// Require a specific permission or return a 403.
    pub(crate) const fn require(&self, permission: AdminPermission) -> Result<(), WarpgateError> {
        self.access().require(permission)
    }

    pub(crate) const fn changed_by(&self) -> ChangedBy {
        ChangedBy::Admin(self.access().ctx.auth.user_id())
    }
}

impl std::ops::Deref for AdminContext {
    type Target = AuthenticatedRequestContext;

    fn deref(&self) -> &Self::Target {
        &self.access().ctx
    }
}

#[derive(SecurityScheme)]
#[oai(
    rename = "TokenSecurityScheme",
    ty = "api_key",
    key_name = "X-Warpgate-Token",
    key_in = "header",
    checker = "cluster_or_admin_access"
)]
pub struct ClusterOrAdminTokenAuth(AdminAccess);

#[derive(SecurityScheme)]
#[oai(
    rename = "CookieSecurityScheme",
    ty = "api_key",
    key_name = "warpgate-http-session",
    key_in = "cookie",
    checker = "cluster_or_admin_access"
)]
pub struct ClusterOrAdminCookieAuth(AdminAccess);

/// Peer-forwarded request.
// A forwarded request carries no admin token or cookie - the sending node's id header is the
// only key this scheme can latch onto. The value is not trusted: the peer was authenticated by
// its TLS client certificate at the listener, and `cluster_or_admin_access` goes by the
// authorization the middleware derived from that.
#[derive(SecurityScheme)]
#[oai(
    rename = "ClusterPeerSecurityScheme",
    ty = "api_key",
    key_name = "X-Warpgate-Cluster-Node",
    key_in = "header",
    checker = "cluster_or_admin_access"
)]
pub struct ClusterPeerAuth(AdminAccess);

/// Like [`AdminContext`], but also accepts a cluster peer (peer-forwarded admin requests).
/// Use only on endpoints that are legitimately cross-node forwardable.
#[derive(SecurityScheme)]
pub enum ClusterOrAdminContext {
    Token(ClusterOrAdminTokenAuth),
    Cookie(ClusterOrAdminCookieAuth),
    ClusterPeer(ClusterPeerAuth),
}

impl ClusterOrAdminContext {
    const fn access(&self) -> &AdminAccess {
        match self {
            Self::Token(t) => &t.0,
            Self::Cookie(c) => &c.0,
            Self::ClusterPeer(t) => &t.0,
        }
    }

    /// Resolve scope for this permission; DB errors deny access.
    pub(crate) async fn target_scope(
        &self,
        permission: AdminPermission,
    ) -> Result<AdminTargetScope, WarpgateError> {
        self.access().target_scope(permission).await
    }

    pub(crate) async fn require_target(
        &self,
        permission: AdminPermission,
        target_id: TargetId,
    ) -> Result<(), WarpgateError> {
        self.access().require_target(permission, target_id).await
    }

    /// Require a specific permission or return a 403.
    pub(crate) const fn require(&self, permission: AdminPermission) -> Result<(), WarpgateError> {
        self.access().require(permission)
    }
}

impl std::ops::Deref for ClusterOrAdminContext {
    type Target = AuthenticatedRequestContext;

    fn deref(&self) -> &Self::Target {
        &self.access().ctx
    }
}

/// poem-openapi transform to prevent admins from editing a higher-level admin user
///
/// expects user ID as first path param
pub fn guard_user_mutation(ep: impl Endpoint) -> impl Endpoint {
    ep.before(|req| async move {
        let Some(ctx) = req.data::<AuthenticatedRequestContext>() else {
            return Err(WarpgateError::NoAdminAccess.into());
        };
        if ctx.auth.is_cluster_peer() {
            // already checked
            return Ok(req);
        }
        let user_id = req
            .raw_path_param("param0")
            .and_then(|id| id.parse().ok())
            .map(warpgate_common::UserId)
            .ok_or_else(|| WarpgateError::InvalidRequest("user id missing from path".into()))?;
        let caller = admin_permission_set(ctx).await?;
        let target = user_admin_permission_set(&ctx.services().db, user_id).await?;
        if !caller.is_superset_of(target) {
            return Err(WarpgateError::TargetUserOutranksAdmin.into());
        }
        Ok(req)
    })
}
