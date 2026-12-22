//! Feature `axum`: check a permission where a route is mounted.
//!
//! Your own layer resolves the caller's [`Access`] once per request and puts
//! it in the request's extensions; [`gated`] then refuses a route's handler
//! to anyone its [`Gate`] does not let through, in words you choose.

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::MethodRouter;

use crate::access::{Access, Gate, Refusal};
use crate::permission::Permission;

/// How a refusal is answered: `None` access is no caller resolved at all.
pub type Deny<P> = fn(Option<&Access<P>>, Refusal<P>) -> Response;

/// The layer's own function, for `axum::middleware::from_fn_with_state`.
pub async fn check<P: Permission>(
    State((gate, deny)): State<(Gate<P>, Deny<P>)>,
    req: Request,
    next: Next,
) -> Response {
    let access = req.extensions().get::<Access<P>>();
    let refused = match access.map(|a| gate.check(a)) {
        Some(Ok(())) => return next.run(req).await,
        Some(Err(r)) => r,
        None => Refusal::Missing(gate.opened_by().first().copied().unwrap_or(P::ALL[0])),
    };
    deny(access, refused)
}

/// `handler`, behind `gate`: a route needs its permission because of where
/// it is mounted, never because its handler remembered to check.
pub fn gated<S, P>(handler: MethodRouter<S>, gate: Gate<P>, deny: Deny<P>) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
    P: Permission,
{
    handler.route_layer(axum::middleware::from_fn_with_state(
        (gate, deny),
        check::<P>,
    ))
}
