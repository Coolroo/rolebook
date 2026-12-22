//! The `axum` feature: a route refused or let through by its gate.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use common::{Perm, BUILTINS};
use rolebook::axum::gated;
use rolebook::{Access, Gate, Refusal, Rolebook, Scope};
use tower::ServiceExt;

fn deny(_: Option<&Access<Perm>>, r: Refusal<Perm>) -> axum::response::Response {
    (StatusCode::FORBIDDEN, format!("{r:?}")).into_response()
}

async fn call(access: Option<Access<Perm>>) -> (StatusCode, String) {
    let app = Router::new().route(
        "/notes",
        gated(
            get(|| async { "notes" }),
            Gate::Holds(Perm::NotesWrite),
            deny,
        ),
    );
    let mut req = Request::get("/notes").body(Body::empty()).unwrap();
    if let Some(a) = access {
        req.extensions_mut().insert(a);
    }
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn a_gate_refuses_and_lets_through() {
    let book = Rolebook::new(BUILTINS);
    let editor = book.access_of(
        "bob",
        Scope::global(),
        &[(book.builtin("editor").unwrap(), Scope::global())],
    );
    let reader = book.access_of(
        "cat",
        Scope::global(),
        &[(book.builtin("reader").unwrap(), Scope::global())],
    );
    assert_eq!(call(Some(editor)).await, (StatusCode::OK, "notes".into()));
    assert_eq!(call(Some(reader)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        call(None).await.0,
        StatusCode::FORBIDDEN,
        "no access is no pass"
    );
}
