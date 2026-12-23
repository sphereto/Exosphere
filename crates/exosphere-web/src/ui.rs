// SPDX-License-Identifier: AGPL-3.0-only
//! The web UI, built into the program. See tools/ui-build.py.

use axum::http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use axum::routing::get;
use axum::Router;

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
    connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

pub(crate) fn routes<S: Clone + Send + Sync + 'static>() -> Router<S> {
    let file = |kind: &'static str, body: &'static str| {
        get(move || async move { ([(CONTENT_TYPE, kind), (CONTENT_SECURITY_POLICY, CSP)], body) })
    };
    let server = file(
        "text/javascript; charset=utf-8",
        include_str!("../ui/server.js"),
    );
    Router::new()
        .route(
            "/ds.js",
            file(
                "text/javascript; charset=utf-8",
                include_str!("../ui/ds.js"),
            ),
        )
        .route("/server.js", server)
        .route(
            "/admin.js",
            file(
                "text/javascript; charset=utf-8",
                include_str!("../ui/admin.js"),
            ),
        )
        .route(
            "/more.js",
            file(
                "text/javascript; charset=utf-8",
                include_str!("../ui/more.js"),
            ),
        )
        .route(
            "/invite",
            file("text/html; charset=utf-8", include_str!("../ui/index.html")),
        )
        .route(
            "/reset",
            file("text/html; charset=utf-8", include_str!("../ui/index.html")),
        )
        .route(
            "/accounts.js",
            file(
                "text/javascript; charset=utf-8",
                include_str!("../ui/accounts.js"),
            ),
        )
        .route(
            "/people.js",
            file(
                "text/javascript; charset=utf-8",
                include_str!("../ui/people.js"),
            ),
        )
        .route(
            "/manage.js",
            file(
                "text/javascript; charset=utf-8",
                include_str!("../ui/manage.js"),
            ),
        )
        .route(
            "/",
            file("text/html; charset=utf-8", include_str!("../ui/index.html")),
        )
        .route(
            "/app.js",
            file(
                "text/javascript; charset=utf-8",
                include_str!("../ui/app.js"),
            ),
        )
        .route(
            "/app.css",
            file("text/css; charset=utf-8", include_str!("../ui/app.css")),
        )
}
