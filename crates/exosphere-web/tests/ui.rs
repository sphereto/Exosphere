// SPDX-License-Identifier: AGPL-3.0-only
mod common;
use common::*;

#[tokio::test(flavor = "multi_thread")]
async fn both_doors_serve_the_ui_and_the_api_keeps_its_strict_policy() {
    let w = World::default();
    for mut site in [w.public(), w.admin()] {
        for path in [
            "/",
            "/app.js",
            "/ds.js",
            "/server.js",
            "/admin.js",
            "/more.js",
            "/accounts.js",
            "/invite",
            "/reset",
            "/people.js",
            "/manage.js",
            "/app.css",
        ] {
            let r = site.get(path);
            assert_eq!(r.status, 200, "{path}");
            let csp = r.headers["content-security-policy"].to_str().unwrap();
            assert!(csp.contains("script-src 'self';") && !csp.contains("unsafe-eval"));
        }
        let api = site.get("/api/me");
        assert_eq!(
            api.headers["content-security-policy"],
            "default-src 'none'; frame-ancestors 'none'"
        );
    }
}

#[test]
fn colours_are_written_only_in_the_tokens() {
    let css = include_str!("../ui/app.css");
    let (_, rules) = css.split_once("\n}\n").expect("the :root block");
    let raw = rules.split('#').skip(1).any(|after| {
        let hex = after.chars().take_while(char::is_ascii_hexdigit).count();
        hex == 3 || hex == 6
    });
    assert!(
        !raw && !rules.contains("rgb(") && !rules.contains("rgba("),
        "use a token from :root"
    );
}
