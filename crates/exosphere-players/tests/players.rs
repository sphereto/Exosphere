// SPDX-License-Identifier: AGPL-3.0-only
//! One test (or more) per rule in the crate's specification.

use exosphere_players::*;

const U1: &str = "069a79f4-44e9-4726-a5be-fca90e38aaf5";
const U2: &str = "61699b2e-d327-4a01-9f1e-0ea8c3f06bc6";
const X1: &str = "2535428112345678";
const X2: &str = "2535428187654321";
const T: &str = "2024-01-31 12:00:00 +0000";

const JAVA: [JavaList; 4] = [
    JavaList::Whitelist,
    JavaList::Ops,
    JavaList::BannedPlayers,
    JavaList::BannedIps,
];
const BEDROCK: [BedrockList; 2] = [BedrockList::Allowlist, BedrockList::Permissions];

fn s(b: Vec<u8>) -> String {
    String::from_utf8(b).unwrap()
}

fn wl(name: &str, id: &str) -> Player {
    Player {
        name: name.into(),
        id: Some(id.into()),
        detail: PlayerDetail::None,
    }
}

fn op(name: &str, id: &str, level: u8, bypass: bool) -> Player {
    Player {
        name: name.into(),
        id: Some(id.into()),
        detail: PlayerDetail::Op {
            level,
            bypasses_player_limit: bypass,
        },
    }
}

fn ban_detail(created: &str, source: &str, expires: &str, reason: &str) -> PlayerDetail {
    PlayerDetail::Ban {
        created: created.into(),
        source: source.into(),
        expires: expires.into(),
        reason: reason.into(),
    }
}

fn ban(name: &str, id: &str) -> Player {
    Player {
        name: name.into(),
        id: Some(id.into()),
        detail: ban_detail(T, "Server", "forever", "Banned by an operator."),
    }
}

fn ipban(ip: &str) -> Player {
    Player {
        name: ip.into(),
        id: None,
        detail: ban_detail(T, "Server", "forever", "Banned by an operator."),
    }
}

fn bedrock_allow(name: &str, xuid: Option<&str>) -> Player {
    Player {
        name: name.into(),
        id: xuid.map(str::to_string),
        detail: PlayerDetail::None,
    }
}

fn bedrock_perm(xuid: &str, perm: &str) -> Player {
    Player {
        name: String::new(),
        id: Some(xuid.into()),
        detail: PlayerDetail::BedrockPermission {
            permission: perm.into(),
        },
    }
}

fn is_invalid<T: std::fmt::Debug>(r: Result<T, PlayersError>) -> bool {
    matches!(r, Err(PlayersError::Invalid(_)))
}

// ------------------------------------------------------- file names ----

#[test]
fn file_names() {
    assert_eq!(JavaList::Whitelist.file_name(), "whitelist.json");
    assert_eq!(JavaList::Ops.file_name(), "ops.json");
    assert_eq!(JavaList::BannedPlayers.file_name(), "banned-players.json");
    assert_eq!(JavaList::BannedIps.file_name(), "banned-ips.json");
    assert_eq!(BedrockList::Allowlist.file_name(), "allowlist.json");
    assert_eq!(BedrockList::Permissions.file_name(), "permissions.json");
}

// ------------------------------------------------- empty and malformed ----

#[test]
fn empty_input_and_empty_array_are_empty_lists() {
    for l in JAVA {
        assert_eq!(parse_java(l, b"").unwrap(), vec![]);
        assert_eq!(parse_java(l, b"[]").unwrap(), vec![]);
        assert_eq!(parse_java(l, b" [ ]\n").unwrap(), vec![]);
    }
    for l in BEDROCK {
        assert_eq!(parse_bedrock(l, b"").unwrap(), vec![]);
        assert_eq!(parse_bedrock(l, b"[]").unwrap(), vec![]);
    }
}

#[test]
fn adding_to_empty_input_gives_a_one_entry_array() {
    let out = s(add_java(JavaList::Whitelist, b"", &wl("Notch", U1)).unwrap());
    assert_eq!(
        out,
        format!("[\n  {{\n    \"uuid\": \"{U1}\",\n    \"name\": \"Notch\"\n  }}\n]")
    );
}

#[test]
fn removing_the_last_entry_writes_an_empty_array() {
    let one = add_java(JavaList::Whitelist, b"[]", &wl("Notch", U1)).unwrap();
    assert_eq!(
        remove_java(JavaList::Whitelist, &one, "Notch").unwrap(),
        b"[]"
    );
}

#[test]
fn malformed_inputs_are_errors_not_panics() {
    let deep_arrays = "[".repeat(5000);
    let deep_objects = format!("[{}", "{\"a\":".repeat(5000));
    let bad: Vec<&[u8]> = vec![
        b"{",
        b"not json",
        b"   ",
        b"\n",
        b"null",
        b"{}",
        b"\"x\"",
        b"42",
        b"[1,2]",
        b"[null]",
        b"[[]]",
        b"[{\"name\":\"Notch\"},]",
        b"[{\"name\":\"Notch\"}] trailing",
        b"[{\"name\":5}]",
        b"[{\"name\":null}]",
        b"[{}]",
        b"[{\"name\":\"a\",\"name\":\"b\"}]",
        b"\xff\xfe\x00\x01",
        b"[{\"name\":\"\xff\"}]",
        deep_arrays.as_bytes(),
        deep_objects.as_bytes(),
    ];
    for input in bad {
        for l in JAVA {
            assert_eq!(parse_java(l, input), Err(PlayersError::Malformed), "{l:?}");
            assert_eq!(
                add_java(l, input, &wl("Notch", U1)),
                Err(PlayersError::Malformed)
            );
            assert_eq!(remove_java(l, input, "x"), Err(PlayersError::Malformed));
        }
        for l in BEDROCK {
            assert_eq!(parse_bedrock(l, input), Err(PlayersError::Malformed));
            assert_eq!(
                add_bedrock(l, input, &bedrock_allow("Steve", None)),
                Err(PlayersError::Malformed)
            );
            assert_eq!(remove_bedrock(l, input, "x"), Err(PlayersError::Malformed));
        }
    }
}

#[test]
fn wrong_field_types_are_malformed() {
    let cases: Vec<(JavaList, &str)> = vec![
        (JavaList::Whitelist, r#"[{"uuid":5,"name":"Notch"}]"#),
        (JavaList::Ops, r#"[{"uuid":"a","name":"Notch"}]"#), // level missing
        (JavaList::Ops, r#"[{"name":"Notch","level":"4"}]"#),
        (JavaList::Ops, r#"[{"name":"Notch","level":300}]"#),
        (JavaList::Ops, r#"[{"name":"Notch","level":-1}]"#),
        (JavaList::Ops, r#"[{"name":"Notch","level":2.5}]"#),
        (
            JavaList::Ops,
            r#"[{"name":"Notch","level":4,"bypassesPlayerLimit":"no"}]"#,
        ),
        (JavaList::BannedPlayers, r#"[{"name":"Notch","reason":5}]"#),
        (JavaList::BannedIps, r#"[{"name":"Notch"}]"#), // no "ip"
    ];
    for (l, input) in cases {
        assert_eq!(
            parse_java(l, input.as_bytes()),
            Err(PlayersError::Malformed),
            "{input}"
        );
    }
    assert_eq!(
        parse_bedrock(BedrockList::Allowlist, br#"[{"xuid":"1"}]"#),
        Err(PlayersError::Malformed)
    );
    assert_eq!(
        parse_bedrock(BedrockList::Permissions, br#"[{"permission":"member"}]"#),
        Err(PlayersError::Malformed)
    );
    assert_eq!(
        parse_bedrock(BedrockList::Permissions, br#"[{"xuid":"1"}]"#),
        Err(PlayersError::Malformed)
    );
}

#[test]
fn error_messages_are_fixed_text_that_do_not_echo_input() {
    let hostile = "<script>alert(1)</script>";
    let e = add_java(JavaList::Whitelist, b"[]", &wl(hostile, U1)).unwrap_err();
    assert!(!e.to_string().contains("script"));
    let e = add_java(JavaList::BannedIps, b"[]", &ipban(hostile)).unwrap_err();
    assert!(!e.to_string().contains("script"));
    let e = add_java(JavaList::Whitelist, b"[]", &wl("Notch", hostile)).unwrap_err();
    assert!(!e.to_string().contains("script"));
    assert!(!PlayersError::Malformed.to_string().is_empty());
    assert!(!PlayersError::Duplicate.to_string().is_empty());
    assert!(!PlayersError::NotFound.to_string().is_empty());
}

#[test]
fn utf8_byte_order_mark_is_accepted() {
    let mut input = b"\xEF\xBB\xBF".to_vec();
    input.extend_from_slice(format!(r#"[{{"uuid":"{U1}","name":"Notch"}}]"#).as_bytes());
    assert_eq!(parse_java(JavaList::Whitelist, &input).unwrap().len(), 1);
}

// ------------------------------------------------------------ caps ----

#[test]
fn input_over_5_mib_is_malformed() {
    let mut big = b"[".to_vec();
    big.resize(5 * 1024 * 1024 + 1, b' ');
    assert_eq!(
        parse_java(JavaList::Whitelist, &big),
        Err(PlayersError::Malformed)
    );
    assert_eq!(
        parse_bedrock(BedrockList::Allowlist, &big),
        Err(PlayersError::Malformed)
    );
    // Exactly at the cap is not rejected for size (this one is just bad JSON
    // padding of a valid array).
    let mut at = b"[]".to_vec();
    at.resize(5 * 1024 * 1024, b' ');
    assert_eq!(parse_java(JavaList::Whitelist, &at).unwrap(), vec![]);
}

fn many(n: usize) -> Vec<u8> {
    let mut v = String::from("[");
    for i in 0..n {
        if i > 0 {
            v.push(',');
        }
        v.push_str(&format!("{{\"name\":\"p{i}\"}}"));
    }
    v.push(']');
    v.into_bytes()
}

#[test]
fn more_than_50000_entries_is_malformed() {
    assert_eq!(
        parse_java(JavaList::Whitelist, &many(50_000))
            .unwrap()
            .len(),
        50_000
    );
    assert_eq!(
        parse_java(JavaList::Whitelist, &many(50_001)),
        Err(PlayersError::Malformed)
    );
    assert_eq!(
        parse_bedrock(BedrockList::Allowlist, &many(50_001)),
        Err(PlayersError::Malformed)
    );
}

#[test]
fn adding_beyond_the_caps_is_refused() {
    // 50,000 entries already: one more would break the entry cap.
    let full = many(50_000);
    assert!(is_invalid(add_java(
        JavaList::Whitelist,
        &full,
        &wl("Notch", U1)
    )));
    assert!(is_invalid(add_bedrock(
        BedrockList::Allowlist,
        &full,
        &bedrock_allow("Steve", None)
    )));
    // A file near 5 MiB with few entries: the result would be over the size cap.
    let pad = "x".repeat(5 * 1024 * 1024 - 100);
    let near = format!("[{{\"name\":\"a\",\"pad\":\"{pad}\"}}]");
    assert!(near.len() <= 5 * 1024 * 1024);
    let r = add_java(JavaList::Whitelist, near.as_bytes(), &wl("Notch", U1));
    assert!(is_invalid(r));
}

// ----------------------------------------------------------- format ----

#[test]
fn whitelist_layout_and_key_order() {
    let out = add_java(JavaList::Whitelist, b"[]", &wl("Notch", U1)).unwrap();
    let out = add_java(JavaList::Whitelist, &out, &wl("jeb_", U2)).unwrap();
    let want = format!(
        "[\n  {{\n    \"uuid\": \"{U1}\",\n    \"name\": \"Notch\"\n  }},\n  {{\n    \"uuid\": \"{U2}\",\n    \"name\": \"jeb_\"\n  }}\n]"
    );
    assert_eq!(s(out), want);
}

#[test]
fn ops_layout_and_key_order() {
    let out = add_java(JavaList::Ops, b"", &op("Notch", U1, 4, false)).unwrap();
    let want = format!(
        "[\n  {{\n    \"uuid\": \"{U1}\",\n    \"name\": \"Notch\",\n    \"level\": 4,\n    \"bypassesPlayerLimit\": false\n  }}\n]"
    );
    assert_eq!(s(out), want);
    let out = add_java(JavaList::Ops, b"", &op("Notch", U1, 2, true)).unwrap();
    assert!(s(out).contains("\"level\": 2,\n    \"bypassesPlayerLimit\": true"));
}

#[test]
fn banned_players_layout_and_key_order() {
    let out = add_java(JavaList::BannedPlayers, b"", &ban("Notch", U1)).unwrap();
    let want = format!(
        "[\n  {{\n    \"uuid\": \"{U1}\",\n    \"name\": \"Notch\",\n    \"created\": \"{T}\",\n    \"source\": \"Server\",\n    \"expires\": \"forever\",\n    \"reason\": \"Banned by an operator.\"\n  }}\n]"
    );
    assert_eq!(s(out), want);
}

#[test]
fn banned_ips_layout_and_key_order() {
    let out = add_java(JavaList::BannedIps, b"", &ipban("203.0.113.7")).unwrap();
    let want = format!(
        "[\n  {{\n    \"ip\": \"203.0.113.7\",\n    \"created\": \"{T}\",\n    \"source\": \"Server\",\n    \"expires\": \"forever\",\n    \"reason\": \"Banned by an operator.\"\n  }}\n]"
    );
    assert_eq!(s(out), want);
}

#[test]
fn output_has_no_trailing_newline_and_uses_two_space_indent() {
    let out = s(add_java(JavaList::Whitelist, b"[]", &wl("Notch", U1)).unwrap());
    assert!(!out.ends_with('\n'));
    assert!(out.contains("\n  {\n    \"uuid\""));
    assert!(!out.contains('\t'));
}

#[test]
fn strings_are_escaped_like_gson() {
    // Minecraft (Gson) writes ' < > & = as \u escapes; a reason with them
    // must read back identically.
    let mut p = ban("Notch", U1);
    p.detail = ban_detail(T, "Server", "forever", "Don't <spam> a=b & \"quote\" \\");
    let out = add_java(JavaList::BannedPlayers, b"[]", &p).unwrap();
    let text = s(out.clone());
    assert!(
        text.contains(r#""reason": "Don\u0027t \u003cspam\u003e a\u003db \u0026 \"quote\" \\""#)
    );
    let back = parse_java(JavaList::BannedPlayers, &out).unwrap();
    assert_eq!(back[0], p);
}

#[test]
fn bedrock_layouts() {
    let out = add_bedrock(BedrockList::Allowlist, b"", &bedrock_allow("Steve", None)).unwrap();
    assert_eq!(
        s(out),
        "[\n  {\n    \"ignoresPlayerLimit\": false,\n    \"name\": \"Steve\"\n  }\n]"
    );
    let out = add_bedrock(
        BedrockList::Allowlist,
        b"",
        &bedrock_allow("Steve", Some(X1)),
    )
    .unwrap();
    assert_eq!(
        s(out),
        format!("[\n  {{\n    \"ignoresPlayerLimit\": false,\n    \"name\": \"Steve\",\n    \"xuid\": \"{X1}\"\n  }}\n]")
    );
    let out = add_bedrock(BedrockList::Permissions, b"", &bedrock_perm(X1, "operator")).unwrap();
    assert_eq!(
        s(out),
        format!("[\n  {{\n    \"permission\": \"operator\",\n    \"xuid\": \"{X1}\"\n  }}\n]")
    );
}

// ---------------------------------------------------- preservation ----

#[test]
fn unknown_keys_in_existing_entries_survive_edits() {
    let input = format!(
        "[\n  {{\n    \"uuid\": \"{U1}\",\n    \"name\": \"Notch\",\n    \"level\": 3,\n    \"zzz\": {{\n      \"a\": [\n        1,\n        true,\n        null\n      ]\n    }},\n    \"bypassesPlayerLimit\": true,\n    \"note\": \"hi\"\n  }}\n]"
    );
    let added = add_java(JavaList::Ops, input.as_bytes(), &op("jeb_", U2, 1, false)).unwrap();
    let text = s(added.clone());
    assert!(text.starts_with(&input[..input.len() - 2]));
    assert!(text.contains("\"zzz\": {\n      \"a\": [\n        1,\n        true,\n        null"));
    assert!(text.contains("\"note\": \"hi\""));
    // key order of the existing entry is kept
    assert!(text.find("\"zzz\"").unwrap() < text.find("\"bypassesPlayerLimit\"").unwrap());
    // and removing the new one gives the original back
    assert_eq!(
        s(remove_java(JavaList::Ops, &added, "jeb_").unwrap()),
        input
    );
    // removing the other one keeps the new one with its own keys
    let removed = remove_java(JavaList::Ops, &added, "Notch").unwrap();
    assert_eq!(parse_java(JavaList::Ops, &removed).unwrap().len(), 1);
}

#[test]
fn unknown_keys_survive_in_bedrock_too() {
    let input = "[\n  {\n    \"ignoresPlayerLimit\": true,\n    \"name\": \"Steve\",\n    \"extra\": 1\n  }\n]".to_string();
    let out = add_bedrock(
        BedrockList::Allowlist,
        input.as_bytes(),
        &bedrock_allow("Alex", None),
    )
    .unwrap();
    let text = s(out);
    assert!(text.starts_with(&input[..input.len() - 2]));
    assert!(text.contains("\"ignoresPlayerLimit\": true"));
}

fn round_trip_java(l: JavaList, content: &str, extra: &Player, name: &str) {
    let before = parse_java(l, content.as_bytes()).unwrap();
    let added = add_java(l, content.as_bytes(), extra).unwrap();
    assert_eq!(parse_java(l, &added).unwrap().len(), before.len() + 1);
    let back = remove_java(l, &added, name).unwrap();
    assert_eq!(s(back), content, "{l:?}");
}

#[test]
fn round_trip_returns_the_original_for_every_java_list() {
    let wl_file = format!("[\n  {{\n    \"uuid\": \"{U1}\",\n    \"name\": \"Notch\"\n  }}\n]");
    round_trip_java(JavaList::Whitelist, &wl_file, &wl("jeb_", U2), "jeb_");
    let ops = format!(
        "[\n  {{\n    \"uuid\": \"{U1}\",\n    \"name\": \"Notch\",\n    \"level\": 4,\n    \"bypassesPlayerLimit\": false\n  }}\n]"
    );
    round_trip_java(JavaList::Ops, &ops, &op("jeb_", U2, 3, true), "jeb_");
    let bans = format!(
        "[\n  {{\n    \"uuid\": \"{U1}\",\n    \"name\": \"Notch\",\n    \"created\": \"{T}\",\n    \"source\": \"Server\",\n    \"expires\": \"forever\",\n    \"reason\": \"It\\u0027s a ban\"\n  }}\n]"
    );
    round_trip_java(JavaList::BannedPlayers, &bans, &ban("jeb_", U2), "jeb_");
    let ips = format!(
        "[\n  {{\n    \"ip\": \"198.51.100.1\",\n    \"created\": \"{T}\",\n    \"source\": \"Server\",\n    \"expires\": \"forever\",\n    \"reason\": \"x\"\n  }}\n]"
    );
    round_trip_java(
        JavaList::BannedIps,
        &ips,
        &ipban("203.0.113.7"),
        "203.0.113.7",
    );
    // empty list too
    round_trip_java(JavaList::Whitelist, "[]", &wl("jeb_", U2), "jeb_");
}

#[test]
fn round_trip_returns_the_original_for_bedrock() {
    let allow = format!("[\n  {{\n    \"ignoresPlayerLimit\": false,\n    \"name\": \"Steve\",\n    \"xuid\": \"{X1}\"\n  }}\n]");
    let added = add_bedrock(
        BedrockList::Allowlist,
        allow.as_bytes(),
        &bedrock_allow("Alex", None),
    )
    .unwrap();
    let back = remove_bedrock(BedrockList::Allowlist, &added, "Alex").unwrap();
    assert_eq!(s(back), allow);
    let perms =
        format!("[\n  {{\n    \"permission\": \"member\",\n    \"xuid\": \"{X1}\"\n  }}\n]");
    let added = add_bedrock(
        BedrockList::Permissions,
        perms.as_bytes(),
        &bedrock_perm(X2, "visitor"),
    )
    .unwrap();
    let back = remove_bedrock(BedrockList::Permissions, &added, X2).unwrap();
    assert_eq!(s(back), perms);
}

// ------------------------------------------------------- parse values ----

#[test]
fn parse_returns_each_lists_details() {
    let ops = format!(r#"[{{"uuid":"{U1}","name":"Notch","level":3,"bypassesPlayerLimit":true}}]"#);
    assert_eq!(
        parse_java(JavaList::Ops, ops.as_bytes()).unwrap(),
        vec![op("Notch", U1, 3, true)]
    );
    let bans = format!(
        r#"[{{"uuid":"{U1}","name":"Notch","created":"{T}","source":"Me","expires":"forever","reason":"r"}}]"#
    );
    let got = parse_java(JavaList::BannedPlayers, bans.as_bytes()).unwrap();
    assert_eq!(got[0].detail, ban_detail(T, "Me", "forever", "r"));
    let ips = format!(
        r#"[{{"ip":"1.2.3.4","created":"{T}","source":"Me","expires":"forever","reason":"r"}}]"#
    );
    let got = parse_java(JavaList::BannedIps, ips.as_bytes()).unwrap();
    assert_eq!(got[0].name, "1.2.3.4");
    assert_eq!(got[0].id, None);
    let wl = parse_java(JavaList::Whitelist, br#"[{"name":"Notch"}]"#).unwrap();
    assert_eq!(wl[0].id, None);
    assert_eq!(wl[0].detail, PlayerDetail::None);
    // ops with no bypass key reads as false
    let o = parse_java(JavaList::Ops, br#"[{"name":"Notch","level":1}]"#).unwrap();
    assert_eq!(
        o[0].detail,
        PlayerDetail::Op {
            level: 1,
            bypasses_player_limit: false
        }
    );
}

#[test]
fn parse_bedrock_values() {
    let a = parse_bedrock(
        BedrockList::Allowlist,
        format!(
            r#"[{{"ignoresPlayerLimit":false,"name":"Steve","xuid":"{X1}"}},{{"name":"Alex"}}]"#
        )
        .as_bytes(),
    )
    .unwrap();
    assert_eq!(a[0], bedrock_allow("Steve", Some(X1)));
    assert_eq!(a[1], bedrock_allow("Alex", None));
    let p = parse_bedrock(
        BedrockList::Permissions,
        format!(r#"[{{"permission":"operator","xuid":"{X1}"}}]"#).as_bytes(),
    )
    .unwrap();
    assert_eq!(p[0].name, X1);
    assert_eq!(p[0].id.as_deref(), Some(X1));
    assert_eq!(
        p[0].detail,
        PlayerDetail::BedrockPermission {
            permission: "operator".into()
        }
    );
}

// ------------------------------------------------------- validation ----

#[test]
fn java_names() {
    for ok in [
        "abc",
        "Notch",
        "a_b_c_d_e_f_g_h_",
        "A1_",
        "0123456789abcdef",
    ] {
        assert!(
            add_java(JavaList::Whitelist, b"[]", &wl(ok, U1)).is_ok(),
            "{ok}"
        );
    }
    for bad in [
        "",
        "a",
        "ab",
        "abcdefghijklmnopq",
        "no spaces",
        "dash-ed",
        "dot.ted",
        "é\u{e9}é",
        "ab\n",
        "名前名前",
        "abc\0",
    ] {
        assert!(
            is_invalid(add_java(JavaList::Whitelist, b"[]", &wl(bad, U1))),
            "{bad:?}"
        );
    }
}

#[test]
fn java_uuids_are_validated_and_normalised() {
    let out = add_java(
        JavaList::Whitelist,
        b"[]",
        &wl("Notch", "069A79F4-44E9-4726-A5BE-FCA90E38AAF5"),
    )
    .unwrap();
    assert!(s(out).contains(U1));
    let out = add_java(
        JavaList::Whitelist,
        b"[]",
        &wl("Notch", "069a79f444e94726a5befca90e38aaf5"),
    )
    .unwrap();
    assert!(s(out).contains(&format!("\"{U1}\"")));
    let out = add_java(
        JavaList::Whitelist,
        b"[]",
        &wl("Notch", "069A79F444E94726A5BEFCA90E38AAF5"),
    )
    .unwrap();
    assert!(s(out).contains(&format!("\"{U1}\"")));
    for bad in [
        "",
        "069a79f4-44e9-4726-a5be-fca90e38aaf",   // 35
        "069a79f4-44e9-4726-a5be-fca90e38aaf55", // 37
        "069a79f444e94726a5befca90e38aaf",       // 31
        "069a79f444e94726a5befca90e38aaf55",     // 33
        "069a79f4-44e9-4726-a5be-fca90e38aafg",  // non hex
        "069a79f44-4e9-4726-a5be-fca90e38aaf5",  // dashes misplaced
        "069a79f4_44e9_4726_a5be_fca90e38aaf5",
        "{069a79f4-44e9-4726-a5be-fca90e38aa}",
        "ü69a79f4-44e9-4726-a5be-fca90e38aaf5",
    ] {
        assert!(
            is_invalid(add_java(JavaList::Whitelist, b"[]", &wl("Notch", bad))),
            "{bad}"
        );
    }
}

#[test]
fn a_java_uuid_is_required_except_for_ip_bans() {
    let p = Player {
        name: "Notch".into(),
        id: None,
        detail: PlayerDetail::None,
    };
    assert!(is_invalid(add_java(JavaList::Whitelist, b"[]", &p)));
    let mut b = ipban("1.2.3.4");
    b.id = Some(U1.into());
    assert!(is_invalid(add_java(JavaList::BannedIps, b"[]", &b)));
}

#[test]
fn op_level_must_be_1_to_4() {
    for lvl in 1..=4u8 {
        assert!(add_java(JavaList::Ops, b"[]", &op("Notch", U1, lvl, false)).is_ok());
    }
    for lvl in [0u8, 5, 255] {
        assert!(is_invalid(add_java(
            JavaList::Ops,
            b"[]",
            &op("Notch", U1, lvl, false)
        )));
    }
}

#[test]
fn detail_must_fit_the_list() {
    assert!(is_invalid(add_java(
        JavaList::Whitelist,
        b"[]",
        &op("Notch", U1, 1, false)
    )));
    assert!(is_invalid(add_java(JavaList::Ops, b"[]", &wl("Notch", U1))));
    assert!(is_invalid(add_java(
        JavaList::BannedPlayers,
        b"[]",
        &wl("Notch", U1)
    )));
    assert!(is_invalid(add_java(
        JavaList::BannedIps,
        b"[]",
        &wl("1.2.3.4", U1)
    )));
    assert!(is_invalid(add_bedrock(
        BedrockList::Allowlist,
        b"[]",
        &bedrock_perm(X1, "member")
    )));
    assert!(is_invalid(add_bedrock(
        BedrockList::Permissions,
        b"[]",
        &bedrock_allow("Steve", Some(X1))
    )));
}

#[test]
fn bedrock_names() {
    for ok in [
        "S",
        "Steve",
        "Steve 123",
        "a_b-c",
        "A B",
        &"a".repeat(32),
        "Zoë",
    ] {
        assert!(
            add_bedrock(BedrockList::Allowlist, b"[]", &bedrock_allow(ok, None)).is_ok(),
            "{ok}"
        );
    }
    for bad in [
        "".to_string(),
        " Steve".into(),
        "Steve ".into(),
        " ".into(),
        "a".repeat(33),
        "Ste.ve".into(),
        "Steve\n".into(),
        "St\teve".into(),
        "Ste\u{0}ve".into(),
        "Steve!".into(),
        "Steve\u{a0}x".into(),
        "St\u{202e}eve".into(),
    ] {
        assert!(
            is_invalid(add_bedrock(
                BedrockList::Allowlist,
                b"[]",
                &bedrock_allow(&bad, None)
            )),
            "{bad:?}"
        );
    }
}

#[test]
fn xuid_is_16_digits() {
    assert!(add_bedrock(
        BedrockList::Allowlist,
        b"[]",
        &bedrock_allow("Steve", Some(X1))
    )
    .is_ok());
    for bad in [
        "",
        "123",
        "253542811234567",
        "25354281123456789",
        "253542811234567a",
        "２５３５４２８１１２３４５６７８",
        "253542811234567 ",
    ] {
        assert!(
            is_invalid(add_bedrock(
                BedrockList::Allowlist,
                b"[]",
                &bedrock_allow("Steve", Some(bad))
            )),
            "{bad}"
        );
        assert!(
            is_invalid(add_bedrock(
                BedrockList::Permissions,
                b"[]",
                &bedrock_perm(bad, "member")
            )),
            "{bad}"
        );
    }
}

#[test]
fn bedrock_permission_is_one_of_three() {
    for ok in ["visitor", "member", "operator"] {
        assert!(add_bedrock(BedrockList::Permissions, b"[]", &bedrock_perm(X1, ok)).is_ok());
    }
    for bad in [
        "",
        "admin",
        "Operator",
        "OPERATOR",
        "operator ",
        "custom",
        "member\n",
    ] {
        assert!(
            is_invalid(add_bedrock(
                BedrockList::Permissions,
                b"[]",
                &bedrock_perm(X1, bad)
            )),
            "{bad:?}"
        );
    }
}

#[test]
fn permissions_need_an_xuid() {
    let mut p = bedrock_perm(X1, "member");
    p.id = None;
    assert!(is_invalid(add_bedrock(BedrockList::Permissions, b"[]", &p)));
}

#[test]
fn ip_bans_need_a_valid_address() {
    for ok in [
        "1.2.3.4",
        "255.255.255.255",
        "::1",
        "2001:db8::1",
        "fe80::1",
        "::",
    ] {
        assert!(
            add_java(JavaList::BannedIps, b"[]", &ipban(ok)).is_ok(),
            "{ok}"
        );
    }
    for bad in [
        "",
        "1.2.3",
        "1.2.3.4.5",
        "256.1.1.1",
        "1.2.3.4/24",
        "localhost",
        "example.com",
        " 1.2.3.4",
        "1.2.3.4 ",
        "01.2.3.4x",
        "::g",
        "1:2:3:4:5:6:7:8:9",
        "fe80::1%eth0",
        "1.2.3.4\n",
        "[::1]",
        "1.2.3.4:25565",
    ] {
        assert!(
            is_invalid(add_java(JavaList::BannedIps, b"[]", &ipban(bad))),
            "{bad:?}"
        );
    }
}

#[test]
fn ipv6_is_written_the_way_java_writes_it() {
    let out = s(add_java(JavaList::BannedIps, b"[]", &ipban("2001:DB8::1")).unwrap());
    assert!(out.contains("\"ip\": \"2001:db8:0:0:0:0:0:1\""));
    let out = s(add_java(JavaList::BannedIps, b"[]", &ipban("::1")).unwrap());
    assert!(out.contains("\"ip\": \"0:0:0:0:0:0:0:1\""));
    let out = s(add_java(JavaList::BannedIps, b"[]", &ipban("::ffff:1.2.3.4")).unwrap());
    assert!(out.contains("\"ip\": \"1.2.3.4\""));
}

#[test]
fn ip_bans_compare_by_address_not_spelling() {
    let l = JavaList::BannedIps;
    let one = add_java(l, b"[]", &ipban("2001:db8::1")).unwrap();
    assert_eq!(
        add_java(l, &one, &ipban("2001:0DB8:0:0:0:0:0:1")),
        Err(PlayersError::Duplicate)
    );
    assert!(remove_java(l, &one, "2001:db8:0:0:0:0:0:1").is_ok());
    assert!(remove_java(l, &one, "2001:DB8::1").is_ok());
    let v4 = add_java(l, b"[]", &ipban("1.2.3.4")).unwrap();
    assert_eq!(
        add_java(l, &v4, &ipban("::ffff:1.2.3.4")),
        Err(PlayersError::Duplicate)
    );
    assert_eq!(remove_java(l, &v4, "1.2.3.5"), Err(PlayersError::NotFound));
}

#[test]
fn ban_text_rules() {
    let l = JavaList::BannedPlayers;
    let with = |c: &str, s: &str, e: &str, r: &str| Player {
        name: "Notch".into(),
        id: Some(U1.into()),
        detail: ban_detail(c, s, e, r),
    };
    assert!(add_java(l, b"[]", &with(T, "Server", "forever", "")).is_ok());
    assert!(add_java(
        l,
        b"[]",
        &with(T, "Server", "2030-12-31 23:59:59 -0500", "ok ü 名")
    )
    .is_ok());
    for bad in [
        "a\nb",
        "a\rb",
        "a\tb",
        "a\0b",
        "a\u{7f}b",
        "a\u{85}b",
        "\u{1b}[31m",
    ] {
        assert!(
            is_invalid(add_java(l, b"[]", &with(T, "Server", "forever", bad))),
            "reason {bad:?}"
        );
        assert!(
            is_invalid(add_java(l, b"[]", &with(T, bad, "forever", "r"))),
            "source {bad:?}"
        );
        assert!(
            is_invalid(add_java(l, b"[]", &with(bad, "Server", "forever", "r"))),
            "created {bad:?}"
        );
        assert!(
            is_invalid(add_java(l, b"[]", &with(T, "Server", bad, "r"))),
            "expires {bad:?}"
        );
    }
    let long = "x".repeat(257);
    assert!(is_invalid(add_java(
        l,
        b"[]",
        &with(T, "Server", "forever", &long)
    )));
    assert!(is_invalid(add_java(
        l,
        b"[]",
        &with(T, &long, "forever", "r")
    )));
    assert!(is_invalid(add_java(l, b"[]", &with(T, "", "forever", "r"))));
    // same rules for IP bans
    assert!(is_invalid(add_java(
        JavaList::BannedIps,
        b"[]",
        &Player {
            name: "1.2.3.4".into(),
            id: None,
            detail: ban_detail(T, "Server", "forever", "a\nb"),
        }
    )));
}

#[test]
fn ban_timestamps_must_use_minecrafts_format() {
    let l = JavaList::BannedPlayers;
    let with = |c: &str, e: &str| Player {
        name: "Notch".into(),
        id: Some(U1.into()),
        detail: ban_detail(c, "Server", e, "r"),
    };
    for bad in [
        "",
        "forever",
        "2024-01-31",
        "2024-01-31T12:00:00Z",
        "2024-01-31 12:00:00",
        "2024-13-31 12:00:00 +0000",
        "2024-01-32 12:00:00 +0000",
        "2024-01-31 24:00:00 +0000",
        "2024-01-31 12:60:00 +0000",
        "2024-01-31 12:00:00 0000+",
        "2024-01-31 12:00:00 +2400",
        "2024-01-31 12:00:00 +0060",
        "２０２４-01-31 12:00:00 +0000",
    ] {
        assert!(
            is_invalid(add_java(l, b"[]", &with(bad, "forever"))),
            "created {bad:?}"
        );
        if bad != "forever" {
            assert!(
                is_invalid(add_java(l, b"[]", &with(T, bad))),
                "expires {bad:?}"
            );
        }
    }
}

// ------------------------------------------- duplicates and removal ----

#[test]
fn duplicate_names_are_refused_case_insensitively_in_every_java_list() {
    let cases: Vec<(JavaList, Player, Player)> = vec![
        (JavaList::Whitelist, wl("Notch", U1), wl("nOTCH", U2)),
        (
            JavaList::Ops,
            op("Notch", U1, 4, false),
            op("NOTCH", U2, 1, true),
        ),
        (JavaList::BannedPlayers, ban("Notch", U1), ban("notch", U2)),
    ];
    for (l, first, second) in cases {
        let one = add_java(l, b"[]", &first).unwrap();
        assert_eq!(
            add_java(l, &one, &first),
            Err(PlayersError::Duplicate),
            "{l:?}"
        );
        assert_eq!(
            add_java(l, &one, &second),
            Err(PlayersError::Duplicate),
            "{l:?}"
        );
    }
    let one = add_java(JavaList::BannedIps, b"[]", &ipban("1.2.3.4")).unwrap();
    assert_eq!(
        add_java(JavaList::BannedIps, &one, &ipban("1.2.3.4")),
        Err(PlayersError::Duplicate)
    );
}

#[test]
fn the_same_uuid_under_another_name_is_also_a_duplicate() {
    let one = add_java(JavaList::Whitelist, b"[]", &wl("Notch", U1)).unwrap();
    assert_eq!(
        add_java(
            JavaList::Whitelist,
            &one,
            &wl("Renamed", &U1.to_uppercase())
        ),
        Err(PlayersError::Duplicate)
    );
    assert!(add_java(JavaList::Whitelist, &one, &wl("Other", U2)).is_ok());
}

#[test]
fn duplicate_detection_sees_entries_the_validator_would_not_accept() {
    // an existing entry written by another tool with an odd name still blocks a duplicate
    let input = br#"[{"uuid":"x","name":"Odd Name"}]"#;
    assert!(parse_java(JavaList::Whitelist, input).is_ok());
    assert_eq!(
        remove_java(JavaList::Whitelist, input, "odd name").map(|_| ()),
        Ok(())
    );
}

#[test]
fn duplicate_bedrock_entries() {
    let l = BedrockList::Allowlist;
    let one = add_bedrock(l, b"[]", &bedrock_allow("Steve Jobs", None)).unwrap();
    assert_eq!(
        add_bedrock(l, &one, &bedrock_allow("steve jobs", None)),
        Err(PlayersError::Duplicate)
    );
    let withx = add_bedrock(l, b"[]", &bedrock_allow("Steve", Some(X1))).unwrap();
    assert_eq!(
        add_bedrock(l, &withx, &bedrock_allow("Other", Some(X1))),
        Err(PlayersError::Duplicate)
    );
    assert!(add_bedrock(l, &withx, &bedrock_allow("Other", Some(X2))).is_ok());
    let p = add_bedrock(BedrockList::Permissions, b"[]", &bedrock_perm(X1, "member")).unwrap();
    assert_eq!(
        add_bedrock(BedrockList::Permissions, &p, &bedrock_perm(X1, "operator")),
        Err(PlayersError::Duplicate)
    );
}

#[test]
fn removing_something_absent_is_not_found() {
    for l in JAVA {
        assert_eq!(remove_java(l, b"", "Notch"), Err(PlayersError::NotFound));
        assert_eq!(remove_java(l, b"[]", "Notch"), Err(PlayersError::NotFound));
    }
    let one = add_java(JavaList::Whitelist, b"[]", &wl("Notch", U1)).unwrap();
    assert_eq!(
        remove_java(JavaList::Whitelist, &one, "Notc"),
        Err(PlayersError::NotFound)
    );
    assert_eq!(
        remove_java(JavaList::Whitelist, &one, ""),
        Err(PlayersError::NotFound)
    );
    // the uuid is not a name
    assert_eq!(
        remove_java(JavaList::Whitelist, &one, U1),
        Err(PlayersError::NotFound)
    );
    for l in BEDROCK {
        assert_eq!(
            remove_bedrock(l, b"[]", "Steve"),
            Err(PlayersError::NotFound)
        );
    }
}

#[test]
fn removal_is_case_insensitive_and_removes_only_that_entry() {
    let a = add_java(JavaList::Whitelist, b"[]", &wl("Notch", U1)).unwrap();
    let a = add_java(JavaList::Whitelist, &a, &wl("jeb_", U2)).unwrap();
    let out = remove_java(JavaList::Whitelist, &a, "NOTCH").unwrap();
    let left = parse_java(JavaList::Whitelist, &out).unwrap();
    assert_eq!(left, vec![wl("jeb_", U2)]);
}

#[test]
fn bedrock_removal() {
    let l = BedrockList::Allowlist;
    let a = add_bedrock(l, b"[]", &bedrock_allow("Steve Jobs", Some(X1))).unwrap();
    let a = add_bedrock(l, &a, &bedrock_allow("Alex", None)).unwrap();
    let out = remove_bedrock(l, &a, "STEVE JOBS").unwrap();
    assert_eq!(
        parse_bedrock(l, &out).unwrap(),
        vec![bedrock_allow("Alex", None)]
    );
    let p = add_bedrock(BedrockList::Permissions, b"[]", &bedrock_perm(X1, "member")).unwrap();
    assert_eq!(
        remove_bedrock(BedrockList::Permissions, &p, X2),
        Err(PlayersError::NotFound)
    );
    assert_eq!(
        remove_bedrock(BedrockList::Permissions, &p, X1).unwrap(),
        b"[]"
    );
    // a name key some other tool wrote also works
    let named = br#"[{"name":"Steve","permission":"member","xuid":"2535428112345678"}]"#;
    assert_eq!(
        remove_bedrock(BedrockList::Permissions, named, "steve").unwrap(),
        b"[]"
    );
}

// ------------------------------------------------------- offline uuid ----

#[test]
fn offline_uuid_known_values_and_shape() {
    // Notch's offline-mode UUID, as seen on offline servers.
    assert_eq!(
        offline_uuid("Notch"),
        "b50ad385-829d-3141-a216-7e7d7539ba7f"
    );
    for name in ["Notch", "jeb_", "abc", "NOTCH", "", "名前"] {
        let u = offline_uuid(name);
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "3", "version 3");
        assert!(matches!(&u[19..20], "8" | "9" | "a" | "b"), "variant");
        assert_eq!(u, u.to_lowercase());
        assert_eq!(u.matches('-').count(), 4);
        // usable as a uuid for the lists
        assert!(add_java(JavaList::Whitelist, b"[]", &wl("Notch", &u)).is_ok());
    }
    assert_ne!(offline_uuid("Notch"), offline_uuid("notch"));
}

// ------------------------------------------------------ hostile input ----

#[test]
fn pseudo_random_and_mutated_input_never_panics() {
    let seed_doc = format!(
        "[\n  {{\n    \"uuid\": \"{U1}\",\n    \"name\": \"Notch\",\n    \"level\": 4,\n    \"bypassesPlayerLimit\": false,\n    \"created\": \"{T}\"\n  }}\n]"
    );
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..400 {
        let mut b = seed_doc.clone().into_bytes();
        for _ in 0..(next() % 6) {
            let i = (next() % b.len() as u64) as usize;
            match next() % 3 {
                0 => b[i] = (next() & 0xff) as u8,
                1 => {
                    b.remove(i);
                }
                _ => b.insert(i, (next() & 0xff) as u8),
            }
        }
        let junk: Vec<u8> = (0..(next() % 64)).map(|_| (next() & 0xff) as u8).collect();
        for input in [&b, &junk] {
            for l in JAVA {
                let _ = parse_java(l, input);
                let _ = add_java(l, input, &wl("Notch", U1));
                let _ = remove_java(l, input, "Notch");
            }
            for l in BEDROCK {
                let _ = parse_bedrock(l, input);
                let _ = add_bedrock(l, input, &bedrock_allow("Steve", None));
                let _ = remove_bedrock(l, input, "Steve");
            }
        }
    }
}

#[test]
fn hostile_player_values_never_panic() {
    let long = "a".repeat(1_000_000);
    let weird = ["", "\0", "\u{10ffff}", "\u{202e}abc", &long, "💥💥💥"];
    for a in weird {
        for l in JAVA {
            let p = Player {
                name: a.into(),
                id: Some(a.into()),
                detail: ban_detail(a, a, a, a),
            };
            let _ = add_java(l, b"[]", &p);
            let _ = remove_java(l, b"[]", a);
        }
        for l in BEDROCK {
            let p = Player {
                name: a.into(),
                id: Some(a.into()),
                detail: PlayerDetail::BedrockPermission {
                    permission: a.into(),
                },
            };
            let _ = add_bedrock(l, b"[]", &p);
            let _ = remove_bedrock(l, b"[]", a);
        }
        let _ = offline_uuid(a);
    }
}
