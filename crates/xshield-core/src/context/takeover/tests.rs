use super::*;

fn section(recipe: &str) -> String {
    format!(r#"{{"recipes":[{recipe}]}}"#)
}

/// A recipe with this request half.
fn request(half: &str) -> String {
    section(&format!(
        r#"{{"name":"r","when":{{"path":["/api/*"]}},"request":{half}}}"#
    ))
}

/// A recipe with this response half, after a request half that defines `key`.
fn response(half: &str) -> String {
    section(&format!(
        r#"{{"name":"r","when":{{"path":["/api/*"]}},
            "request":{{"let":{{"key":"header:k | base64 | rsa-pkcs1 swap"}},"data":"body | base64 | aes-ecb key"}},
            "response":{half}}}"#
    ))
}

#[track_caller]
fn rejected(text: &str, at: &str, reason: TakeoverReason) {
    let error = Takeover::from_json(text).expect_err("must be rejected");
    assert_eq!((error.at.as_str(), error.reason), (at, reason), "{error}");
}

#[track_caller]
fn accepted(text: &str) -> Takeover {
    Takeover::from_json(text).expect("a valid section")
}

#[test]
fn the_example_of_the_design_is_read_and_written_back() {
    let text = section(
        r#"{"name":"ruoyi-vue-plus",
        "when":{"path":["/prod-api/*"],"has":["header:encrypt-key"]},
        "request":{"let":{"key":"header:encrypt-key | base64 | rsa-pkcs1 swap | base64"},"data":"body | base64 | aes-ecb key"},
        "response":{"when":{"has":["header:encrypt-key"]},
            "let":{"key":"header:encrypt-key | base64 | rsa-pkcs1 page | base64"},"data":"body | base64 | aes-ecb key"}}"#,
    );
    let takeover = accepted(&text);
    let written = serde_json::to_string(&takeover).expect("json");
    assert_eq!(accepted(&written), takeover);
    assert_eq!(takeover.recipes()[0].name, "ruoyi-vue-plus");
    let request = takeover.recipes()[0]
        .request
        .as_ref()
        .expect("a request half");
    assert_eq!(request.lets[0].pipeline.swap_at(), Some(1));
    assert!(!request.lets[0].fixed);
}

#[test]
fn lets_are_put_after_what_they_use_and_marked_when_secrets_alone_make_them() {
    let takeover = accepted(&request(
        r#"{"let":{"a":"= {b} | md5","b":"= {secret:s}","c":"= {header:t}{a}"},
            "data":"body | base64 | aes-ecb c"}"#,
    ));
    let lets = &takeover.recipes()[0].request.as_ref().expect("half").lets;
    let found: Vec<(&str, bool)> = lets
        .iter()
        .map(|item| (item.name.as_str(), item.fixed))
        .collect();
    assert_eq!(found, [("b", true), ("a", true), ("c", false)]);
}

#[test]
fn templates_hold_positions_values_and_pipelines() {
    let takeover = accepted(&request(
        r#"{"data":"json:d | base64 | aes-ecb secret:k",
            "sign":{"at":"json:sign","is":"= {json:ts}|{json:p | base64 | field iv}{secret:salt} | sha256"}}"#,
    ));
    let sign = takeover.recipes()[0]
        .request
        .as_ref()
        .and_then(|h| h.sign.clone());
    let Some(Source::Template(pieces)) = sign.map(|sign| sign.is.source) else {
        panic!("a template");
    };
    assert_eq!(pieces.len(), 4, "{pieces:?}");
    assert_eq!(pieces[1], Piece::Text("|".into()));
    assert!(matches!(pieces[2], Piece::Pipeline(_)));
}

#[test]
fn the_shape_of_the_section_is_strict() {
    for (text, at, reason) in [
        ("[]", "section", TakeoverReason::Shape),
        (r#"{"recipes":null}"#, "recipes", TakeoverReason::Shape),
        (r#"{"recipes":[]}"#, "recipes", TakeoverReason::Limit),
        (r#"{"recipes":[],"x":1}"#, "section", TakeoverReason::Shape),
        (r#"{"recipes":[[]]}"#, "recipes[0]", TakeoverReason::Shape),
        (
            r#"{"recipes":[{"name":"a","name":"b"}]}"#,
            "recipes[0]",
            TakeoverReason::Shape,
        ),
    ] {
        rejected(text, at, reason);
    }
    let half = r#"{"data":"body | base64 | aes-ecb secret:k"}"#;
    let one = |extra: &str| {
        section(&format!(
            r#"{{"name":"r","when":{{"path":["/a"]}},"request":{half}{extra}}}"#
        ))
    };
    rejected(&one(r#","x":1"#), "recipes[0]", TakeoverReason::Shape);
    rejected(
        &one(r#","response":null"#),
        "recipes[0].response",
        TakeoverReason::Shape,
    );
    let twice = format!(r#"{{"name":"r","when":{{"path":["/a"]}},"request":{half}}}"#);
    rejected(
        &section(&format!("{twice},{twice}")),
        "recipes[1].name",
        TakeoverReason::Name,
    );
}

#[test]
fn required_parts_and_names() {
    for (half, at, reason) in [
        (r"{}", "recipes[0].request.data", TakeoverReason::Parts),
        (
            r#"{"data":"body | base64","fields":{"json:a":"base64"}}"#,
            "recipes[0].request.data",
            TakeoverReason::Parts,
        ),
        (
            r#"{"fields":{}}"#,
            "recipes[0].request.fields",
            TakeoverReason::Parts,
        ),
        (
            r#"{"data":"body | base64 | aes-ecb nothing"}"#,
            "recipes[0].request.data",
            TakeoverReason::Undefined,
        ),
        (
            r#"{"let":{"a":"= {b}","b":"= {a}"},"data":"body | base64 | aes-ecb a"}"#,
            "recipes[0].request.let",
            TakeoverReason::Cycle,
        ),
        (
            r#"{"let":{"body":"= {secret:s}"},"data":"body | base64 | aes-ecb body"}"#,
            "recipes[0].request.let[0]",
            TakeoverReason::Name,
        ),
        (
            r#"{"let":{"a.b":"= {secret:s}"},"data":"body | base64"}"#,
            "recipes[0].request.let[0]",
            TakeoverReason::Name,
        ),
    ] {
        rejected(&request(half), at, reason);
    }
    rejected(
        &section(r#"{"name":"r","when":{"path":["/a"]}}"#),
        "recipes[0].request",
        TakeoverReason::Parts,
    );
    rejected(
        &section(r#"{"name":"r","when":{"path":[]},"request":{"data":"body | base64"}}"#),
        "recipes[0].when.path",
        TakeoverReason::Parts,
    );
    rejected(
        &section(r#"{"name":"r","when":{"path":["x"]},"request":{"data":"body | base64"}}"#),
        "recipes[0].when.path[0]",
        TakeoverReason::Syntax,
    );
    rejected(
        &section(
            r#"{"name":"r","when":{"path":["/a"],"has":["query:*"]},"request":{"data":"body | base64"}}"#,
        ),
        "recipes[0].when.has[0]",
        TakeoverReason::Misplaced,
    );
}

#[test]
fn a_key_is_never_written_in_the_recipe() {
    for (half, at) in [
        (
            r#"{"data":"body | base64 | aes-ecb 'k123456789012345'"}"#,
            "recipes[0].request.data",
        ),
        (
            r#"{"data":"body | base64 | aes-ecb hex'00112233445566778899aabbccddeeff'"}"#,
            "recipes[0].request.data",
        ),
        (
            r#"{"data":"body | base64 | cryptojs 'pass'"}"#,
            "recipes[0].request.data",
        ),
        (
            r#"{"data":"body | base64 | rsa-pkcs1 'key'"}"#,
            "recipes[0].request.data",
        ),
        (
            r#"{"let":{"k":"= 1234567890123456"},"data":"body | base64 | aes-ecb k"}"#,
            "recipes[0].request.let.k",
        ),
        (
            r#"{"data":"body | base64","sign":{"at":"json:s","is":"= {json:d} | hmac-sha256 'x'"}}"#,
            "recipes[0].request.sign.is",
        ),
        (
            r#"{"let":{"k":"= {secret:p} | pbkdf2 'salt' 1000 32 sha256"},"data":"body | base64 | aes-ecb k"}"#,
            "recipes[0].request.let.k",
        ),
    ] {
        rejected(&request(half), at, TakeoverReason::LiteralKey);
    }
}

#[test]
fn syntax_errors_name_the_item() {
    for pipeline in [
        "cookie:a | base64",
        "body | base32",
        "body | base64 |",
        "body | part 3/3 '.'",
        "body | drop ''",
        "body | base64 | aes-ecb secret:k iv=secret:k",
        "body | base64 | aes-cbc secret:k",
        "body | base64 | aes-cbc secret:k iv=hex'00'",
        "body | base64 | des-cbc secret:k iv='0123456789abcdef'",
        "body | base64 | aes-gcm secret:k iv=prefix pad=zero",
        "body | base64 | rsa-pkcs1",
        "body | slice 9 2",
        "= {json:a",
        "= a}b{json:a}",
        "= {{json:a}}",
        "header:a b",
        "json:a..b",
        "json:items[] | base64",
    ] {
        let text = request(&format!(
            r#"{{"data":"body | base64","sign":{{"at":"json:s","is":{}}}}}"#,
            serde_json::to_string(pipeline).expect("json")
        ));
        rejected(&text, "recipes[0].request.sign.is", TakeoverReason::Syntax);
    }
}

#[test]
fn a_swapped_key_is_only_behind_encodings_in_a_request() {
    for (half, at) in [
        (
            r#"{"let":{"k":"header:k | base64 | aes-ecb secret:s | rsa-pkcs1 swap"},"data":"body | base64 | aes-ecb k"}"#,
            "recipes[0].request.let.k",
        ),
        (
            r#"{"let":{"k":"header:k | rsa-pkcs1 swap | base64 | rsa-pkcs1 swap"},"data":"body | base64 | aes-ecb k"}"#,
            "recipes[0].request.let.k",
        ),
        (
            r#"{"let":{"k":"= {header:k} | base64 | rsa-pkcs1 swap"},"data":"body | base64 | aes-ecb k"}"#,
            "recipes[0].request.let.k",
        ),
        (
            r#"{"let":{"k":"= {header:k | base64 | rsa-pkcs1 swap}"},"data":"body | base64 | aes-ecb k"}"#,
            "recipes[0].request.let.k",
        ),
        (
            r#"{"data":"body | base64 | rsa-pkcs1 page"}"#,
            "recipes[0].request.data",
        ),
        (
            r#"{"data":"body | base64 | aes-ecb request.key"}"#,
            "recipes[0].request.data",
        ),
        (
            r#"{"data":"= {json:a} | base64 | aes-ecb secret:s"}"#,
            "recipes[0].request.data",
        ),
        (r#"{"data":"header:d | base64"}"#, "recipes[0].request.data"),
        (r#"{"data":"body | to base64"}"#, "recipes[0].request.data"),
        (
            r#"{"data":"body | base64 | sha256"}"#,
            "recipes[0].request.data",
        ),
        (r#"{"data":"body | upper"}"#, "recipes[0].request.data"),
        (
            r#"{"data":"body | base64","when":{"has":["body"]}}"#,
            "recipes[0].request.when",
        ),
        (
            r#"{"fields":{"header:a":"base64"}}"#,
            "recipes[0].request.fields[0]",
        ),
        (
            r#"{"fields":{"json:a":"base64 | field v"}}"#,
            "recipes[0].request.fields[0]",
        ),
        (
            r#"{"data":"body | base64","beside":["body"]}"#,
            "recipes[0].request.beside[0]",
        ),
        (
            r#"{"data":"body | base64","beside":["query:*"]}"#,
            "recipes[0].request.beside[0]",
        ),
        (
            r#"{"data":"body | base64","beside":["json:a | base64"]}"#,
            "recipes[0].request.beside[0]",
        ),
        (
            r#"{"data":"body | base64","sign":{"at":"json:s","is":"body | base64 | rsa-pkcs1 secret:k"}}"#,
            "recipes[0].request.sign.is",
        ),
        (
            r#"{"data":"body | base64","sign":{"at":"json:s | to hex","is":"= {json:a}"}}"#,
            "recipes[0].request.sign.at",
        ),
        (
            r#"{"let":{"k":"= {header:x} | pbkdf2 secret:s 10 16 sha256"},"data":"body | base64 | aes-ecb k"}"#,
            "recipes[0].request.let.k",
        ),
    ] {
        rejected(&request(half), at, TakeoverReason::Misplaced);
    }
}

#[test]
fn a_response_half_has_its_own_limits_on_what_it_may_do() {
    for (half, at) in [
        (
            r#"{"data":"body | base64 | rsa-pkcs1 swap"}"#,
            "recipes[0].response.data",
        ),
        (r#"{"data":"query:d | base64"}"#, "recipes[0].response.data"),
        (
            r#"{"data":"body | base64","beside":["json:a"]}"#,
            "recipes[0].response.beside",
        ),
        (
            r#"{"data":"body | base64","when":{"has":["query:a"]}}"#,
            "recipes[0].response.when.has[0]",
        ),
        (
            r#"{"data":"body | base64","when":{"equals":{"body":"1"}}}"#,
            "recipes[0].response.when.equals[0]",
        ),
        (
            r#"{"data":"body | base64 | sm2 page"}"#,
            "recipes[0].response.data",
        ),
    ] {
        rejected(&response(half), at, TakeoverReason::Misplaced);
    }
    rejected(
        &response(r#"{"data":"body | base64 | aes-ecb request.nothing"}"#),
        "recipes[0].response.data",
        TakeoverReason::Undefined,
    );
    rejected(
        &section(
            r#"{"name":"r","when":{"path":["/a"]},"response":{"data":"body | base64 | aes-ecb request.key"}}"#,
        ),
        "recipes[0].response.data",
        TakeoverReason::Undefined,
    );
    accepted(&response(
        r#"{"let":{"iv":"= {request.header:x} | md5"},"data":"body | base64 | aes-cbc request.key iv=iv"}"#,
    ));
}

#[test]
fn limits_are_enforced() {
    let half = r#""request":{"data":"body | base64 | aes-ecb secret:k"}"#;
    let recipe = |n: usize| format!(r#"{{"name":"r{n}","when":{{"path":["/a"]}},{half}}}"#);
    let many = |n: usize| (0..n).map(recipe).collect::<Vec<_>>().join(",");
    accepted(&section(&many(64)));
    rejected(&section(&many(65)), "recipes", TakeoverReason::Limit);

    let steps = vec!["base64"; 17].join(" | ");
    rejected(
        &request(&format!(r#"{{"data":"body | {steps}"}}"#)),
        "recipes[0].request.data",
        TakeoverReason::Limit,
    );
    let lets = (0..17)
        .map(|n| format!(r#""k{n}":"= {{secret:s}}""#))
        .collect::<Vec<_>>()
        .join(",");
    rejected(
        &request(&format!(r#"{{"let":{{{lets}}},"data":"body | base64"}}"#)),
        "recipes[0].request.let",
        TakeoverReason::Limit,
    );
    let fields = (0..33)
        .map(|n| format!(r#""json:f{n}":"base64""#))
        .collect::<Vec<_>>()
        .join(",");
    rejected(
        &request(&format!(r#"{{"fields":{{{fields}}}}}"#)),
        "recipes[0].request.fields",
        TakeoverReason::Limit,
    );
    let beside = (0..65)
        .map(|n| format!(r#""json:f{n}""#))
        .collect::<Vec<_>>()
        .join(",");
    rejected(
        &request(&format!(
            r#"{{"data":"body | base64","beside":[{beside}]}}"#
        )),
        "recipes[0].request.beside",
        TakeoverReason::Limit,
    );
    let long = "a".repeat(1_100);
    rejected(
        &request(&format!(r#"{{"data":"json:{long} | base64"}}"#)),
        "recipes[0].request.data",
        TakeoverReason::Limit,
    );
    let name = "n".repeat(65);
    rejected(
        &section(&format!(
            r#"{{"name":"{name}","when":{{"path":["/a"]}},{half}}}"#
        )),
        "recipes[0].name",
        TakeoverReason::Name,
    );
    let derived = |rounds: u32, length: u32| {
        request(&format!(
            r#"{{"let":{{"k":"= {{secret:s}} | pbkdf2 secret:s {rounds} {length} sha256"}},"data":"body | base64 | aes-ecb k"}}"#
        ))
    };
    accepted(&derived(1_000_000, 64));
    for (rounds, length) in [(0, 16), (1_000_001, 16), (1000, 65), (1000, 0)] {
        rejected(
            &derived(rounds, length),
            "recipes[0].request.let.k",
            TakeoverReason::Limit,
        );
    }
}

#[test]
fn an_undefined_name_is_reported_at_the_item_that_uses_it() {
    for (half, at) in [
        (
            r#"{"let":{"a":"= {b} | md5"},"data":"body | base64 | aes-ecb a"}"#,
            "recipes[0].request.let.a",
        ),
        (
            r#"{"fields":{"json:a":"base64 | aes-ecb secret:k","json:b":"base64 | aes-ecb gone"}}"#,
            "recipes[0].request.fields[1]",
        ),
        (
            r#"{"data":"body | base64 | aes-ecb secret:k","sign":{"at":"json:s","is":"= {gone} | md5"}}"#,
            "recipes[0].request.sign.is",
        ),
    ] {
        rejected(&request(half), at, TakeoverReason::Undefined);
    }
}

/// Where the other pieces are would not be known, so they could not be judged.
#[test]
fn a_piece_is_taken_from_a_position_not_from_a_built_text() {
    for step in ["part 0/2 '.'", "field a"] {
        let half =
            format!(r#"{{"data":"= {{json:a}}{{json:b}} | {step} | base64 | aes-ecb secret:k"}}"#);
        rejected(
            &request(&half),
            "recipes[0].request.data",
            TakeoverReason::Misplaced,
        );
    }
}

/// A site section with one recipe that uses `secret:k` and `secret:origin`.
fn site_section(secrets: &str) -> String {
    format!(
        r#"{{"recipes":[{{"name":"r","when":{{"path":["/api/*"]}},
            "request":{{"let":{{"key":"header:k | base64 | rsa-pkcs1 secret:origin"}},"data":"body | base64 | aes-ecb key"}},
            "response":{{"data":"body | base64 | aes-ecb secret:k"}}}}]{secrets}}}"#
    )
}

#[test]
fn a_site_section_lists_the_stored_secret_of_each_name_it_uses() {
    let (first, second) = ("0".repeat(32), "f".repeat(32));
    let unlisted = SiteTakeover::from_json(&site_section("")).expect("valid");
    assert!(unlisted.secrets().is_empty());
    assert_eq!(
        unlisted
            .takeover()
            .secret_names()
            .into_iter()
            .collect::<Vec<_>>(),
        ["k", "origin"]
    );
    assert!(
        !serde_json::to_string(&unlisted)
            .expect("json")
            .contains("secrets")
    );

    let section =
        SiteTakeover::from_json(&site_section(&format!(r#","secrets":{{"k":"{first}"}}"#)))
            .expect("valid");
    let section = section
        .with_secrets(BTreeMap::from([
            ("k".to_owned(), second.clone()),
            ("origin".to_owned(), first.clone()),
        ]))
        .expect("both are used");
    assert_eq!(section.secrets()["k"], second);
    assert_eq!(section.secrets()["origin"], first);
    let written = serde_json::to_string(&section).expect("json");
    assert_eq!(
        SiteTakeover::from_json(&written).expect("read back"),
        section
    );
}

#[test]
fn a_secret_entry_that_is_not_valid_is_named_without_its_text() {
    let id = "0".repeat(32);
    let many: Vec<String> = (0..65).map(|n| format!(r#""s{n}":"{id}""#)).collect();
    for (secrets, at, reason) in [
        (
            format!(r#"{{"other":"{id}"}}"#),
            "secrets.other",
            TakeoverReason::SecretUnused,
        ),
        (
            r#"{"k":"0123"}"#.to_owned(),
            "secrets.k",
            TakeoverReason::Syntax,
        ),
        (
            format!(r#"{{"k":"{}"}}"#, "A".repeat(32)),
            "secrets.k",
            TakeoverReason::Syntax,
        ),
        (r#"{"k":7}"#.to_owned(), "secrets.k", TakeoverReason::Shape),
        (
            r#"{"a pasted key":"x"}"#.to_owned(),
            "secrets",
            TakeoverReason::Name,
        ),
        (
            format!(r#"{{"k":"{id}","k":"{id}"}}"#),
            "secrets",
            TakeoverReason::Shape,
        ),
        ("null".to_owned(), "secrets", TakeoverReason::Shape),
        ("[]".to_owned(), "secrets", TakeoverReason::Shape),
        (
            format!("{{{}}}", many.join(",")),
            "secrets",
            TakeoverReason::Limit,
        ),
    ] {
        let text = site_section(&format!(r#","secrets":{secrets}"#));
        let error = SiteTakeover::from_json(&text).expect_err("rejected");
        assert_eq!((error.at.as_str(), error.reason), (at, reason), "{secrets}");
        assert_eq!(error.field(), format!("takeover.{at}"));
        assert!(!error.to_string().contains("pasted"), "{error}");
    }
    let error = SiteTakeover::from_json("[]").expect_err("rejected");
    assert_eq!(error.field(), "takeover");
    assert_eq!(error.reason.code(), "shape");
}

/// A recipe that unwraps with the gateway's key, and answers with the page's.
fn swapping(extra: &str) -> String {
    format!(
        r#"{{"recipes":[{{"name":"r","when":{{"path":["/api/*"]}},
            "request":{{"let":{{"key":"header:k | base64 | rsa-pkcs1 swap"}},"data":"body | base64 | aes-ecb key"}},
            "response":{{"let":{{"key":"header:k | base64 | rsa-pkcs1 page"}},"data":"body | base64 | aes-ecb key"}}}}]{extra}}}"#
    )
}

#[test]
fn a_site_section_names_the_keys_the_gateway_swaps_and_the_pages_own() {
    let base64 = "M".repeat(128);
    let pem = format!("-----BEGIN PUBLIC KEY-----\\n{base64}\\n-----END PUBLIC KEY-----\\n");
    let sm2 = "AB".repeat(64);
    let text = swapping(&format!(
        r#","swap":[{{"in":"script:/assets/user","key":"{pem}"}},
            {{"in":"answer:/api/key","at":"data.key","key":"{sm2}"}},{{"in":"html","key":"{base64}"}}],
            "page":[{{"in":"script:/assets/user","key":"pagekey"}}]"#
    ));
    let section = SiteTakeover::from_json(&text).expect("valid");
    // The key of a page is a secret in use, and is written on one line.
    assert_eq!(
        section.secret_names().into_iter().collect::<Vec<_>>(),
        ["pagekey"]
    );
    assert_eq!(section.swap()[0].key, PublicKey::Rsa(base64.clone()));
    assert_eq!(
        section.swap()[1].key,
        PublicKey::Sm2(sm2.to_ascii_lowercase())
    );
    // The form a page keeps, with the leading `04`, is kept as the same key.
    let headed = SiteTakeover::from_json(&text.replace(&sm2, &format!("04{sm2}"))).expect("valid");
    assert_eq!(headed.swap()[1].key, section.swap()[1].key);
    assert_eq!(
        section.swap()[1].place,
        KeyPlace::Answer {
            path: "/api/key".to_owned(),
            at: Some("data.key".to_owned())
        }
    );
    assert_eq!(section.swap()[2].place, KeyPlace::Html);
    assert_eq!(section.page()[0].key, "pagekey");
    let written = serde_json::to_string(&section).expect("json");
    assert_eq!(
        SiteTakeover::from_json(&written).expect("read back"),
        section
    );
    let id = "0".repeat(32);
    let secrets = BTreeMap::from([("pagekey".to_owned(), id)]);
    section.with_secrets(secrets).expect("the page uses it");
}

#[test]
fn a_swap_or_page_entry_that_is_not_valid_is_named() {
    let key = "M".repeat(128);
    let page = r#""page":[{"in":"html","key":"p"}]"#;
    let swap = format!(r#""swap":[{{"in":"html","key":"{key}"}}]"#);
    let entry = |place: &str| format!(r#""swap":[{{{place},"key":"{key}"}}],{page}"#);
    let many = |count: usize, item: &str| vec![item; count].join(",");
    let one = format!(r#"{{"in":"html","key":"{key}"}}"#);
    for (extra, at, reason) in [
        // The recipes use both kinds of key.
        (page.to_owned(), "swap", TakeoverReason::Parts),
        (swap.clone(), "page", TakeoverReason::Parts),
        (
            entry(r#""in":"style""#),
            "swap[0].in",
            TakeoverReason::Syntax,
        ),
        (
            entry(r#""in":"script:assets""#),
            "swap[0].in",
            TakeoverReason::Syntax,
        ),
        (
            entry(r#""in":"script:/a?b""#),
            "swap[0].in",
            TakeoverReason::Syntax,
        ),
        (
            entry(r#""in":"html","at":"a""#),
            "swap[0].in",
            TakeoverReason::Syntax,
        ),
        (
            entry(r#""in":"answer:/a","at":"a..b""#),
            "swap[0].in",
            TakeoverReason::Syntax,
        ),
        (
            entry(r#""in":"html","of":1"#),
            "swap[0]",
            TakeoverReason::Shape,
        ),
        (
            format!(r#""swap":[{{"in":"html","key":"short"}}],{page}"#),
            "swap[0].key",
            TakeoverReason::Syntax,
        ),
        (
            format!(r#""swap":[{}],{page}"#, many(17, &one)),
            "swap",
            TakeoverReason::Limit,
        ),
        (
            format!(
                r#"{swap},"page":[{}]"#,
                many(5, r#"{"in":"html","key":"p"}"#)
            ),
            "page",
            TakeoverReason::Limit,
        ),
        (
            format!(r#"{swap},"page":[{{"in":"html","key":"a key"}}]"#),
            "page[0].key",
            TakeoverReason::Name,
        ),
    ] {
        let text = swapping(&format!(",{extra}"));
        let error = SiteTakeover::from_json(&text).expect_err("rejected");
        assert_eq!((error.at.as_str(), error.reason), (at, reason), "{extra}");
    }
}
