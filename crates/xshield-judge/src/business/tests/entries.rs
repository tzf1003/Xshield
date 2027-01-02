use super::*;

fn lab() -> Lab {
    let mut lab = Lab::new();
    lab.site = SiteSpec::from_json(
        r#"{
        "name":"share","hosts":["local.test"],"origin":"http://local.test",
        "session":{"cookie":"SID"},
        "entries":["GET /share/{id}","HEAD /preview/{id}","GET /v1/folder/{id}/page",
                   "GET /share/{id}/edit","POST /transfer/{id}","POST /access/open"],
        "business_ai":{"evidence_ttl_minutes":1}
    }"#,
    )
    .unwrap();
    lab
}

#[test]
fn registered_template_reference_is_an_entry_on_an_ordinary_first_navigation() {
    let mut lab = lab();
    for (i, (method, path)) in [
        ("GET", "/share/841"),
        ("GET", "/share/alpha"),
        ("HEAD", "/preview/report-82"),
        ("GET", "/v1/folder/144/page"),
    ]
    .into_iter()
    .enumerate()
    {
        let input = lab.request(1 + i as u128, method, path, "", None);
        assert_eq!(input.action, "entry", "{method} {path}");
        assert!(input.targets.is_empty());
        assert!(!input.incomplete);
    }
    // A repeated path reference in the response still cannot self-grant.
    lab.response(1, "/share/841", r#"{"id":841,"canEdit":true}"#);
    assert_eq!(lab.edit(5, 841).targets[0].origin, "absent");
}

#[test]
fn method_scope_selectors_and_additional_parameters_preserve_the_original_checks() {
    let mut lab = lab();
    for (i, (method, path, body, count)) in [
        ("HEAD", "/share/841", "", 1),
        ("POST", "/transfer/841", "", 1),
        ("GET", "/share/841/", "", 1),
        ("GET", "/Share/841", "", 1),
        ("GET", "/share/841?unexpected=1", "", 1),
        ("GET", "/share/841?limit=1", "", 1),
        ("GET", "/share/841?action=delete", "", 1),
        ("GET", "/share/841?id=99", "", 2),
        ("GET", "/share/841", r#"{"id":99}"#, 2),
        ("GET", "/share/841", r#"{"action":"approve"}"#, 1),
        ("GET", "/share/841/edit", "", 1),
    ]
    .into_iter()
    .enumerate()
    {
        let input = lab.request(i as u128 + 1, method, path, body, None);
        assert_ne!(input.action, "entry", "{method} {path}");
        assert_eq!(input.targets.len(), count, "{method} {path}");
    }
    assert_eq!(
        lab.request(20, "GET", "/share/841?action=delete", "", None)
            .action,
        "delete"
    );
    assert_eq!(
        lab.request(21, "GET", "/share/841/edit", "", None).action,
        "edit"
    );
}

#[test]
fn unbound_share_entry_distinguishes_method_overrides_and_existing_prohibitions() {
    let mut lab = lab();
    let id = rid(1);
    let mut request = RequestFacts {
        request_id: &id,
        method: "GET",
        path: "/share/841",
        query: None,
        content_type: None,
        body: b"",
        credential: None,
        client: "",
        now_ms: lab.now,
        route: None,
        request_headers: &[],
        headers: &[],
        method_overrides: &[],
        body_over_limit: false,
    };
    let values = extract_request(request.path, None, None, b"");
    let first = RequestEvidence::extract(&lab.key, &lab.site, &request, &values, None).apply(None);
    assert_eq!(first.action, "entry");
    assert!(first.targets.is_empty());
    let overrides = ["DELETE".to_owned()];
    request.method_overrides = &overrides;
    let changed =
        RequestEvidence::extract(&lab.key, &lab.site, &request, &values, None).apply(None);
    assert!(changed.incomplete);
    assert_ne!(changed.action, "entry");
    assert_eq!(changed.targets.len(), 1);
    lab.fetch(2, "/share", r#"[{"id":841,"canView":false}]"#);
    let known = lab.request(3, "GET", "/share/841", "", None);
    assert!(confirmed_denial(&known));
}

#[test]
fn declared_share_veto_applies_even_when_the_source_is_a_mixed_catalog() {
    let mut lab = lab();
    lab.fetch(
        1,
        "/catalog",
        r#"[{"id":42,"objectType":"book","canView":true},{"id":42,"objectType":"share","canView":false},{"id":43,"objectType":"book","canView":false}]"#,
    );
    let vetoed = lab.request(2, "GET", "/share/42", "", None);
    assert!(confirmed_denial(&vetoed));
    assert_eq!(vetoed.targets[0].source, Some(rid(1)));
    let first = lab.request(3, "GET", "/share/43", "", None);
    assert_eq!(first.action, "entry");
    assert!(first.targets.is_empty());
    assert!(!first.incomplete);
}

#[test]
fn unrelated_catalog_ids_do_not_claim_a_share_link_but_same_realm_vetoes_still_apply() {
    let mut lab = lab();
    lab.fetch(
        1,
        "/catalog",
        r#"[{"id":841,"canView":false},{"id":"alpha","canView":false}]"#,
    );
    for (id, path) in [(2, "/share/841"), (3, "/share/alpha")] {
        let first = lab.request(id, "GET", path, "", None);
        assert_eq!(first.action, "entry");
        assert!(first.targets.is_empty());
    }
    lab.fetch(
        4,
        "/share",
        r#"[{"id":841,"canView":false},{"id":"alpha","canView":false}]"#,
    );
    for (id, path) in [(5, "/share/841"), (6, "/share/alpha")] {
        let known = lab.request(id, "GET", path, "", None);
        assert!(confirmed_denial(&known));
    }
    lab.fetch(7, "/list", r#"[{"id":99,"canView":false}]"#);
    assert!(confirmed_denial(&lab.request(
        8,
        "GET",
        "/share/99",
        "",
        None
    )));
}

#[test]
fn registered_open_with_no_target_starts_a_session_but_keeps_object_checks() {
    let mut lab = lab();
    let entry = lab.request(1, "POST", "/access/open", "", None);
    assert_eq!(entry.action, "entry");
    assert!(!entry.incomplete);
    let detail = lab.request(2, "POST", "/access/open", r#"{"reportId":31}"#, None);
    assert_eq!(detail.action, "view");
    assert_eq!(detail.targets[0].origin, "absent");
    let selector = lab.request(3, "POST", "/access/open", r#"{"action":"edit"}"#, None);
    assert!(selector.incomplete);
    let other = lab.request(4, "POST", "/desk/open", "", None);
    assert_ne!(other.action, "entry");
}

#[test]
fn common_request_styles_name_their_operation_and_object() {
    let mut lab = Lab::new();
    lab.site = SiteSpec::from_json(
        r#"{"name":"h5","hosts":["local.test"],"origin":"http://local.test",
            "session":{"cookie":"SID"},"entries":["GET /h5/home"],
            "business_ai":{"evidence_ttl_minutes":1}}"#,
    )
    .unwrap();
    lab.fetch(1, "/api/patient", r#"[{"id":101},{"id":102}]"#);
    for (id, method, path, body, action, targets, incomplete) in [
        (2, "GET", "/h5/home", "", "list", &[][..], false),
        (3, "GET", "/h5/other", "", "list", &[], false),
        (
            4,
            "POST",
            "/api/patient/list",
            r#"{"pageNo":1,"page_size":10}"#,
            "list",
            &[],
            false,
        ),
        (
            5,
            "DELETE",
            "/api/patient/101,102",
            "",
            "delete",
            &["unknown", "unknown"],
            false,
        ),
        (
            6,
            "DELETE",
            "/api/patient/101,999",
            "",
            "delete",
            &["unknown", "absent"],
            false,
        ),
        (
            7,
            "PUT",
            "/api/patient/changeStatus",
            r#"{"id":101,"status":"1"}"#,
            "edit",
            &["unknown"],
            false,
        ),
        // Ciphertext shows neither the operation nor the object.
        (
            8,
            "POST",
            "/api/gateway",
            r#"{"data":"IXg1Knhgeng+PzY/Lj94dnp4M3k=","timestamp":1798728000}"#,
            "unknown",
            &[],
            true,
        ),
        (
            9,
            "POST",
            "/api/patient",
            r#"{"name":"new","token":"IXg1Knhgeng+PzY/Lj94dnp4M3k="}"#,
            "create",
            &[],
            false,
        ),
    ] {
        let input = lab.request(id, method, path, body, None);
        let origins: Vec<_> = input.targets.iter().map(|t| t.origin.as_str()).collect();
        assert_eq!(input.action, action, "{method} {path}");
        assert_eq!(origins, targets, "{method} {path}");
        assert_eq!(input.incomplete, incomplete, "{method} {path}");
    }
}

#[test]
fn what_a_login_address_receives_names_no_record() {
    let mut lab = Lab::new();
    lab.site = SiteSpec::from_json(
        r#"{
        "name":"login","hosts":["local.test"],"origin":"http://local.test",
        "session":{"cookie":"SID"},
        "entries":["POST /auth/login","GET /sso/callback","POST /access/open","GET /"],
        "business_ai":{"evidence_ttl_minutes":1}
    }"#,
    )
    .unwrap();
    let captcha = r#"{"username":"lin","code":"7","uuid":"0f8fad5b","deptId":103}"#;
    for (id, method, path, body, entry) in [
        (1, "POST", "/auth/login", captcha, true),
        (2, "GET", "/sso/callback?code=4f2a9c81&state=x1", "", true),
        // It still asks for another operation.
        (
            3,
            "POST",
            "/auth/login",
            r#"{"action":"delete","id":9}"#,
            false,
        ),
        // Neither registered as a login, nor registered at all.
        (4, "POST", "/access/open", captcha, false),
        (5, "POST", "/other/login", captcha, false),
        (6, "GET", "/?code=4f2a9c81", "", false),
    ] {
        let input = lab.request(id, method, path, body, None);
        assert_eq!(input.action == "entry", entry, "{path} {input:?}");
        if entry {
            assert!(input.targets.is_empty() && !input.incomplete, "{path}");
        }
    }
}

#[test]
fn a_row_is_known_by_the_number_its_list_is_named_for() {
    let mut lab = Lab::new();
    for (id, path, body) in [
        (
            1,
            "/system/role/list",
            r#"{"rows":[{"roleId":2,"menuIds":null}]}"#,
        ),
        (
            2,
            "/system/user/list",
            r#"{"rows":[{"userId":145,"deptId":103,"dept":{"deptId":103}}]}"#,
        ),
        (
            3,
            "/system/user/profile",
            r#"{"data":{"userId":7,"deptId":102,"dept":{"deptId":102}}}"#,
        ),
        // What a row refers to was shown as well, by its own kind only.
        (4, "/orders", r#"[{"orderId":31,"userId":88,"roleId":5}]"#),
    ] {
        lab.fetch(id, path, body);
    }
    for (id, path, shown) in [
        (10, "/system/role/2", true),
        (11, "/system/user/145", true),
        (12, "/system/user/7", true),
        (13, "/orders/31", true),
        (14, "/system/user/88", true),
        (15, "/system/role/5", true),
        (16, "/system/user/103", false),
        (17, "/orders/88", false),
    ] {
        let input = lab.request(id, "GET", path, "", None);
        assert_eq!(input.targets[0].origin != "absent", shown, "{path}");
    }
}

#[test]
fn a_post_to_a_known_list_creates_a_row_that_refers_to_others() {
    let mut lab = Lab::new();
    lab.fetch(1, "/system/user/list", r#"{"rows":[{"userId":145}]}"#);
    lab.fetch(2, "/system/dept/list", r#"{"data":[{"deptId":103}]}"#);
    for (id, path, body, action) in [
        (
            10,
            "/system/user",
            r#"{"deptId":103,"nickName":"x"}"#,
            "create",
        ),
        (
            11,
            "/system/user",
            r#"{"userId":145,"deptId":103}"#,
            "unknown",
        ),
        (12, "/system/user", r#"{"id":145,"deptId":103}"#, "unknown"),
        (13, "/system/resetPassword", r#"{"userId":145}"#, "unknown"),
        (14, "/system/user/145/user", r#"{"deptId":103}"#, "unknown"),
        (
            15,
            "/system/user",
            r#"{"deptId":103,"action":"lock"}"#,
            "unknown",
        ),
    ] {
        let input = lab.request(id, "POST", path, body, None);
        assert_eq!(input.action, action, "{path} {body}");
    }
}

#[test]
fn a_known_collection_or_menu_page_is_no_unseen_object() {
    let mut lab = Lab::new();
    let menu = r#"{"data":[{"path":"/system","component":"Layout","children":[
        {"path":"user","component":"system/user/index"},{"path":"log/:id","component":"x"}]}]}"#;
    let user = lab.request(1, "GET", "/system/user", "", None);
    assert_eq!(user.targets[0].origin, "absent");
    lab.fetch(2, "/getRouters", menu);
    let user = lab.request(3, "GET", "/system/user", "", None);
    assert_eq!(user.targets[0].origin, "allow");
    let role = lab.request(4, "GET", "/system/role", "", None);
    assert_eq!(role.targets[0].origin, "absent");
    lab.fetch(5, "/api/system/role/list", r#"{"rows":[{"roleId":2}]}"#);
    let list = lab.request(6, "GET", "/api/system/role/", "", None);
    assert_eq!(list.targets[0].origin, "allow");
    let body = r#"{"roleName":"x"}"#;
    let create = lab.request(7, "POST", "/api/system/role", body, None);
    assert_eq!(
        (create.action.as_str(), create.targets.len()),
        ("create", 0)
    );
    let other = lab.request(10, "POST", "/bob/system/role", body, None);
    assert_eq!(other.action, "unknown");
    let info = lab.request(11, "GET", "/api/getInfo", "", None);
    assert_eq!((info.action.as_str(), info.targets.len()), ("list", 0));
    let name = lab.request(8, "GET", "/api/system/alice", "", None);
    assert_eq!(name.targets[0].origin, "absent");
    let delete = lab.request(9, "DELETE", "/api/system/role", "", None);
    assert_eq!(delete.targets.len(), 1);
}

#[test]
fn an_application_may_live_under_a_directory_with_a_digit() {
    let mut lab = Lab::new();
    lab.site = SiteSpec::from_json(
        r#"{
        "name":"his","hosts":["local.test"],"origin":"http://local.test",
        "session":{"cookie":"SID"},"entries":["GET /his3/login","POST /his3/login"],
        "business_ai":{"evidence_ttl_minutes":1}
    }"#,
    )
    .unwrap();
    let login = lab.request(1, "POST", "/his3/login", r#"{"username":"a"}"#, None);
    assert!(login.targets.is_empty() && login.action == "entry");
    let list = lab.request(2, "GET", "/his3/patients", "", None);
    assert!(list.targets.is_empty() && list.action == "list");
    let page = r#"<a href="/his3/patients/101">a</a> <a href="/his3/patients/101/delete">x</a>
        <a href="/his3/patients/102">b</a>"#;
    lab.response(2, "/his3/patients", page);
    for (id, path, origin) in [
        (3, "/his3/patients/101", "allow"),
        (4, "/his3/patients/101/delete", "allow"),
        (5, "/his3/patients/102/delete", "unknown"),
        (6, "/his3/patients/901", "absent"),
    ] {
        let input = lab.request(id, "GET", path, "", None);
        assert_eq!(input.targets.len(), 1, "{path}");
        assert_eq!(input.targets[0].origin, origin, "{path}");
    }
    // Another directory is none that the administrator registered.
    let other = lab.request(7, "GET", "/his4/patients/101", "", None);
    assert_eq!(other.targets.len(), 2);
    // `oauth2` and `v2.1` name no record either.
    lab.site_wide = Some(crate::business::Shared::default());
    for path in [
        "/his3/oauth2/userinfo",
        "/his3/v2.1/patients",
        "/his3/i18n/zh",
    ] {
        assert!(
            lab.request(8, "GET", path, "", None).targets.is_empty(),
            "{path}"
        );
    }
}
