//! Rows that a user wrote are not what the origin shows by itself.
use super::*;
use crate::engine::Delivery;
use xshield_core::context::business::Shown;

fn lab() -> Lab {
    let mut lab = Lab {
        site_wide: Some(crate::business::Shared::default()),
        ..Lab::new()
    };
    lab.fetch(1, "/", "<html></html>");
    lab.fetch(2, "/patients", r#"[{"id":101}]"#);
    lab
}

fn shown(lab: &mut Lab, id: u128, number: u32) -> bool {
    let view = lab.request(id, "GET", &format!("/patients/{number}"), "", None);
    view.targets[0].detail.shown == Shown::SameKind
}

/// Whether record 901 counts as shown once the note is, and then the real one.
fn note(text: &str, page: &str, real: &str) -> (bool, bool) {
    let mut lab = lab();
    let body = serde_json::json!({ "text": text }).to_string();
    lab.request(3, "POST", "/patients/101/notes", &body, None);
    lab.fetch(4, "/patients/101", page);
    let made_up = shown(&mut lab, 5, 901);
    lab.fetch(6, "/patients", real);
    (made_up, shown(&mut lab, 7, 901))
}

#[test]
fn a_row_in_a_text_shows_nothing_and_hides_no_record() {
    let table = r#"<table><tr data-id="901"><td>901</td><td><b>x</b></td></tr></table>"#;
    let open = r#"<div data-id="901"><p>901 x"#;
    let rows = r#"{"patients":[{"id":901,"canDelete":true}]}"#;
    let script = r#"<script>var patients = [{"id":901,"name":"x"}];</script>"#;
    let field = r#"<input type="hidden" name="patientId" value="901">"#;
    // What cleans a text up may change its markup.
    let clean = "<table>\n<tr class='a' data-id='901'><td>901 </td><td>x</td></tr></table>";
    for (text, shows) in [
        (table, format!("<html>{table}</html>")),
        (table, format!("<html>{clean}</html>")),
        (open, format!("<html>{open}</p></div><p>more</p></html>")),
        (rows, rows.to_owned()),
        (script, format!("<html>{script}</html>")),
        (field, format!("<html><form>{field}</form></html>")),
    ] {
        for real in [
            r#"[{"id":901,"name":"Ann"}]"#,
            r#"<table><tr data-id="901"><td>901</td><td>Ann</td></tr></table>"#,
        ] {
            assert_eq!(note(text, &shows, real), (false, true), "{text}");
        }
    }
}

#[test]
fn a_stored_file_teaches_no_rows() {
    for (path, delivery, expected) in [
        ("/patients", Delivery::Answer, true),
        ("/patients", Delivery::File, false),
        ("/files/7/a.txt", Delivery::Answer, false),
    ] {
        let mut lab = lab();
        lab.delivery = delivery;
        lab.fetch(3, path, r#"{"patients":[{"id":901}]}"#);
        assert_eq!(shown(&mut lab, 4, 901), expected, "{path}");
        assert!(shown(&mut lab, 5, 101));
    }
}
