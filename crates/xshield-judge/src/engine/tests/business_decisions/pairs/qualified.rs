use super::*;

const NOTE: &str = "/desk.php/area12/qa/notes";
const OTHER: &str = "/desk.php/area12/qa/guide";
const MARKED: &str =
    r#"<a href="/desk.php/area12/qa/notes" data-document-id="area12:qa:notes">Notes</a>"#;
const SIBLING: &str =
    r#"<a data-document-id="area12:qa:guide" href="/desk.php/area12/qa/guide">Guide</a>"#;

#[tokio::test]
async fn qualified_links_in_one_folder_lead_to_different_documents() {
    let mut names = Vec::new();
    for path in [NOTE, OTHER] {
        let headers = headers();
        let (site, judge) = open_at(
            "observe",
            path,
            &format!("{MARKED}{SIBLING}"),
            &DETAIL.replace(BOOK, path),
            &MARKUP.replace(BOOK, path),
        )
        .await;
        let out = judge
            .judge(
                &site,
                &RequestFacts {
                    path,
                    ..post(D, &headers, BODY)
                },
            )
            .await;
        assert_eq!(out.record.outcome, Outcome::WouldBlock);
        let audit = out.record.trace.business_ai.unwrap();
        let pair = audit.form_pair.unwrap();
        assert_eq!(pair.view_source, A);
        assert_eq!(pair.detail_source, B);
        assert_eq!(pair.source, C);
        assert_eq!(pair.selected, [0, 2]);
        assert_eq!(audit.targets[0].origin, "unknown");
        names.push(audit.targets[0].object.clone());
    }
    assert_ne!(names[0], names[1]);
}

#[tokio::test]
async fn a_compound_identifier_cannot_grant_the_parent_or_a_sibling() {
    let headers = headers();
    for (contents, path) in [
        (MARKED.to_owned(), OTHER),
        (MARKED.to_owned(), "/desk.php/area12"),
        (MARKED.to_owned(), "/other.php/area12/qa/notes"),
        (MARKED.replace(":qa:", ":other:"), NOTE),
        (
            MARKED.replace("data-document", "data-can-view=\"false\" data-document"),
            NOTE,
        ),
        (format!("<div hidden>{MARKED}</div>"), NOTE),
        (MARKED.replace("<a ", "<a data-project-id=\"2\" "), NOTE),
    ] {
        let (site, judge) = open("observe", LINK, DETAIL, MARKUP).await;
        radio::fetch(
            &judge,
            &site,
            RequestFacts {
                headers: &headers,
                ..read(D, "/books", 130)
            },
            &contents,
        )
        .await;
        let out = judge
            .judge(
                &site,
                &RequestFacts {
                    headers: &headers,
                    ..read(E, path, 140)
                },
            )
            .await;
        assert_eq!(out.record.outcome, Outcome::WouldBlock);
        assert!(
            out.record.trace.business_ai.unwrap().targets[0]
                .source
                .is_none()
        );
    }
}
