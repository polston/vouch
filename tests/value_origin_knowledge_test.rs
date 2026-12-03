use vouch::guards::{load, Knowledge, Program};
use vouch::knowledge::{merge, validate_text, KNOWLEDGE_SCHEMA_VERSION};

fn program<'a>(knowledge: &'a Knowledge, name: &str) -> &'a Program {
    knowledge
        .program
        .iter()
        .find(|program| {
            program
                .match_names
                .iter()
                .any(|candidate| candidate == name)
        })
        .expect("program entry exists")
}

#[test]
fn origin_claims_parse_as_optional_tag_lists() {
    let knowledge = load(
        "[[program]]\nmatch = [\"python:module.load\"]\nproduces = [\"data\"]\nreceiver_from = [\"file_handle\"]\n",
    )
    .expect("origin claims parse");
    let entry = program(&knowledge, "python:module.load");

    assert_eq!(entry.produces, Some(vec!["data".to_string()]));
    assert_eq!(entry.receiver_from, Some(vec!["file_handle".to_string()]));
}

#[test]
fn explicit_empty_origin_lists_retract_while_absence_preserves() {
    let base = load(
        "[[program]]\nmatch = [\"python:module.load\"]\nproduces = [\"data\"]\nreceiver_from = [\"file_handle\"]\n",
    )
    .expect("base parses");

    let absent = merge(
        base.clone(),
        load("[[program]]\nmatch = [\"python:module.load\"]\n").expect("overlay parses"),
    );
    assert_eq!(
        program(&absent, "python:module.load").produces,
        Some(vec!["data".to_string()])
    );
    assert_eq!(
        program(&absent, "python:module.load").receiver_from,
        Some(vec!["file_handle".to_string()])
    );

    let retracted = merge(
        base,
        load("[[program]]\nmatch = [\"python:module.load\"]\nproduces = []\nreceiver_from = []\n")
            .expect("retraction parses"),
    );
    assert_eq!(
        program(&retracted, "python:module.load").produces,
        Some(vec![])
    );
    assert_eq!(
        program(&retracted, "python:module.load").receiver_from,
        Some(vec![])
    );
}

#[test]
fn origin_tags_use_the_shared_ascii_identifier_grammar() {
    assert!(validate_text(
        "[[program]]\nmatch = [\"python:module.load\"]\nproduces = [\"data_2\"]\nreceiver_from = [\"_handle\"]\n"
    )
    .is_ok());

    for (field, invalid) in [("produces", "9data"), ("receiver_from", "file-handle")] {
        let error = validate_text(&format!(
            "[[program]]\nmatch = [\"python:module.load\"]\n{field} = [\"{invalid}\"]\n"
        ))
        .expect_err("invalid tag is refused");
        assert!(error.contains(field), "{error}");
        assert!(error.contains("valid identifier"), "{error}");
    }
}

#[test]
fn origin_claims_remain_available_after_schema_ten() {
    assert!(KNOWLEDGE_SCHEMA_VERSION >= 18);
}

#[test]
fn value_op_immutable_result_and_value_attrs_validate_and_retract() {
    assert!(validate_text(
        "[[program]]\nmatch = [\"python:pathlib.Path\"]\nproduces = [\"path\", \"data\"]\nimmutable_result = true\nvalue_op = \"path_construct\"\nvalue_attrs = { parent = \"path_parent\" }\n"
    )
    .is_ok());

    assert!(validate_text(
        "[[program]]\nmatch = [\"python:.joinpath\"]\nreceiver_from = [\"path\"]\nproduces = [\"path\", \"data\"]\nimmutable_result = true\nvalue_op = \"path_join_method\"\nvalue_attrs = { parent = \"path_parent\" }\n"
    )
    .is_ok());

    // Non-python entries must be refused for all three fields.
    for bad in [
        "[[program]]\nmatch = [\"ls\"]\nimmutable_result = true\n",
        "[[program]]\nmatch = [\"ls\"]\nvalue_op = \"to_str\"\n",
        "[[program]]\nmatch = [\"ls\"]\nvalue_attrs = { parent = \"path_parent\" }\n",
    ] {
        let err = validate_text(bad).expect_err("non-python entry must fail");
        assert!(err.contains("python:"), "{err}");
    }

    // Unknown value_op, non-method path_join_method, invalid value_attrs key/op must be refused.
    assert!(validate_text(
        "[[program]]\nmatch = [\"python:foo\"]\nvalue_op = \"bogus\"\n"
    )
    .is_err());
    assert!(validate_text(
        "[[program]]\nmatch = [\"python:os.path.join\"]\nvalue_op = \"path_join_method\"\n"
    )
    .is_err());
    assert!(validate_text(
        "[[program]]\nmatch = [\"python:pathlib.Path\"]\nvalue_attrs = { \"9bad\" = \"path_parent\" }\n"
    )
    .is_err());
    assert!(validate_text(
        "[[program]]\nmatch = [\"python:pathlib.Path\"]\nvalue_attrs = { parent = \"unknown_op\" }\n"
    )
    .is_err());

    // Overlay absence preserves; explicit false / "none" / {} retracts.
    let base = load(
        "[[program]]\nmatch = [\"python:pathlib.Path\"]\nimmutable_result = true\nvalue_op = \"path_construct\"\nvalue_attrs = { parent = \"path_parent\" }\n",
    )
    .expect("base parses");
    let absent = merge(
        base.clone(),
        load("[[program]]\nmatch = [\"python:pathlib.Path\"]\n").expect("absent parses"),
    );
    let kept = program(&absent, "python:pathlib.Path");
    assert_eq!(kept.immutable_result, Some(true));
    assert_eq!(kept.value_op.as_deref(), Some("path_construct"));
    assert_eq!(
        kept.value_attrs.as_ref().and_then(|m| m.get("parent")).map(String::as_str),
        Some("path_parent")
    );

    let retracted = merge(
        base,
        load(
            "[[program]]\nmatch = [\"python:pathlib.Path\"]\nimmutable_result = false\nvalue_op = \"none\"\nvalue_attrs = {}\n",
        )
        .expect("retraction parses"),
    );
    let off = program(&retracted, "python:pathlib.Path");
    assert_eq!(off.immutable_result, Some(false));
    assert_eq!(off.value_op.as_deref(), Some("none"));
    assert_eq!(off.value_attrs, Some(std::collections::BTreeMap::new()));
}
