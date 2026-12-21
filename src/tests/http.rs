use super::*;

#[test]
fn internal_listener() {
    assert_eq!(internal_bind(None, false), "127.0.0.1:9090");
    assert_eq!(internal_bind(Some("0.0.0.0:9090"), false), "0.0.0.0:9090");
    assert_eq!(internal_bind(Some("0.0.0.0:9090"), true), "127.0.0.1:0");
}
