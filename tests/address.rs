use netsrs::address::{Cidr, normalize_mac};

#[test]
fn cidr_and_mac_helpers() {
    let cidr = Cidr::parse("192.168.1.5/24").unwrap();
    assert!(cidr.contains("192.168.1.200".parse().unwrap()));
    assert!(!cidr.contains("192.168.2.1".parse().unwrap()));
    assert!(Cidr::parse("192.168.1.5/33").is_err());
    assert_eq!(
        normalize_mac("AA-BB-CC-DD-EE-FF").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
}
