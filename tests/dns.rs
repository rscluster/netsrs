#[test]
fn parses_and_encodes_dns_wire() {
    let query =
        netsrs::dns::wire::build_query(0x1234, "example.com", netsrs::RecordType::A).unwrap();
    assert_eq!(&query[0..2], &[0x12, 0x34]);
    assert_eq!(&query[2..4], &[0x01, 0x00]);
    assert_eq!(&query[query.len() - 4..], &[0x00, 0x01, 0x00, 0x01]);

    let mut response = Vec::new();
    response.extend_from_slice(&0x1234u16.to_be_bytes());
    response.extend_from_slice(&0x8180u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ]);
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&60u32.to_be_bytes());
    response.extend_from_slice(&4u16.to_be_bytes());
    response.extend_from_slice(&[93, 184, 216, 34]);
    let parsed = netsrs::dns::wire::parse_response(&response).unwrap();
    assert_eq!(parsed.id, 0x1234);
    assert_eq!(parsed.records.len(), 1);
    assert_eq!(parsed.records[0].name, "example.com");
    assert_eq!(parsed.records[0].data, "93.184.216.34");
}
