//! Bech32m strings with a TLV payload, the encoding of the rgb-pay addresses (ADDRb `rab` and RSP
//! `rsp`).
//!
//! A string is `<hrp>1<version><data><checksum>` (BIP-350). The version is the first character
//! after the separator, as in segwit addresses (v1 is `p`). The data is a list of records, each a
//! type byte, a length byte and that many bytes of value, in non-decreasing type order (a type
//! may repeat). Even types are mandatory, so a reader that doesn't know one must refuse the
//! string, while odd types are optional and an unknown one is skipped: this rule is applied by the
//! readers of each address, not here.

use super::*;

use bitcoin::bech32::{
    Bech32m, Fe32, Hrp,
    primitives::{
        decode::CheckedHrpstring,
        iter::{ByteIterExt, Fe32IterExt},
    },
};

const MAX_LENGTH: usize = 1023;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    pub(crate) kind: u8,
    pub(crate) value: Vec<u8>,
}

impl Record {
    pub(crate) fn new(kind: u8, value: impl Into<Vec<u8>>) -> Self {
        Self {
            kind,
            value: value.into(),
        }
    }
}

fn invalid(details: impl Into<String>) -> Error {
    Error::InvalidInvoice {
        details: details.into(),
    }
}

/// Encode `records` under `hrp` and `version` (0 to 31). Records are written sorted by type,
/// keeping the order of repeated types.
pub(crate) fn encode(hrp: &str, version: u8, records: &[Record]) -> Result<String, Error> {
    let hrp = Hrp::parse(hrp).map_err(|e| invalid(format!("hrp {hrp}: {e}")))?;
    let version = Fe32::try_from(version).map_err(|e| invalid(format!("version: {e}")))?;
    let mut sorted = records.to_vec();
    sorted.sort_by_key(|r| r.kind);
    let mut data = vec![];
    for record in sorted {
        let len = u8::try_from(record.value.len())
            .map_err(|_| invalid(format!("record {}: value over 255 bytes", record.kind)))?;
        data.push(record.kind);
        data.push(len);
        data.extend(record.value);
    }
    let encoded: String = data
        .into_iter()
        .bytes_to_fes()
        .with_checksum::<Bech32m>(&hrp)
        .with_witness_version(version)
        .chars()
        .collect();
    if encoded.len() > MAX_LENGTH {
        return Err(invalid(format!(
            "{} characters, over the {MAX_LENGTH} a bech32m checksum covers",
            encoded.len()
        )));
    }
    Ok(encoded)
}

/// Decode a string made by [`encode`] into its lowercase hrp, version and records.
///
/// Only the canonical encoding is accepted: the string must be what [`encode`] gives for the
/// decoded parts (e.g. no nonzero padding bits, records in type order).
pub(crate) fn decode(s: &str) -> Result<(String, u8, Vec<Record>), Error> {
    let mut checked =
        CheckedHrpstring::new::<Bech32m>(s).map_err(|e| invalid(format!("bech32m: {e}")))?;
    let version = checked
        .remove_witness_version()
        .ok_or_else(|| invalid("no version"))?
        .to_u8();
    let hrp = checked.hrp().to_lowercase();
    let data: Vec<u8> = checked.byte_iter().collect();
    let mut records = vec![];
    let mut rest = data.as_slice();
    while let [kind, len, tail @ ..] = rest {
        let len = *len as usize;
        if tail.len() < len {
            return Err(invalid(format!("record {kind}: truncated value")));
        }
        records.push(Record::new(*kind, &tail[..len]));
        rest = &tail[len..];
    }
    if !rest.is_empty() {
        return Err(invalid("truncated record"));
    }
    if encode(&hrp, version, &records)? != s.to_lowercase() {
        return Err(invalid("not in canonical form"));
    }
    Ok((hrp, version, records))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<Record> {
        vec![
            Record::new(0, [7u8; 32]),
            Record::new(2, b"rpc://127.0.0.1:3000/json-rpc".to_vec()),
            Record::new(2, b"rpc://proxy.example/json-rpc".to_vec()),
            Record::new(3, 300u64.to_be_bytes()),
        ]
    }

    #[test]
    fn test_round_trip() {
        let s = encode("rabrt", 1, &sample()).unwrap();
        assert!(s.starts_with("rabrt1p"), "{s}");
        assert_eq!(decode(&s).unwrap(), (s!("rabrt"), 1, sample()));
    }

    #[test]
    fn test_uppercase_is_accepted() {
        let s = encode("rab", 1, &sample()).unwrap();
        assert_eq!(decode(&s.to_uppercase()).unwrap().2, sample());
    }

    #[test]
    fn test_records_are_sorted_keeping_repeats() {
        let mut shuffled = sample();
        shuffled.reverse();
        let (_, _, records) = decode(&encode("rab", 1, &shuffled).unwrap()).unwrap();
        let kinds: Vec<u8> = records.iter().map(|r| r.kind).collect();
        assert_eq!(kinds, [0, 2, 2, 3]);
        assert_eq!(records[1].value, b"rpc://proxy.example/json-rpc");
    }

    #[test]
    fn test_empty_payload() {
        let s = encode("rsp", 1, &[]).unwrap();
        assert_eq!(decode(&s).unwrap(), (s!("rsp"), 1, vec![]));
    }

    #[test]
    fn test_corrupted_checksum_fails() {
        let mut s = encode("rab", 1, &sample()).unwrap();
        let last = if s.ends_with('q') { 'p' } else { 'q' };
        s.pop();
        s.push(last);
        assert!(decode(&s).is_err());
    }

    #[test]
    fn test_bech32_checksum_fails() {
        let data = [0u8, 1, 9];
        let hrp = Hrp::parse("rab").unwrap();
        let bech32: String = data
            .into_iter()
            .bytes_to_fes()
            .with_checksum::<bitcoin::bech32::Bech32>(&hrp)
            .with_witness_version(Fe32::P)
            .chars()
            .collect();
        assert!(decode(&bech32).is_err());
    }

    #[test]
    fn test_truncated_record_fails() {
        let hrp = Hrp::parse("rab").unwrap();
        let s: String = [0u8, 5, 1]
            .into_iter()
            .bytes_to_fes()
            .with_checksum::<Bech32m>(&hrp)
            .with_witness_version(Fe32::P)
            .chars()
            .collect();
        assert!(decode(&s).is_err());
    }

    #[test]
    fn test_unsorted_records_fail() {
        let hrp = Hrp::parse("rab").unwrap();
        let s: String = [2u8, 0, 0, 0]
            .into_iter()
            .bytes_to_fes()
            .with_checksum::<Bech32m>(&hrp)
            .with_witness_version(Fe32::P)
            .chars()
            .collect();
        assert!(decode(&s).is_err());
    }

    #[test]
    fn test_bad_inputs_to_encode_fail() {
        assert!(encode("rab", 32, &[]).is_err());
        assert!(encode("", 1, &[]).is_err());
        assert!(encode("rab", 1, &[Record::new(0, vec![0; 256])]).is_err());
        let too_long: Vec<Record> = (0..4).map(|k| Record::new(k, vec![0; 200])).collect();
        assert!(encode("rab", 1, &too_long).is_err());
    }

    #[test]
    fn test_garbage_fails() {
        for s in [
            "",
            "rab",
            "rab1",
            "1p",
            "rab1pzzzz",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        ] {
            assert!(decode(s).is_err(), "{s}");
        }
    }
}
