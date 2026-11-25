//! ADDRb v1 addresses (`rab1p…`): the invoice of a receive accepting more than one transfer.
//!
//! The address carries the same data as an RGB invoice (see [`InvoiceData`]) in the bech32m TLV
//! encoding of [`super::bech32_tlv`]. The hrp tells the kind of network (`rab` mainnet, `rabt`
//! test networks, `rabrt` regtest) and the mandatory network record tells the exact one, which
//! must agree with the hrp.
//!
//! | Type | Field | Value |
//! |---|---|---|
//! | 0 | recipient | `0` + secret seal (32 B), or `1` + witness script |
//! | 2 | transport endpoint (repeatable) | UTF-8 string |
//! | 4 | recipient public key | Ed25519 key (32 B) |
//! | 6 | expiration | Unix timestamp, big-endian u64 |
//! | 8 | network | one byte, see [`network_byte`] |
//! | 1 | contract ID | 32 B |
//! | 3 | amount (fungible, asset owner) | big-endian u64 |
//! | 5 | encryption preference | one byte, the [`Encryption`] value |
//!
//! Unknown even types make the address invalid, unknown odd types are skipped. The quota is not in
//! the address: the payer asks the proxy (`invoice.check`).

use super::*;

use rgbstd::SecretSeal;

use bech32_tlv::Record;

const VERSION: u8 = 1;

const RECIPIENT: u8 = 0;
const TRANSPORT: u8 = 2;
const PUBLIC_KEY: u8 = 4;
const EXPIRATION: u8 = 6;
const NETWORK: u8 = 8;
const CONTRACT: u8 = 1;
const AMOUNT: u8 = 3;
const ENCRYPTION: u8 = 5;

const RECIPIENT_BLIND: u8 = 0;
const RECIPIENT_WITNESS: u8 = 1;

pub(super) fn invalid(details: impl Into<String>) -> Error {
    Error::InvalidInvoice {
        details: details.into(),
    }
}

/// Whether `s` looks like an ADDRb address (it may still be invalid).
pub(crate) fn is_rab(s: &str) -> bool {
    s.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("rab"))
}

fn hrp(network: BitcoinNetwork) -> &'static str {
    match network {
        BitcoinNetwork::Mainnet => "rab",
        BitcoinNetwork::Regtest => "rabrt",
        BitcoinNetwork::Testnet
        | BitcoinNetwork::Testnet4
        | BitcoinNetwork::Signet
        | BitcoinNetwork::SignetCustom => "rabt",
    }
}

pub(super) fn network_byte(network: BitcoinNetwork) -> u8 {
    match network {
        BitcoinNetwork::Mainnet => 0,
        BitcoinNetwork::Testnet => 1,
        BitcoinNetwork::Testnet4 => 2,
        BitcoinNetwork::Signet => 3,
        BitcoinNetwork::SignetCustom => 4,
        BitcoinNetwork::Regtest => 5,
    }
}

pub(super) fn network_from_byte(byte: u8) -> Result<BitcoinNetwork, Error> {
    [
        BitcoinNetwork::Mainnet,
        BitcoinNetwork::Testnet,
        BitcoinNetwork::Testnet4,
        BitcoinNetwork::Signet,
        BitcoinNetwork::SignetCustom,
        BitcoinNetwork::Regtest,
    ]
    .into_iter()
    .find(|n| network_byte(*n) == byte)
    .ok_or_else(|| invalid(format!("unknown network {byte}")))
}

fn encryption_from_byte(byte: u8) -> Result<Encryption, Error> {
    [
        Encryption::Required,
        Encryption::Unsupported,
        Encryption::Optional,
    ]
    .into_iter()
    .find(|e| *e as u8 == byte)
    .ok_or_else(|| invalid(format!("unknown encryption {byte}")))
}

pub(super) fn array32(value: &[u8], field: &str) -> Result<[u8; 32], Error> {
    value
        .try_into()
        .map_err(|_| invalid(format!("{field}: {} bytes, expected 32", value.len())))
}

fn u64_be(value: &[u8], field: &str) -> Result<u64, Error> {
    let bytes: [u8; 8] = value
        .try_into()
        .map_err(|_| invalid(format!("{field}: {} bytes, expected 8", value.len())))?;
    Ok(u64::from_be_bytes(bytes))
}

fn recipient_record(recipient_id: &str) -> Result<Vec<u8>, Error> {
    let beneficiary =
        XChainNet::<Beneficiary>::from_str(recipient_id).map_err(|_| Error::InvalidRecipientID)?;
    match beneficiary.into_inner() {
        Beneficiary::BlindedSeal(seal) => {
            let mut value = vec![RECIPIENT_BLIND];
            value.extend(seal.to_byte_array());
            Ok(value)
        }
        Beneficiary::WitnessVout(pay_2_vout, None) => {
            let mut value = vec![RECIPIENT_WITNESS];
            value.extend(pay_2_vout.to_script().as_bytes());
            Ok(value)
        }
        Beneficiary::WitnessVout(_, Some(_)) => Err(invalid(
            "a witness recipient with an internal key is not supported",
        )),
    }
}

fn recipient_id(value: &[u8], network: BitcoinNetwork) -> Result<String, Error> {
    let beneficiary = match value {
        [RECIPIENT_BLIND, seal @ ..] => {
            Beneficiary::BlindedSeal(SecretSeal::from(array32(seal, "secret seal")?))
        }
        [RECIPIENT_WITNESS, script @ ..] => {
            let script = ScriptBuf::from_bytes(script.to_vec());
            let payload = AddressPayload::from_script(&script)
                .map_err(|e| invalid(format!("witness script: {e}")))?;
            Beneficiary::WitnessVout(Pay2Vout::new(payload), None)
        }
        _ => return Err(invalid("unknown recipient kind")),
    };
    Ok(XChainNet::with(network.into(), beneficiary).to_string())
}

/// Encode `data` as an ADDRb v1 address.
///
/// The address needs an expiration, a recipient public key and at least one transport endpoint,
/// and only carries a fungible amount (or none, for any amount).
pub(crate) fn encode(data: &InvoiceData) -> Result<String, Error> {
    let expiration = data
        .expiration_timestamp
        .ok_or_else(|| invalid("an ADDRb address needs an expiration"))?;
    let public_key = data
        .public_key
        .as_deref()
        .ok_or_else(|| invalid("an ADDRb address needs a recipient public key"))?;
    let public_key = hex::decode(public_key).map_err(|e| invalid(format!("public key: {e}")))?;
    if data.transport_endpoints.is_empty() {
        return Err(invalid("an ADDRb address needs a transport endpoint"));
    }
    let mut records = vec![
        Record::new(RECIPIENT, recipient_record(&data.recipient_id)?),
        Record::new(PUBLIC_KEY, array32(&public_key, "public key")?),
        Record::new(EXPIRATION, expiration.to_be_bytes()),
        Record::new(NETWORK, [network_byte(data.network)]),
        Record::new(ENCRYPTION, [data.encryption as u8]),
    ];
    for endpoint in &data.transport_endpoints {
        records.push(Record::new(TRANSPORT, endpoint.as_bytes()));
    }
    if let Some(asset_id) = &data.asset_id {
        let contract_id = ContractId::from_str(asset_id)
            .map_err(|_| invalid(format!("contract ID {asset_id}")))?;
        records.push(Record::new(CONTRACT, contract_id.to_byte_array()));
    }
    match data.assignment {
        Assignment::Fungible(amount) => records.push(Record::new(AMOUNT, amount.to_be_bytes())),
        Assignment::Any => {}
        _ => return Err(invalid("an ADDRb address only carries a fungible amount")),
    }
    bech32_tlv::encode(hrp(data.network), VERSION, &records)
}

pub(crate) fn decode(s: &str) -> Result<InvoiceData, Error> {
    let (hrp_found, version, records) = bech32_tlv::decode(s)?;
    if version != VERSION {
        return Err(invalid(format!(
            "ADDRb version {version}, expected {VERSION}"
        )));
    }
    let mut single: HashMap<u8, Vec<u8>> = HashMap::new();
    let mut transport_endpoints = vec![];
    for record in records {
        match record.kind {
            TRANSPORT => transport_endpoints.push(
                String::from_utf8(record.value)
                    .map_err(|_| invalid("transport endpoint: not UTF-8"))?,
            ),
            kind if single.contains_key(&kind) => {
                return Err(invalid(format!("record {kind} repeated")));
            }
            RECIPIENT | PUBLIC_KEY | EXPIRATION | NETWORK | CONTRACT | AMOUNT | ENCRYPTION => {
                single.insert(record.kind, record.value);
            }
            kind if kind % 2 == 0 => {
                return Err(invalid(format!("unknown mandatory record {kind}")));
            }
            _ => {}
        }
    }
    let mut take = |kind: u8, field: &str| {
        single
            .remove(&kind)
            .ok_or_else(|| invalid(format!("missing {field}")))
    };
    let network = network_from_byte(match take(NETWORK, "network")?.as_slice() {
        [byte] => *byte,
        _ => return Err(invalid("network: expected 1 byte")),
    })?;
    if hrp(network) != hrp_found {
        return Err(invalid(format!(
            "hrp {hrp_found} doesn't match network {network:?}"
        )));
    }
    let recipient_id = recipient_id(&take(RECIPIENT, "recipient")?, network)?;
    let public_key = hex::encode(array32(&take(PUBLIC_KEY, "public key")?, "public key")?);
    let expiration = u64_be(&take(EXPIRATION, "expiration")?, "expiration")?;
    if transport_endpoints.is_empty() {
        return Err(invalid("missing transport endpoint"));
    }
    let asset_id = take(CONTRACT, "")
        .ok()
        .map(|v| array32(&v, "contract ID").map(|b| ContractId::from(b).to_string()))
        .transpose()?;
    let amount = take(AMOUNT, "")
        .ok()
        .map(|v| u64_be(&v, "amount"))
        .transpose()?;
    let encryption = match take(ENCRYPTION, "").ok().as_deref() {
        None => Encryption::from(rgbinvoice::Encryption::default()),
        Some([byte]) => encryption_from_byte(*byte)?,
        Some(_) => return Err(invalid("encryption: expected 1 byte")),
    };
    Ok(InvoiceData {
        recipient_id,
        asset_schema: None,
        asset_id,
        assignment: amount.map_or(Assignment::Any, Assignment::Fungible),
        assignment_name: amount.map(|_| RGB_STATE_ASSET_OWNER.to_string()),
        network,
        expiration_timestamp: Some(expiration),
        transport_endpoints,
        public_key: Some(public_key),
        encryption,
        unknown_query_params: HashMap::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PK: &str = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29";
    const ENDPOINT: &str = "rpc://127.0.0.1:3000/json-rpc";

    fn blind(network: BitcoinNetwork) -> InvoiceData {
        let seal = SecretSeal::from([9u8; 32]);
        InvoiceData {
            recipient_id: XChainNet::with(network.into(), Beneficiary::BlindedSeal(seal))
                .to_string(),
            asset_schema: None,
            asset_id: None,
            assignment: Assignment::Any,
            assignment_name: None,
            network,
            expiration_timestamp: Some(1_800_000_000),
            transport_endpoints: vec![ENDPOINT.to_string()],
            public_key: Some(PK.to_string()),
            encryption: Encryption::Optional,
            unknown_query_params: HashMap::new(),
        }
    }

    fn witness(network: BitcoinNetwork) -> InvoiceData {
        let script = ScriptBuf::from_hex(
            "5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c",
        )
        .unwrap();
        InvoiceData {
            recipient_id: recipient_id_from_script_buf(script, network),
            asset_id: Some(ContractId::from([5u8; 32]).to_string()),
            assignment: Assignment::Fungible(300),
            assignment_name: Some(RGB_STATE_ASSET_OWNER.to_string()),
            transport_endpoints: vec![ENDPOINT.to_string(), s!("rpcs://proxy.example/json-rpc")],
            ..blind(network)
        }
    }

    fn raw(hrp: &str, records: &[Record]) -> String {
        bech32_tlv::encode(hrp, VERSION, records).unwrap()
    }

    fn base_records() -> Vec<Record> {
        vec![
            Record::new(
                RECIPIENT,
                recipient_record(&blind(BitcoinNetwork::Regtest).recipient_id).unwrap(),
            ),
            Record::new(TRANSPORT, ENDPOINT.as_bytes()),
            Record::new(PUBLIC_KEY, hex::decode(PK).unwrap()),
            Record::new(EXPIRATION, 1_800_000_000u64.to_be_bytes()),
            Record::new(NETWORK, [network_byte(BitcoinNetwork::Regtest)]),
        ]
    }

    #[test]
    fn test_round_trip_every_network() {
        for network in [
            BitcoinNetwork::Mainnet,
            BitcoinNetwork::Testnet,
            BitcoinNetwork::Testnet4,
            BitcoinNetwork::Signet,
            BitcoinNetwork::SignetCustom,
            BitcoinNetwork::Regtest,
        ] {
            for data in [blind(network), witness(network)] {
                let s = encode(&data).unwrap();
                assert!(s.starts_with(&format!("{}1p", hrp(network))), "{s}");
                assert!(is_rab(&s));
                assert_eq!(decode(&s).unwrap(), data, "{s}");
            }
        }
    }

    #[test]
    fn test_minimal_records_decode() {
        let data = decode(&raw("rabrt", &base_records())).unwrap();
        assert_eq!(
            data.encryption,
            Encryption::from(rgbinvoice::Encryption::default())
        );
        assert_eq!(data.assignment, Assignment::Any);
        assert_eq!(data.asset_id, None);
    }

    #[test]
    fn test_unknown_odd_record_is_skipped() {
        let mut records = base_records();
        records.push(Record::new(7, b"future".to_vec()));
        assert!(decode(&raw("rabrt", &records)).is_ok());
    }

    #[test]
    fn test_unknown_even_record_fails() {
        let mut records = base_records();
        records.push(Record::new(10, b"future".to_vec()));
        assert!(decode(&raw("rabrt", &records)).is_err());
    }

    #[test]
    fn test_missing_mandatory_records_fail() {
        for kind in [RECIPIENT, TRANSPORT, PUBLIC_KEY, EXPIRATION, NETWORK] {
            let records: Vec<Record> = base_records()
                .into_iter()
                .filter(|r| r.kind != kind)
                .collect();
            assert!(decode(&raw("rabrt", &records)).is_err(), "without {kind}");
        }
    }

    #[test]
    fn test_repeated_record_fails() {
        let mut records = base_records();
        records.push(Record::new(PUBLIC_KEY, hex::decode(PK).unwrap()));
        assert!(decode(&raw("rabrt", &records)).is_err());
    }

    #[test]
    fn test_hrp_must_match_network() {
        assert!(decode(&raw("rab", &base_records())).is_err());
        assert!(decode(&raw("rabt", &base_records())).is_err());
    }

    #[test]
    fn test_wrong_version_fails() {
        let s = bech32_tlv::encode("rabrt", 2, &base_records()).unwrap();
        assert!(decode(&s).is_err());
    }

    #[test]
    fn test_bad_values_fail() {
        let cases = [
            Record::new(RECIPIENT, [RECIPIENT_BLIND, 1, 2]),
            Record::new(RECIPIENT, [7u8; 33]),
            Record::new(RECIPIENT, [RECIPIENT_WITNESS, 0x6a]),
            Record::new(PUBLIC_KEY, [1u8; 31]),
            Record::new(EXPIRATION, [1u8; 4]),
            Record::new(NETWORK, [9]),
            Record::new(NETWORK, [5, 5]),
            Record::new(TRANSPORT, [0xff, 0xfe]),
        ];
        for bad in cases {
            let mut records: Vec<Record> = base_records()
                .into_iter()
                .filter(|r| r.kind != bad.kind)
                .collect();
            records.push(bad.clone());
            assert!(decode(&raw("rabrt", &records)).is_err(), "{bad:?}");
        }
        for bad in [
            Record::new(CONTRACT, [1u8; 3]),
            Record::new(AMOUNT, [1u8; 3]),
            Record::new(ENCRYPTION, [0]),
        ] {
            let mut records = base_records();
            records.push(bad.clone());
            assert!(decode(&raw("rabrt", &records)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn test_encode_needs_the_mandatory_data() {
        let network = BitcoinNetwork::Regtest;
        let cases = [
            InvoiceData {
                expiration_timestamp: None,
                ..blind(network)
            },
            InvoiceData {
                public_key: None,
                ..blind(network)
            },
            InvoiceData {
                public_key: Some(s!("zz")),
                ..blind(network)
            },
            InvoiceData {
                transport_endpoints: vec![],
                ..blind(network)
            },
            InvoiceData {
                assignment: Assignment::NonFungible,
                ..blind(network)
            },
            InvoiceData {
                recipient_id: s!("garbage"),
                ..blind(network)
            },
        ];
        for data in cases {
            assert!(encode(&data).is_err(), "{data:?}");
        }
    }

    #[test]
    fn test_is_rab() {
        assert!(is_rab("RABRT1P"));
        assert!(!is_rab("rgb:abc"));
        assert!(!is_rab("ra"));
    }
}
