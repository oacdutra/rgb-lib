//! RSP v1 addresses (`rsp1p…`): RGB silent payments.
//!
//! The address carries the internal key `B` of a taproot key of the recipient and the reservation
//! of its proxy, in the bech32m TLV encoding of [`super::bech32_tlv`]. Each payer derives a new
//! output key from `B` and the secret it shares with the reservation key (see
//! [`output_script`]), so no payment can be linked to another one or to `B` on chain. The hrp
//! tells the kind of network (`rsp` mainnet, `rspt` test networks, `rsprt` regtest) and the
//! mandatory network record tells the exact one, which must agree with the hrp.
//!
//! | Type | Field | Value |
//! |---|---|---|
//! | 0 | internal key `B` | x-only key (32 B) |
//! | 2 | transport endpoint (repeatable) | UTF-8 string |
//! | 4 | recipient public key | Ed25519 key (32 B) |
//! | 8 | network | one byte: 0 mainnet, 1 testnet, 2 testnet4, 3 signet, 4 custom signet, 5 regtest |
//! | 1 | contract ID | 32 B |
//!
//! Unknown even types make the address invalid, unknown odd types are skipped. The expiration and
//! the quota are not in the address: they belong to the reservation on the proxy.
//!
//! Inside the wallet an RSP recipient ID is [`RECIPIENT_PREFIX`] followed by the witness recipient
//! ID of the script `OP_1 <B>`, which nobody pays: it only names the recipient, also in the
//! invoice ID of the reservation.

use super::*;

use bitcoin::{XOnlyPublicKey, key::TweakedPublicKey};
#[cfg(feature = "_online")]
use bitcoin::{key::Secp256k1, taproot::TapNodeHash};

#[cfg(feature = "wallet")]
use bech32_tlv::Record;

const NETWORKS: [BitcoinNetwork; 6] = [
    BitcoinNetwork::Mainnet,
    BitcoinNetwork::Testnet,
    BitcoinNetwork::Testnet4,
    BitcoinNetwork::Signet,
    BitcoinNetwork::SignetCustom,
    BitcoinNetwork::Regtest,
];

const VERSION: u8 = 1;

const INTERNAL_KEY: u8 = 0;
const TRANSPORT: u8 = 2;
const PUBLIC_KEY: u8 = 4;
const NETWORK: u8 = 8;
const CONTRACT: u8 = 1;

fn invalid(details: impl Into<String>) -> Error {
    Error::InvalidInvoice {
        details: details.into(),
    }
}

#[cfg(feature = "wallet")]
fn network_byte(network: BitcoinNetwork) -> u8 {
    NETWORKS
        .iter()
        .position(|n| *n == network)
        .expect("all networks are listed") as u8
}

fn network_from_byte(byte: u8) -> Result<BitcoinNetwork, Error> {
    NETWORKS
        .get(byte as usize)
        .copied()
        .ok_or_else(|| invalid(format!("unknown network {byte}")))
}

fn array32(value: &[u8], field: &str) -> Result<[u8; 32], Error> {
    value
        .try_into()
        .map_err(|_| invalid(format!("{field}: {} bytes, expected 32", value.len())))
}

/// Prefix of the recipient ID of an RSP receive.
pub(crate) const RECIPIENT_PREFIX: &str = "rsp:";

/// Whether `s` looks like an RSP address (it may still be invalid).
pub(crate) fn is_rsp(s: &str) -> bool {
    s.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("rsp"))
}

fn hrp(network: BitcoinNetwork) -> &'static str {
    match network {
        BitcoinNetwork::Mainnet => "rsp",
        BitcoinNetwork::Regtest => "rsprt",
        BitcoinNetwork::Testnet
        | BitcoinNetwork::Testnet4
        | BitcoinNetwork::Signet
        | BitcoinNetwork::SignetCustom => "rspt",
    }
}

/// The recipient ID of an RSP receive with internal key `key`.
pub(crate) fn recipient_id(key: XOnlyPublicKey, network: BitcoinNetwork) -> String {
    let script = ScriptBuf::new_p2tr_tweaked(TweakedPublicKey::dangerous_assume_tweaked(key));
    format!(
        "{RECIPIENT_PREFIX}{}",
        recipient_id_from_script_buf(script, network)
    )
}

/// The recipient ID without the RSP prefix, if any: a witness recipient ID.
pub(crate) fn beneficiary_id(recipient_id: &str) -> &str {
    recipient_id
        .strip_prefix(RECIPIENT_PREFIX)
        .unwrap_or(recipient_id)
}

/// The internal key of an RSP recipient ID, or `None` for another recipient ID.
#[cfg(feature = "wallet")]
pub(crate) fn internal_key(recipient_id: &str) -> Result<Option<XOnlyPublicKey>, Error> {
    if !recipient_id.starts_with(RECIPIENT_PREFIX) {
        return Ok(None);
    }
    let script =
        script_buf_from_recipient_id(recipient_id.to_string())?.ok_or(Error::InvalidRecipientID)?;
    if !script.is_p2tr() {
        return Err(Error::InvalidRecipientID);
    }
    XOnlyPublicKey::from_slice(&script.as_bytes()[2..])
        .map(Some)
        .map_err(|_| Error::InvalidRecipientID)
}

/// The merkle root that tweaks `B` into the output key of a payment, from the shared tweak.
#[cfg(feature = "_online")]
pub(crate) fn merkle_root(tweak: [u8; 32]) -> TapNodeHash {
    TapNodeHash::assume_hidden(tweak)
}

/// The script of the output paying `key` with the given shared tweak: a taproot key path with
/// `key` as internal key and the tweak as merkle root, which no script hashes to.
#[cfg(feature = "_online")]
pub(crate) fn output_script(key: XOnlyPublicKey, tweak: [u8; 32]) -> ScriptBuf {
    ScriptBuf::new_p2tr(
        &Secp256k1::verification_only(),
        key,
        Some(merkle_root(tweak)),
    )
}

/// Encode `data` as an RSP v1 address. Its recipient ID must be an RSP one.
#[cfg(feature = "wallet")]
pub(crate) fn encode(data: &InvoiceData) -> Result<String, Error> {
    let key = internal_key(&data.recipient_id)?
        .ok_or_else(|| invalid("an RSP address needs an RSP recipient ID"))?;
    let public_key = data
        .public_key
        .as_deref()
        .ok_or_else(|| invalid("an RSP address needs a recipient public key"))?;
    let public_key = hex::decode(public_key).map_err(|e| invalid(format!("public key: {e}")))?;
    if data.transport_endpoints.is_empty() {
        return Err(invalid("an RSP address needs a transport endpoint"));
    }
    let mut records = vec![
        Record::new(INTERNAL_KEY, key.serialize()),
        Record::new(PUBLIC_KEY, array32(&public_key, "public key")?),
        Record::new(NETWORK, [network_byte(data.network)]),
    ];
    for endpoint in &data.transport_endpoints {
        records.push(Record::new(TRANSPORT, endpoint.as_bytes()));
    }
    if let Some(asset_id) = &data.asset_id {
        let contract_id = ContractId::from_str(asset_id)
            .map_err(|_| invalid(format!("contract ID {asset_id}")))?;
        records.push(Record::new(CONTRACT, contract_id.to_byte_array()));
    }
    bech32_tlv::encode(hrp(data.network), VERSION, &records)
}

pub(crate) fn decode(s: &str) -> Result<InvoiceData, Error> {
    let (hrp_found, version, records) = bech32_tlv::decode(s)?;
    if version != VERSION {
        return Err(invalid(format!(
            "RSP version {version}, expected {VERSION}"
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
            INTERNAL_KEY | PUBLIC_KEY | NETWORK | CONTRACT => {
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
    let key = XOnlyPublicKey::from_slice(&take(INTERNAL_KEY, "internal key")?)
        .map_err(|e| invalid(format!("internal key: {e}")))?;
    let public_key = hex::encode(array32(&take(PUBLIC_KEY, "public key")?, "public key")?);
    if transport_endpoints.is_empty() {
        return Err(invalid("missing transport endpoint"));
    }
    let asset_id = take(CONTRACT, "")
        .ok()
        .map(|v| array32(&v, "contract ID").map(|b| ContractId::from(b).to_string()))
        .transpose()?;
    Ok(InvoiceData {
        recipient_id: recipient_id(key, network),
        asset_schema: None,
        asset_id,
        assignment: Assignment::Any,
        assignment_name: None,
        network,
        expiration_timestamp: None,
        transport_endpoints,
        public_key: Some(public_key),
        encryption: Encryption::from(rgbinvoice::Encryption::default()),
        unknown_query_params: HashMap::new(),
    })
}

#[cfg(all(test, feature = "wallet"))]
mod tests {
    use super::*;

    const PK: &str = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29";
    const KEY: &str = "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c";
    const ENDPOINT: &str = "rpc://127.0.0.1:3000/json-rpc";

    fn key() -> XOnlyPublicKey {
        XOnlyPublicKey::from_str(KEY).unwrap()
    }

    fn data(network: BitcoinNetwork) -> InvoiceData {
        InvoiceData {
            recipient_id: recipient_id(key(), network),
            asset_schema: None,
            asset_id: None,
            assignment: Assignment::Any,
            assignment_name: None,
            network,
            expiration_timestamp: None,
            transport_endpoints: vec![ENDPOINT.to_string()],
            public_key: Some(PK.to_string()),
            encryption: Encryption::from(rgbinvoice::Encryption::default()),
            unknown_query_params: HashMap::new(),
        }
    }

    fn records(network: u8) -> Vec<Record> {
        vec![
            Record::new(INTERNAL_KEY, key().serialize()),
            Record::new(TRANSPORT, ENDPOINT.as_bytes()),
            Record::new(PUBLIC_KEY, hex::decode(PK).unwrap()),
            Record::new(NETWORK, [network]),
        ]
    }

    #[test]
    fn test_round_trip_on_each_network() {
        for (network, prefix) in [
            (BitcoinNetwork::Mainnet, "rsp1p"),
            (BitcoinNetwork::Testnet4, "rspt1p"),
            (BitcoinNetwork::Regtest, "rsprt1p"),
        ] {
            let mut data = data(network);
            data.asset_id = Some(ContractId::from([5u8; 32]).to_string());
            let address = encode(&data).unwrap();
            assert!(address.starts_with(prefix), "{address}");
            assert!(is_rsp(&address));
            let decoded = decode(&address).unwrap();
            assert_eq!(decoded.recipient_id, data.recipient_id);
            assert_eq!(decoded.asset_id, data.asset_id);
            assert_eq!(decoded.public_key, data.public_key);
            assert_eq!(decoded.transport_endpoints, data.transport_endpoints);
            assert_eq!(decoded.network, network);
            assert_eq!(decoded.expiration_timestamp, None);
        }
    }

    #[test]
    fn test_invoice_new_reads_rsp() {
        let address = encode(&data(BitcoinNetwork::Regtest)).unwrap();
        let invoice = Invoice::new(address).unwrap();
        assert_eq!(
            internal_key(&invoice.invoice_data().recipient_id).unwrap(),
            Some(key())
        );
    }

    #[test]
    fn test_recipient_id() {
        let id = recipient_id(key(), BitcoinNetwork::Regtest);
        assert!(id.starts_with(RECIPIENT_PREFIX));
        assert_eq!(internal_key(&id).unwrap(), Some(key()));
        let witness = beneficiary_id(&id);
        assert_eq!(internal_key(witness).unwrap(), None);
        assert_eq!(beneficiary_id(witness), witness);
        assert_eq!(
            RecipientInfo::new(id).unwrap().recipient_type,
            RecipientType::Witness
        );
        assert!(internal_key("rsp:nonsense").is_err());
    }

    #[cfg(feature = "_online")]
    #[test]
    fn test_output_script_depends_on_the_tweak() {
        let a = output_script(key(), [1u8; 32]);
        let b = output_script(key(), [2u8; 32]);
        assert!(a.is_p2tr() && b.is_p2tr());
        assert_ne!(a, b);
        assert_eq!(a, output_script(key(), [1u8; 32]));
        let plain = ScriptBuf::new_p2tr(&Secp256k1::verification_only(), key(), None);
        assert_ne!(a, plain);
    }

    #[test]
    fn test_encode_needs_an_rsp_recipient() {
        let mut d = data(BitcoinNetwork::Regtest);
        d.recipient_id = beneficiary_id(&d.recipient_id).to_string();
        assert!(encode(&d).is_err());
        let mut d = data(BitcoinNetwork::Regtest);
        d.transport_endpoints.clear();
        assert!(encode(&d).is_err());
    }

    /// A wallet without RSP support refuses the address, as an RGB invoice, an RGB beneficiary
    /// and a Bitcoin address.
    #[test]
    fn test_unaware_parsers_refuse_rsp() {
        let address = encode(&data(BitcoinNetwork::Regtest)).unwrap();
        assert!(RgbInvoice::from_str(&address).is_err());
        assert!(XChainNet::<Beneficiary>::from_str(&address).is_err());
        assert!(bitcoin::Address::from_str(&address).is_err());
        assert!(Invoice::new(address).is_ok());
    }

    #[test]
    fn test_network_bytes() {
        for (i, network) in NETWORKS.iter().enumerate() {
            assert_eq!(network_byte(*network), i as u8);
            assert_eq!(network_from_byte(i as u8).unwrap(), *network);
        }
        assert!(network_from_byte(6).is_err());
    }

    #[test]
    fn test_decode_refuses_bad_addresses() {
        let bad = |records: &[Record], hrp: &str| {
            decode(&bech32_tlv::encode(hrp, VERSION, records).unwrap())
        };
        assert!(bad(&records(5), "rsprt").is_ok());
        assert!(bad(&records(0), "rsprt").is_err());
        assert!(bad(&records(5)[1..], "rsprt").is_err());
        let mut unknown = records(5);
        unknown.push(Record::new(10, [0]));
        assert!(bad(&unknown, "rsprt").is_err());
        let mut optional = records(5);
        optional.push(Record::new(11, [0]));
        assert!(bad(&optional, "rsprt").is_ok());
        let mut repeated = records(5);
        repeated.insert(1, Record::new(INTERNAL_KEY, key().serialize()));
        assert!(bad(&repeated, "rsprt").is_err());
        let address = bech32_tlv::encode("rsprt", 2, &records(5)).unwrap();
        assert!(decode(&address).is_err());
    }
}
