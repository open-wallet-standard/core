//! Minimal RLP encoding/decoding for EVM signed transaction construction.
//!
//! Only implements the subset needed to append v, r, s to an unsigned
//! EIP-1559/EIP-2930/EIP-7702 transaction list.

/// Decode the length of an RLP item (string or list) at the start of `data`.
/// Returns `(payload_offset, payload_length)`.
fn decode_length(data: &[u8]) -> Result<(usize, usize), &'static str> {
    if data.is_empty() {
        return Err("empty input");
    }
    let prefix = data[0];
    match prefix {
        // Single byte
        0x00..=0x7f => Ok((0, 1)),
        // Short string (0-55 bytes)
        0x80..=0xb7 => {
            let len = (prefix - 0x80) as usize;
            Ok((1, len))
        }
        // Long string (>55 bytes)
        0xb8..=0xbf => {
            let len_bytes = (prefix - 0xb7) as usize;
            if data.len() < 1 + len_bytes {
                return Err("truncated length");
            }
            let len = read_be_uint(&data[1..1 + len_bytes]);
            Ok((1 + len_bytes, len))
        }
        // Short list (0-55 bytes total payload)
        0xc0..=0xf7 => {
            let len = (prefix - 0xc0) as usize;
            Ok((1, len))
        }
        // Long list (>55 bytes total payload)
        0xf8..=0xff => {
            let len_bytes = (prefix - 0xf7) as usize;
            if data.len() < 1 + len_bytes {
                return Err("truncated length");
            }
            let len = read_be_uint(&data[1..1 + len_bytes]);
            Ok((1 + len_bytes, len))
        }
    }
}

fn read_be_uint(bytes: &[u8]) -> usize {
    let mut val = 0usize;
    for &b in bytes {
        val = (val << 8) | b as usize;
    }
    val
}

/// A cursor over a single list's contents. Each read is bounded by its parent.
struct Rlp<'a>(&'a [u8]);

impl<'a> Rlp<'a> {
    fn take(&mut self, list: bool) -> Result<&'a [u8], &'static str> {
        let data = self.0;
        let (offset, len) = decode_length(data)?;
        if (data[0] >= 0xc0) != list {
            return Err("unexpected RLP item type");
        }
        if offset > 1 && (offset - 1 > std::mem::size_of::<usize>() || data[1] == 0 || len < 56) {
            return Err("non-canonical RLP length");
        }
        let payload = data[offset..].get(..len).ok_or("truncated RLP item")?;
        if offset == 1 && len == 1 && !list && payload[0] < 0x80 {
            return Err("non-canonical RLP byte");
        }
        self.0 = &data[offset + len..];
        Ok(payload)
    }

    fn list(&mut self) -> Result<Self, &'static str> {
        self.take(true).map(Self)
    }

    fn bytes(&mut self) -> Result<&'a [u8], &'static str> {
        self.take(false)
    }

    fn uint(&mut self, width: usize) -> Result<&'a [u8], &'static str> {
        let value = self.bytes()?;
        if value.len() > width || value.first() == Some(&0) {
            return Err("oversized or non-canonical RLP integer");
        }
        Ok(value)
    }

    fn address(&mut self) -> Result<(), &'static str> {
        if self.bytes()?.len() != 20 {
            return Err("expected a 20-byte address");
        }
        Ok(())
    }

    fn nonce(&mut self) -> Result<(), &'static str> {
        if self.uint(8)? == u64::MAX.to_be_bytes() {
            return Err("nonce cannot be incremented");
        }
        Ok(())
    }

    fn finish(self) -> Result<(), &'static str> {
        if !self.0.is_empty() {
            return Err("unexpected trailing RLP data");
        }
        Ok(())
    }
}

fn validate_signature(v: u8, r: &[u8], s: &[u8]) -> Result<(), &'static str> {
    if v > 1 {
        return Err("expected y parity 0 or 1");
    }
    let mut bytes = [0u8; 64];
    bytes[32 - r.len()..32].copy_from_slice(r);
    bytes[64 - s.len()..].copy_from_slice(s);
    let sig = k256::ecdsa::Signature::from_slice(&bytes).map_err(|_| "invalid signature scalar")?;
    if sig.normalize_s().is_some() {
        return Err("expected a low-s signature");
    }
    Ok(())
}

/// Validate the exact unsigned set-code envelope and retain its original field bytes.
pub(crate) fn eip7702_fields<'a>(
    unsigned_tx: &'a [u8],
    expected_chain: Option<&[u8]>,
) -> Result<&'a [u8], &'static str> {
    let mut envelope = Rlp(unsigned_tx
        .strip_prefix(&[0x04])
        .ok_or("expected type 0x04")?);
    let mut tx = envelope.list()?;
    envelope.finish()?;
    let fields = tx.0;
    let chain = tx.uint(32)?;
    if expected_chain.is_some_and(|expected| chain != expected) {
        return Err("EIP-7702 transaction chain ID does not match requested chain");
    }
    tx.nonce()?;
    let priority = tx.uint(32)?;
    let fee = tx.uint(32)?;
    if (priority.len(), priority) > (fee.len(), fee) {
        return Err("max priority fee exceeds max fee");
    }
    tx.uint(8)?; // gas limit
    tx.address()?; // set-code transactions cannot create contracts
    tx.uint(32)?; // value
    tx.bytes()?; // data
    let mut access_list = tx.list()?;
    while !access_list.0.is_empty() {
        let mut entry = access_list.list()?;
        entry.address()?;
        let mut keys = entry.list()?;
        entry.finish()?;
        while !keys.0.is_empty() {
            if keys.bytes()?.len() != 32 {
                return Err("expected a 32-byte storage key");
            }
        }
    }
    let mut authorizations = tx.list()?;
    tx.finish()?;
    if authorizations.0.is_empty() {
        return Err("EIP-7702 requires at least one authorization");
    }
    while !authorizations.0.is_empty() {
        let mut auth = authorizations.list()?;
        let auth_chain = auth.uint(32)?;
        if !auth_chain.is_empty() && auth_chain != chain {
            return Err("authorization chain ID does not match transaction");
        }
        auth.address()?; // includes the zero address used to clear delegation
        auth.nonce()?;
        let parity = auth.uint(1)?.first().copied().unwrap_or(0);
        validate_signature(parity, auth.uint(32)?, auth.uint(32)?)?;
        auth.finish()?;
    }
    Ok(fields)
}

/// RLP-encode a byte string.
pub fn encode_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return data.to_vec();
    }
    let mut out = encode_length(data.len(), 0x80);
    out.extend_from_slice(data);
    out
}

/// RLP-encode a list from already-encoded concatenated items.
pub fn encode_list(items: &[u8]) -> Vec<u8> {
    let mut out = encode_length(items.len(), 0xc0);
    out.extend_from_slice(items);
    out
}

fn encode_length(len: usize, offset: u8) -> Vec<u8> {
    if len < 56 {
        vec![offset + len as u8]
    } else {
        let len_bytes = be_bytes(len);
        let mut out = vec![offset + 55 + len_bytes.len() as u8];
        out.extend_from_slice(&len_bytes);
        out
    }
}

fn be_bytes(val: usize) -> Vec<u8> {
    if val == 0 {
        return vec![0];
    }
    let bytes = val.to_be_bytes();
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    bytes[start..].to_vec()
}

/// Strip leading zeros from a 32-byte scalar for minimal RLP encoding.
fn strip_leading_zeros(data: &[u8]) -> &[u8] {
    let start = data.iter().position(|&b| b != 0).unwrap_or(data.len());
    &data[start..]
}

/// Given unsigned typed transaction bytes (e.g. `0x02 || RLP([...fields])`)
/// and a signature, produce the signed transaction bytes:
/// `type_byte || RLP([...fields, v, r, s])`.
///
/// For EIP-2930 (0x01), EIP-1559 (0x02) and EIP-7702 (0x04), v is the
/// raw recovery ID (0 or 1). r and s are 32-byte big-endian scalars.
pub fn encode_signed_typed_tx(
    unsigned_tx: &[u8],
    v: u8,
    r: &[u8; 32],
    s: &[u8; 32],
) -> Result<Vec<u8>, &'static str> {
    if unsigned_tx.is_empty() {
        return Err("empty transaction");
    }

    let type_byte = unsigned_tx[0];
    let items = match type_byte {
        0x01 | 0x02 => {
            let data = &unsigned_tx[1..];
            let (offset, len) = decode_length(data)?;
            data[offset..].get(..len).ok_or("truncated RLP payload")?
        }
        0x04 => {
            let items = eip7702_fields(unsigned_tx, None)?;
            validate_signature(v, r, s)?;
            items
        }
        _ => return Err("unsupported transaction type (expected 0x01, 0x02 or 0x04)"),
    };

    // Append v, r, s as RLP-encoded items
    let v_encoded = encode_bytes(strip_leading_zeros(&[v]));
    let r_encoded = encode_bytes(strip_leading_zeros(r));
    let s_encoded = encode_bytes(strip_leading_zeros(s));

    let mut new_items = items.to_vec();
    new_items.extend_from_slice(&v_encoded);
    new_items.extend_from_slice(&r_encoded);
    new_items.extend_from_slice(&s_encoded);

    // Re-encode as list and prepend type byte
    let mut result = vec![type_byte];
    result.extend_from_slice(&encode_list(&new_items));
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic authorization and transaction scalars for serialization only.
    fn set_code_fields() -> [Vec<u8>; 10] {
        [
            encode_bytes(&[1]),          // chain
            encode_bytes(&[]),           // nonce
            encode_bytes(&[1]),          // priority fee
            encode_bytes(&[2]),          // max fee
            encode_bytes(&[0xc3, 0x50]), // gas limit
            encode_bytes(&[0x11; 20]),
            encode_bytes(&[]), // value
            encode_bytes(&[]), // calldata
            encode_list(&[]),  // access list
            encode_list(&authorization(1, 0x22)),
        ]
    }

    fn authorization(chain: u8, delegate: u8) -> Vec<u8> {
        encode_list(
            &[
                encode_bytes(strip_leading_zeros(&[chain])),
                encode_bytes(&[delegate; 20]),
                vec![1, 0x80, 1, 2], // nonce, parity, r, s
            ]
            .concat(),
        )
    }

    fn set_code_tx(fields: &[Vec<u8>]) -> Vec<u8> {
        [vec![4], encode_list(&fields.concat())].concat()
    }

    #[test]
    fn test_eip2930_signed_envelope() {
        let tx = hex::decode("01ca018001825208808080c0").unwrap();
        let mut scalar = [0; 32];
        scalar[31] = 1;
        let signed = encode_signed_typed_tx(&tx, 1, &scalar, &scalar).unwrap();
        assert_eq!(hex::encode(signed), "01cd018001825208808080c0010101");
    }

    #[test]
    fn test_eip7702_signed_envelope() {
        let tx = set_code_tx(&set_code_fields());
        let mut r = [0; 32];
        let mut s = [0; 32];
        r[31] = 1;
        s[31] = 0x80;
        let signed = encode_signed_typed_tx(&tx, 0, &r, &s).unwrap();
        assert_eq!(
            hex::encode(&signed),
            concat!(
                "04f83f0180010282c350941111111111111111111111111111111111111111",
                "8080c0dbda0194222222222222222222222222222222222222222201800102",
                "80018180",
            )
        );
        assert!(encode_signed_typed_tx(&signed, 0, &r, &s).is_err());
        assert!(encode_signed_typed_tx(&tx, 27, &r, &s).is_err());
        assert!(encode_signed_typed_tx(&tx, 1, &r, &[0x88; 32]).is_err());
    }

    #[test]
    fn test_eip7702_access_list_and_revocation() {
        let mut fields = set_code_fields();
        let keys = encode_list(&encode_bytes(&[0; 32]));
        fields[8] = encode_list(&encode_list(&[encode_bytes(&[0; 20]), keys].concat()));
        fields[9] = encode_list(&[authorization(0, 0x22), authorization(1, 0)].concat());
        let tx = set_code_tx(&fields);
        let signer = crate::chains::EvmSigner;
        signer.validate_eip7702_transaction(&tx, "1").unwrap();
        assert!(signer.validate_eip7702_transaction(&tx, "84532").is_err());
    }

    #[test]
    fn test_eip7702_rejects_malformed_fields() {
        let mut bad_parity = authorization(1, 0x22);
        let parity = bad_parity.len() - 3;
        bad_parity[parity] = 2;
        let mut zero_s = authorization(1, 0x22);
        *zero_s.last_mut().unwrap() = 0x80;
        let short_keys = encode_list(&encode_bytes(&[0; 31]));
        let bad_access = encode_list(&encode_list(&[encode_bytes(&[0; 20]), short_keys].concat()));
        for (index, invalid) in [
            (0, vec![0x81, 1]), // overlong single byte
            (1, vec![0]),       // non-minimal integer zero
            (1, encode_bytes(&[1; 9])),
            (2, encode_bytes(&[3])), // exceeds max fee
            (5, encode_bytes(&[])),  // contract creation
            (6, encode_bytes(&[1; 33])),
            (7, encode_list(&[])),
            (8, bad_access),
            (9, encode_list(&[])),
            (9, encode_list(&encode_list(&[]))),
            (9, encode_list(&authorization(2, 0x22))),
            (9, encode_list(&bad_parity)),
            (9, encode_list(&zero_s)),
        ] {
            let mut fields = set_code_fields();
            fields[index] = invalid;
            assert!(
                eip7702_fields(&set_code_tx(&fields), None).is_err(),
                "field {index}"
            );
        }
    }

    #[test]
    fn test_eip7702_requires_one_complete_canonical_list() {
        let tx = set_code_tx(&set_code_fields());
        for end in 0..tx.len() {
            assert!(eip7702_fields(&tx[..end], None).is_err());
        }
        let padded = [vec![4, 0xf9, 0], tx[2..].to_vec()].concat();
        let trailing = [tx, vec![0x80]].concat();
        for invalid in [
            padded,
            trailing,
            vec![4, 0xff, 255, 255, 255, 255, 255, 255, 255, 255],
        ] {
            assert!(eip7702_fields(&invalid, None).is_err());
        }
    }

    #[test]
    fn test_encode_bytes_single() {
        assert_eq!(encode_bytes(&[0x42]), vec![0x42]);
    }

    #[test]
    fn test_encode_bytes_short() {
        let data = vec![0x01, 0x02, 0x03];
        let encoded = encode_bytes(&data);
        assert_eq!(encoded[0], 0x83); // 0x80 + 3
        assert_eq!(&encoded[1..], &data[..]);
    }

    #[test]
    fn test_encode_bytes_empty() {
        assert_eq!(encode_bytes(&[]), vec![0x80]);
    }

    #[test]
    fn test_encode_list_empty() {
        assert_eq!(encode_list(&[]), vec![0xc0]);
    }

    #[test]
    fn test_roundtrip_signed_tx() {
        // Construct a minimal unsigned EIP-1559 tx:
        // 0x02 || RLP([chain_id=1, nonce=0, maxPriorityFee=0, maxFee=0, gas=0, to="", value=0, data="", accessList=[]])
        let items: Vec<u8> = [
            encode_bytes(&[1]), // chain_id = 1
            encode_bytes(&[]),  // nonce = 0
            encode_bytes(&[]),  // maxPriorityFeePerGas = 0
            encode_bytes(&[]),  // maxFeePerGas = 0
            encode_bytes(&[]),  // gasLimit = 0
            encode_bytes(&[]),  // to = empty (contract creation)
            encode_bytes(&[]),  // value = 0
            encode_bytes(&[]),  // data = empty
            encode_list(&[]),   // accessList = empty
        ]
        .concat();

        let mut unsigned_tx = vec![0x02];
        unsigned_tx.extend_from_slice(&encode_list(&items));

        let r = [0u8; 32];
        let s = [0u8; 32];
        let v = 1u8;

        let signed = encode_signed_typed_tx(&unsigned_tx, v, &r, &s).unwrap();

        // Signed tx should start with type byte
        assert_eq!(signed[0], 0x02);

        // Decode the signed list
        let (offset, length) = decode_length(&signed[1..]).unwrap();
        let signed_items = &signed[1 + offset..1 + offset + length];

        // It should be longer than the unsigned items (v + r + s appended)
        assert!(signed_items.len() > items.len());
    }

    #[test]
    fn test_strip_leading_zeros() {
        assert_eq!(strip_leading_zeros(&[0, 0, 1, 2]), &[1, 2]);
        assert_eq!(strip_leading_zeros(&[0, 0, 0, 0]), &[] as &[u8]);
        assert_eq!(strip_leading_zeros(&[1, 2, 3]), &[1, 2, 3]);
    }

    #[test]
    fn test_rejects_legacy_tx() {
        // Legacy tx starts with RLP list prefix (0xc0+), not a type byte
        let legacy = vec![0xc0];
        let r = [0u8; 32];
        let s = [0u8; 32];
        assert!(encode_signed_typed_tx(&legacy, 0, &r, &s).is_err());
    }

    #[test]
    fn test_v_zero_encoded_as_rlp_integer_zero() {
        // BUG TEST: In RLP, integer 0 is encoded as the empty byte string → [0x80].
        // encode_bytes(&[0]) returns [0x00] (the byte value 0), which is the RLP
        // encoding of a single-byte string containing 0x00 — NOT integer zero.
        // For EIP-1559/EIP-2930 transactions, yParity=0 must be encoded as integer 0.
        //
        // The correct encoding uses strip_leading_zeros:
        //   strip_leading_zeros(&[0]) → &[]
        //   encode_bytes(&[])         → [0x80]

        // First, verify the underlying primitives:
        assert_eq!(
            strip_leading_zeros(&[0]),
            &[] as &[u8],
            "strip_leading_zeros(&[0]) should yield empty slice"
        );
        assert_eq!(
            encode_bytes(&[]),
            vec![0x80],
            "encode_bytes of empty slice should be [0x80] (RLP integer 0)"
        );
        assert_eq!(
            encode_bytes(&[0]),
            vec![0x00],
            "encode_bytes(&[0]) is [0x00] — correct for a byte string, wrong for integer 0"
        );

        // Now verify the signed transaction encoding with v=0:
        let items: Vec<u8> = [
            encode_bytes(&[1]), // chain_id = 1
            encode_bytes(&[]),  // nonce = 0
            encode_bytes(&[]),  // maxPriorityFeePerGas = 0
            encode_bytes(&[]),  // maxFeePerGas = 0
            encode_bytes(&[]),  // gasLimit = 0
            encode_bytes(&[]),  // to = empty
            encode_bytes(&[]),  // value = 0
            encode_bytes(&[]),  // data = empty
            encode_list(&[]),   // accessList = empty
        ]
        .concat();

        let mut unsigned_tx = vec![0x02];
        unsigned_tx.extend_from_slice(&encode_list(&items));

        let r = [0u8; 32];
        let s = [0u8; 32];
        let v = 0u8; // recovery id 0

        let signed = encode_signed_typed_tx(&unsigned_tx, v, &r, &s).unwrap();

        // Decode the signed list to inspect the appended v field
        let (offset, length) = decode_length(&signed[1..]).unwrap();
        let signed_payload = &signed[1 + offset..1 + offset + length];

        // The original unsigned items occupy `items.len()` bytes.
        // After them come v, r, s as RLP-encoded items.
        let v_and_rs = &signed_payload[items.len()..];

        // The first byte of the appended data is the RLP-encoded v.
        // For v=0 (integer zero), it MUST be 0x80 (empty byte string).
        assert_eq!(
            v_and_rs[0], 0x80,
            "v=0 must be RLP-encoded as 0x80 (integer zero), not 0x00 (byte value zero)"
        );
    }

    #[test]
    fn test_v_one_encoded_correctly() {
        // v=1 should be encoded as [0x01] — a single byte < 0x80 is its own RLP encoding.
        let items: Vec<u8> = [
            encode_bytes(&[1]),
            encode_bytes(&[]),
            encode_bytes(&[]),
            encode_bytes(&[]),
            encode_bytes(&[]),
            encode_bytes(&[]),
            encode_bytes(&[]),
            encode_bytes(&[]),
            encode_list(&[]),
        ]
        .concat();

        let mut unsigned_tx = vec![0x02];
        unsigned_tx.extend_from_slice(&encode_list(&items));

        let r = [0u8; 32];
        let s = [0u8; 32];
        let v = 1u8;

        let signed = encode_signed_typed_tx(&unsigned_tx, v, &r, &s).unwrap();

        let (offset, length) = decode_length(&signed[1..]).unwrap();
        let signed_payload = &signed[1 + offset..1 + offset + length];
        let v_and_rs = &signed_payload[items.len()..];

        assert_eq!(v_and_rs[0], 0x01, "v=1 must be RLP-encoded as 0x01");
    }
}
