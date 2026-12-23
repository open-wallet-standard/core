use super::bitcoin::encode_compact_size;
use crate::curve::Curve;
use crate::traits::{ChainSigner, SignOutput, SignerError};
use k256::ecdsa::SigningKey;
use ows_core::policy::{TransactionContext, TransactionEffect};
use ows_core::ChainType;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Extended Format marker (BRC-30). It follows the version, where a plain transaction has
/// its input count.
const EF_MARKER: [u8; 6] = [0x00, 0x00, 0x00, 0x00, 0x00, 0xEF];

/// `SIGHASH_ALL | SIGHASH_FORKID`: every input and every output is covered.
const SIGHASH_ALL_FORKID: u8 = 0x41;

/// Asset id of the native coin in policy effects, named after the unit the amounts use.
const SATOSHI: &str = "satoshi";

/// BSV chain signer: P2PKH addresses and Extended Format transactions (BRC-30).
///
/// A signature commits to the amount and locking script of the output it spends. A plain
/// transaction carries neither, so unsigned transactions are taken in Extended Format,
/// which adds both to every input.
pub struct BsvSigner;

impl BsvSigner {
    /// Only mainnet is supported. Any other reference is refused rather than treated as
    /// mainnet, which would sign spendable mainnet transactions for another network.
    pub fn from_chain_id(chain_id: &str) -> Result<Self, SignerError> {
        match chain_id {
            "bsv:mainnet" => Ok(BsvSigner),
            _ => Err(SignerError::UnsupportedChain(format!(
                "unknown BSV network '{chain_id}'; expected bsv:mainnet"
            ))),
        }
    }

    /// Transaction id of a signed Extended Format transaction. The id covers the standard
    /// serialization, without the Extended Format fields.
    pub fn transaction_id(signed_tx: &[u8]) -> Result<String, SignerError> {
        let tx = ExtendedTx::parse(signed_tx)?;
        if let Some(index) = tx.inputs.iter().position(|i| i.unlocking_script.is_empty()) {
            return Err(SignerError::InvalidTransaction(format!(
                "input {index} is not signed"
            )));
        }

        let mut plain = Vec::with_capacity(signed_tx.len());
        plain.extend_from_slice(tx.version);
        encode_compact_size(&mut plain, tx.inputs.len());
        for input in &tx.inputs {
            plain.extend_from_slice(input.outpoint);
            push_with_size(&mut plain, input.unlocking_script);
            plain.extend_from_slice(input.sequence);
        }
        encode_compact_size(&mut plain, tx.outputs.len());
        plain.extend_from_slice(tx.output_bytes);
        plain.extend_from_slice(tx.lock_time);

        let mut id = double_sha256(&plain);
        id.reverse();
        Ok(hex::encode(id))
    }

    fn signing_key(private_key: &[u8]) -> Result<SigningKey, SignerError> {
        SigningKey::from_slice(private_key)
            .map_err(|e| SignerError::InvalidPrivateKey(e.to_string()))
    }

    fn address(pubkey_hash: &[u8]) -> String {
        let mut payload = vec![0x00];
        payload.extend_from_slice(pubkey_hash);
        bs58::encode(payload).with_check().into_string()
    }
}

/// One input, with the output it spends.
struct Input<'a> {
    /// Previous transaction id and output index.
    outpoint: &'a [u8],
    unlocking_script: &'a [u8],
    sequence: &'a [u8],
    /// Amount of the output being spent.
    satoshis: u64,
    /// Locking script of the output being spent.
    locking_script: &'a [u8],
}

struct Output<'a> {
    satoshis: u64,
    locking_script: &'a [u8],
}

/// A transaction in Extended Format, borrowing from the bytes it was read from.
struct ExtendedTx<'a> {
    version: &'a [u8],
    inputs: Vec<Input<'a>>,
    outputs: Vec<Output<'a>>,
    /// The outputs as serialized, without their count.
    output_bytes: &'a [u8],
    lock_time: &'a [u8],
}

impl<'a> ExtendedTx<'a> {
    fn parse(tx_bytes: &'a [u8]) -> Result<Self, SignerError> {
        let mut reader = Reader {
            bytes: tx_bytes,
            pos: 0,
        };

        let version = reader.take(4)?;
        if version != [1, 0, 0, 0] {
            return Err(SignerError::InvalidTransaction(
                "BSV transactions must be version 1".into(),
            ));
        }
        if !tx_bytes[reader.pos..].starts_with(&EF_MARKER) {
            return Err(SignerError::InvalidTransaction(
                "BSV transactions must be in Extended Format (BRC-30), which adds the amount \
                 and locking script of the output each input spends"
                    .into(),
            ));
        }
        reader.take(EF_MARKER.len())?;

        let input_count = reader.compact_size()?;
        let mut inputs = Vec::new();
        for _ in 0..input_count {
            inputs.push(Input {
                outpoint: reader.take(36)?,
                unlocking_script: reader.take_with_size()?,
                sequence: reader.take(4)?,
                satoshis: reader.uint(8)?,
                locking_script: reader.take_with_size()?,
            });
        }

        let output_count = reader.compact_size()?;
        let outputs_start = reader.pos;
        let mut outputs = Vec::new();
        for _ in 0..output_count {
            outputs.push(Output {
                satoshis: reader.uint(8)?,
                locking_script: reader.take_with_size()?,
            });
        }
        let output_bytes = &tx_bytes[outputs_start..reader.pos];

        let lock_time = reader.take(4)?;
        if reader.pos != tx_bytes.len() {
            return Err(SignerError::InvalidTransaction(format!(
                "{} unexpected bytes after the transaction",
                tx_bytes.len() - reader.pos
            )));
        }
        if inputs.is_empty() || outputs.is_empty() {
            return Err(SignerError::InvalidTransaction(
                "a transaction needs at least one input and one output".into(),
            ));
        }

        let spent: u128 = inputs.iter().map(|i| u128::from(i.satoshis)).sum();
        let sent: u128 = outputs.iter().map(|o| u128::from(o.satoshis)).sum();
        if sent > spent {
            return Err(SignerError::InvalidTransaction(format!(
                "outputs total {sent} satoshis but inputs only provide {spent}"
            )));
        }

        Ok(ExtendedTx {
            version,
            inputs,
            outputs,
            output_bytes,
            lock_time,
        })
    }

    /// Read a transaction that is still to be signed.
    fn parse_unsigned(tx_bytes: &'a [u8]) -> Result<Self, SignerError> {
        let tx = Self::parse(tx_bytes)?;
        match tx
            .inputs
            .iter()
            .position(|i| !i.unlocking_script.is_empty())
        {
            Some(index) => Err(SignerError::InvalidTransaction(format!(
                "input {index} already has an unlocking script; expected an unsigned transaction"
            ))),
            None => Ok(tx),
        }
    }

    /// The hash each input's signature covers, in input order.
    fn signature_hashes(&self) -> Vec<[u8; 32]> {
        let outpoints: Vec<u8> = self
            .inputs
            .iter()
            .flat_map(|i| i.outpoint)
            .copied()
            .collect();
        let sequences: Vec<u8> = self
            .inputs
            .iter()
            .flat_map(|i| i.sequence)
            .copied()
            .collect();
        let outpoints_hash = double_sha256(&outpoints);
        let sequences_hash = double_sha256(&sequences);
        let outputs_hash = double_sha256(self.output_bytes);

        self.inputs
            .iter()
            .map(|input| {
                let mut preimage = Vec::new();
                preimage.extend_from_slice(self.version);
                preimage.extend_from_slice(&outpoints_hash);
                preimage.extend_from_slice(&sequences_hash);
                preimage.extend_from_slice(input.outpoint);
                push_with_size(&mut preimage, input.locking_script);
                preimage.extend_from_slice(&input.satoshis.to_le_bytes());
                preimage.extend_from_slice(input.sequence);
                preimage.extend_from_slice(&outputs_hash);
                preimage.extend_from_slice(self.lock_time);
                preimage.extend_from_slice(&u32::from(SIGHASH_ALL_FORKID).to_le_bytes());
                double_sha256(&preimage)
            })
            .collect()
    }

    /// Serialize in Extended Format with the given unlocking scripts, one per input.
    fn serialize_with(&self, unlocking_scripts: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(self.version);
        out.extend_from_slice(&EF_MARKER);
        encode_compact_size(&mut out, self.inputs.len());
        for (input, unlocking_script) in self.inputs.iter().zip(unlocking_scripts) {
            out.extend_from_slice(input.outpoint);
            push_with_size(&mut out, unlocking_script);
            out.extend_from_slice(input.sequence);
            out.extend_from_slice(&input.satoshis.to_le_bytes());
            push_with_size(&mut out, input.locking_script);
        }
        encode_compact_size(&mut out, self.outputs.len());
        out.extend_from_slice(self.output_bytes);
        out.extend_from_slice(self.lock_time);
        out
    }
}

/// Bounds-checked reader over untrusted transaction bytes.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], SignerError> {
        let slice = self
            .pos
            .checked_add(len)
            .and_then(|end| self.bytes.get(self.pos..end))
            .ok_or_else(|| {
                SignerError::InvalidTransaction("transaction ends unexpectedly".into())
            })?;
        self.pos += len;
        Ok(slice)
    }

    /// Read a little-endian integer of up to 8 bytes.
    fn uint(&mut self, len: usize) -> Result<u64, SignerError> {
        let bytes = self.take(len)?;
        Ok(bytes
            .iter()
            .rev()
            .fold(0, |value, byte| (value << 8) | u64::from(*byte)))
    }

    /// Read a CompactSize. Only the shortest encoding is accepted, so writing the value
    /// back gives the same bytes.
    fn compact_size(&mut self) -> Result<usize, SignerError> {
        let (value, minimum) = match self.uint(1)? {
            0xFD => (self.uint(2)?, 0xFD),
            0xFE => (self.uint(4)?, 0x1_0000),
            0xFF => (self.uint(8)?, 0x1_0000_0000),
            value => (value, 0),
        };
        if value < minimum {
            return Err(SignerError::InvalidTransaction(
                "length is not in its shortest encoding".into(),
            ));
        }
        usize::try_from(value)
            .map_err(|_| SignerError::InvalidTransaction("length is too large".into()))
    }

    fn take_with_size(&mut self) -> Result<&'a [u8], SignerError> {
        let len = self.compact_size()?;
        self.take(len)
    }
}

fn double_sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(data)).into()
}

/// Append `data` preceded by its length as a CompactSize.
fn push_with_size(buf: &mut Vec<u8>, data: &[u8]) {
    encode_compact_size(buf, data.len());
    buf.extend_from_slice(data);
}

fn hash160(data: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(data)).into()
}

/// `OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG`
fn p2pkh_script(pubkey_hash: &[u8; 20]) -> Vec<u8> {
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend_from_slice(pubkey_hash);
    script.extend_from_slice(&[0x88, 0xac]);
    script
}

/// The public key hash a P2PKH locking script pays, or `None` for any other script.
fn p2pkh_hash(script: &[u8]) -> Option<&[u8]> {
    let hash = script
        .strip_prefix(&[0x76, 0xa9, 0x14])?
        .strip_suffix(&[0x88, 0xac])?;
    (hash.len() == 20).then_some(hash)
}

impl ChainSigner for BsvSigner {
    fn chain_type(&self) -> ChainType {
        ChainType::Bsv
    }

    fn curve(&self) -> Curve {
        Curve::Secp256k1
    }

    fn coin_type(&self) -> u32 {
        236
    }

    fn derive_address(&self, private_key: &[u8]) -> Result<String, SignerError> {
        let public_key = Self::signing_key(private_key)?
            .verifying_key()
            .to_encoded_point(true);
        Ok(Self::address(&hash160(public_key.as_bytes())))
    }

    fn sign(&self, private_key: &[u8], message: &[u8]) -> Result<SignOutput, SignerError> {
        if message.len() != 32 {
            return Err(SignerError::InvalidMessage(format!(
                "expected 32-byte hash, got {} bytes",
                message.len()
            )));
        }

        let (signature, recovery_id) = Self::signing_key(private_key)?
            .sign_prehash_recoverable(message)
            .map_err(|e| SignerError::SigningFailed(e.to_string()))?;

        let mut sig_bytes = signature.to_bytes().to_vec();
        sig_bytes.push(recovery_id.to_byte());

        Ok(SignOutput {
            signature: sig_bytes,
            recovery_id: Some(recovery_id.to_byte()),
            public_key: None,
        })
    }

    /// Sign every input of an unsigned Extended Format transaction. The returned
    /// `signature` is the complete signed transaction, also in Extended Format.
    ///
    /// Every input must spend an output locked to this key. If one does not, the
    /// transaction could not be sent as signed here, so nothing is signed.
    fn sign_transaction(
        &self,
        private_key: &[u8],
        tx_bytes: &[u8],
    ) -> Result<SignOutput, SignerError> {
        let tx = ExtendedTx::parse_unsigned(tx_bytes)?;

        let signing_key = Self::signing_key(private_key)?;
        let public_key = signing_key.verifying_key().to_encoded_point(true);
        let own_script = p2pkh_script(&hash160(public_key.as_bytes()));
        if let Some(index) = tx
            .inputs
            .iter()
            .position(|i| i.locking_script != own_script)
        {
            return Err(SignerError::InvalidTransaction(format!(
                "input {index} does not spend an output locked to this wallet's address"
            )));
        }

        let unlocking_scripts = tx
            .signature_hashes()
            .iter()
            .map(|hash| {
                // k256 returns the low-S form the network requires.
                let (signature, _) = signing_key
                    .sign_prehash_recoverable(hash)
                    .map_err(|e| SignerError::SigningFailed(e.to_string()))?;
                let mut checksig = signature.to_der().as_bytes().to_vec();
                checksig.push(SIGHASH_ALL_FORKID);

                // Both items are under 76 bytes, so their length is the push opcode.
                let mut script = vec![checksig.len() as u8];
                script.extend_from_slice(&checksig);
                script.push(public_key.len() as u8);
                script.extend_from_slice(public_key.as_bytes());
                Ok(script)
            })
            .collect::<Result<Vec<_>, SignerError>>()?;

        Ok(SignOutput {
            signature: tx.serialize_with(&unlocking_scripts),
            recovery_id: None,
            public_key: None,
        })
    }

    /// [`BsvSigner::sign_transaction`] already returns the complete transaction.
    fn encode_signed_transaction(
        &self,
        _tx_bytes: &[u8],
        signature: &SignOutput,
    ) -> Result<Vec<u8>, SignerError> {
        ExtendedTx::parse(&signature.signature)?;
        Ok(signature.signature.clone())
    }

    /// Sign a "Bitcoin Signed Message". The signature is 65 bytes: a header that carries
    /// the recovery id for a compressed public key, then r and s.
    fn sign_message(
        &self,
        private_key: &[u8],
        message: &[u8],
        address: Option<&str>,
    ) -> Result<SignOutput, SignerError> {
        self.verify_sign_message_address(private_key, address)?;

        let mut data = b"\x18Bitcoin Signed Message:\n".to_vec();
        push_with_size(&mut data, message);
        let (signature, recovery_id) = Self::signing_key(private_key)?
            .sign_prehash_recoverable(&double_sha256(&data))
            .map_err(|e| SignerError::SigningFailed(e.to_string()))?;

        let mut sig_bytes = vec![31 + recovery_id.to_byte()];
        sig_bytes.extend_from_slice(&signature.to_bytes());

        Ok(SignOutput {
            signature: sig_bytes,
            recovery_id: Some(recovery_id.to_byte()),
            public_key: None,
        })
    }

    /// Net satoshis per address, read from the transaction itself: Extended Format already
    /// carries the outputs being spent. An output that is not P2PKH has no address, so it
    /// is reported under its locking script in hex. The fee is what the effects do not
    /// add back up to.
    ///
    /// Every signature covers all outputs, so payments to other addresses are exact. An
    /// input's amount is covered only by that input's own signature, and signatures from
    /// several requests can be combined, so the wallet's own loss can read too low. It is
    /// never below what the outputs pay to others: outputs above the inputs are refused.
    fn make_transaction_context(
        &self,
        tx_bytes: &[u8],
        _rpc_url: Option<&str>,
    ) -> Result<TransactionContext, SignerError> {
        let tx = ExtendedTx::parse_unsigned(tx_bytes)?;
        let name = |script: &[u8]| match p2pkh_hash(script) {
            Some(hash) => Self::address(hash),
            None => hex::encode(script),
        };

        let mut balances: BTreeMap<String, i128> = BTreeMap::new();
        for input in &tx.inputs {
            *balances.entry(name(input.locking_script)).or_default() -= i128::from(input.satoshis);
        }
        for output in &tx.outputs {
            *balances.entry(name(output.locking_script)).or_default() +=
                i128::from(output.satoshis);
        }

        Ok(TransactionContext {
            effects: balances
                .into_iter()
                .filter(|(_, satoshis)| *satoshis != 0)
                .map(|(address, satoshis)| TransactionEffect {
                    address,
                    diff: vec![(SATOSHI.to_string(), satoshis.to_string())],
                })
                .collect(),
            raw_hex: hex::encode(tx_bytes),
            data: None,
            chain_extra: None,
        })
    }

    fn default_derivation_path(&self, index: u32) -> String {
        format!("m/44'/236'/0'/0/{index}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hd::HdDeriver;
    use crate::mnemonic::Mnemonic;
    use crate::zeroizing::SecretBytes;
    use std::sync::OnceLock;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const ADDRESS: &str = "1K6LZdwpKT5XkEZo2T2kW197aMXYbYMc4f";
    const OTHER_ADDRESS: &str = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";

    // Built and signed with @bsv/sdk 4.3.0 for the account above, and accepted by its
    // script interpreter.
    // One input, a payment and change.
    const ONE_UNSIGNED: &str = "010000000000000000ef01ed2b5d1f8fb891803102035a5fc92451da16b5fa747ff902dfbe598edbcbfb040000000000ffffffff50c30000000000001976a914c674ac8e0534044717c9ee450d5d9f25e243645088ac02409c0000000000001976a914751e76e8199196d454941c45d1b3a323f1433bd688acf9260000000000001976a914c674ac8e0534044717c9ee450d5d9f25e243645088ac00000000";
    const ONE_SIGNED: &str = "010000000000000000ef01ed2b5d1f8fb891803102035a5fc92451da16b5fa747ff902dfbe598edbcbfb04000000006a47304402202e346566b133b02140018a61e4b7611aa438be8c9bab6312cca7ac980cadc64902207980338b22395ee800804280c33a295232c42c9057a2f8f15683d5f1b1b55094412103ded5f2bd986575aa364aafdf80756d8e215752f38a6ab217923a9dc314d37c71ffffffff50c30000000000001976a914c674ac8e0534044717c9ee450d5d9f25e243645088ac02409c0000000000001976a914751e76e8199196d454941c45d1b3a323f1433bd688acf9260000000000001976a914c674ac8e0534044717c9ee450d5d9f25e243645088ac00000000";
    const ONE_TXID: &str = "46407f102e1564a84bdf7a2cb5683ae16768e2e61188e29290c0d35b25a7ab0a";
    // Two inputs; a payment, a data output, a non-P2PKH output and change.
    const TWO_UNSIGNED: &str = "010000000000000000ef02e8e29b95b6c9a147e7f5fd1e9080aa84f43b3b7ed2d0aa1df71e8fc01ea4e6440000000000ffffffff50c30000000000001976a914c674ac8e0534044717c9ee450d5d9f25e243645088ace8e29b95b6c9a147e7f5fd1e9080aa84f43b3b7ed2d0aa1df71e8fc01ea4e6440100000000ffffffff581b0000000000001976a914c674ac8e0534044717c9ee450d5d9f25e243645088ac04409c0000000000001976a914751e76e8199196d454941c45d1b3a323f1433bd688ac000000000000000006006a036f7773e803000000000000035175511c3e0000000000001976a914c674ac8e0534044717c9ee450d5d9f25e243645088ac00000000";
    const TWO_SIGNED: &str = "010000000000000000ef02e8e29b95b6c9a147e7f5fd1e9080aa84f43b3b7ed2d0aa1df71e8fc01ea4e644000000006a47304402202a4d8f83996d8180e3dfa88f29e6e7bd471776f089add725efed9ba5d1ad784502204253bd734450b349fc7aad5f3aa96c98f208d36b9648761b00a2f97dfd10be49412103ded5f2bd986575aa364aafdf80756d8e215752f38a6ab217923a9dc314d37c71ffffffff50c30000000000001976a914c674ac8e0534044717c9ee450d5d9f25e243645088ace8e29b95b6c9a147e7f5fd1e9080aa84f43b3b7ed2d0aa1df71e8fc01ea4e644010000006a47304402201ceb182c0ff42b38355b47d08ab13f2d73214384476fcdffecdb585695010f13022042df92852b1998bf710cee041462473ee21b7dcb6595bbe21c05543f320d26ed412103ded5f2bd986575aa364aafdf80756d8e215752f38a6ab217923a9dc314d37c71ffffffff581b0000000000001976a914c674ac8e0534044717c9ee450d5d9f25e243645088ac04409c0000000000001976a914751e76e8199196d454941c45d1b3a323f1433bd688ac000000000000000006006a036f7773e803000000000000035175511c3e0000000000001976a914c674ac8e0534044717c9ee450d5d9f25e243645088ac00000000";
    const TWO_TXID: &str = "fac507684a653b61ca2c47177de4d27668a7e9e92216029a17a1b69dafa57c2d";

    fn derive(phrase: &str, index: u32) -> SecretBytes {
        let mnemonic = Mnemonic::from_phrase(phrase).unwrap();
        let path = BsvSigner.default_derivation_path(index);
        HdDeriver::derive_from_mnemonic(&mnemonic, "", &path, Curve::Secp256k1).unwrap()
    }

    fn key() -> &'static SecretBytes {
        static KEY: OnceLock<SecretBytes> = OnceLock::new();
        KEY.get_or_init(|| derive(PHRASE, 0))
    }

    fn sign(tx: &[u8]) -> Result<Vec<u8>, SignerError> {
        BsvSigner
            .sign_transaction(key().expose(), tx)
            .map(|output| output.signature)
    }

    fn own_script() -> Vec<u8> {
        let decoded = bs58::decode(ADDRESS)
            .with_check(Some(0))
            .into_vec()
            .unwrap();
        p2pkh_script(decoded[1..].try_into().unwrap())
    }

    /// An unsigned transaction spending outputs `0..` of `parent` to one output.
    fn unsigned_tx(parent: &str, amounts: &[u64], script: &[u8], sent: u64) -> Vec<u8> {
        let mut txid = hex::decode(parent).unwrap();
        txid.reverse();

        let mut tx = vec![1, 0, 0, 0];
        tx.extend_from_slice(&EF_MARKER);
        encode_compact_size(&mut tx, amounts.len());
        for (index, amount) in amounts.iter().enumerate() {
            tx.extend_from_slice(&txid);
            tx.extend_from_slice(&(index as u32).to_le_bytes());
            tx.push(0);
            tx.extend_from_slice(&[0xff; 4]);
            tx.extend_from_slice(&amount.to_le_bytes());
            push_with_size(&mut tx, script);
        }
        tx.push(1);
        tx.extend_from_slice(&sent.to_le_bytes());
        let decoded = bs58::decode(OTHER_ADDRESS)
            .with_check(Some(0))
            .into_vec()
            .unwrap();
        push_with_size(&mut tx, &p2pkh_script(decoded[1..].try_into().unwrap()));
        tx.extend_from_slice(&[0; 4]);
        tx
    }

    fn assert_refused(tx: &[u8], reason: &str) {
        let error = sign(tx).unwrap_err();
        assert!(matches!(error, SignerError::InvalidTransaction(_)));
        assert!(error.to_string().contains(reason), "{error}");
        // A policy never sees a transaction the signer would refuse to read.
        if !reason.contains("wallet's address") {
            assert!(BsvSigner.make_transaction_context(tx, None).is_err());
        }
    }

    #[test]
    fn derives_the_addresses_other_wallets_derive() {
        let legal = "legal winner thank year wave sausage worth useful legal winner thank yellow";
        for (phrase, index, address) in [
            (PHRASE, 0, ADDRESS),
            (PHRASE, 1, "1DhquSu6ky8QQnf88b1d3tRYeUkMLASZg9"),
            (legal, 0, "1JGjCTwutGEevsyASM7CZs7exm52epHx9K"),
            (legal, 1, "1Bcbj5ngcvuvVqZQsoJfWVeQsLV2jsrkC1"),
        ] {
            let derived = BsvSigner
                .derive_address(derive(phrase, index).expose())
                .unwrap();
            assert_eq!(derived, address);
        }
    }

    #[test]
    fn chain_properties() {
        assert_eq!(BsvSigner.chain_type(), ChainType::Bsv);
        assert_eq!(BsvSigner.curve(), Curve::Secp256k1);
        assert_eq!(BsvSigner.coin_type(), 236);
        assert_eq!(BsvSigner.default_derivation_path(3), "m/44'/236'/0'/0/3");
    }

    #[test]
    fn from_chain_id_only_accepts_mainnet() {
        assert!(BsvSigner::from_chain_id("bsv:mainnet").is_ok());
        for chain_id in ["bsv:testnet", "bsv:ttn", "bsv:Mainnet", "bsv:"] {
            assert!(matches!(
                BsvSigner::from_chain_id(chain_id),
                Err(SignerError::UnsupportedChain(_))
            ));
        }
    }

    #[test]
    fn signs_byte_for_byte_like_the_reference_library() {
        for (unsigned, signed, txid) in [
            (ONE_UNSIGNED, ONE_SIGNED, ONE_TXID),
            (TWO_UNSIGNED, TWO_SIGNED, TWO_TXID),
        ] {
            let unsigned = hex::decode(unsigned).unwrap();
            let output = BsvSigner
                .sign_transaction(key().expose(), &unsigned)
                .unwrap();
            assert_eq!(hex::encode(&output.signature), signed);
            assert_eq!(output.recovery_id, None);

            let encoded = BsvSigner
                .encode_signed_transaction(&unsigned, &output)
                .unwrap();
            assert_eq!(encoded, output.signature);
            assert_eq!(BsvSigner::transaction_id(&encoded).unwrap(), txid);
        }
    }

    #[test]
    fn signs_hundreds_of_inputs() {
        // More than 252 inputs, so the count takes the longer CompactSize form.
        let amounts: Vec<u64> = (1000..1300).collect();
        let tx = unsigned_tx(
            "ae4b99c659e8aafc9928006ce8d50f7dc712ea8105f71395a380841fb86db638",
            &amounts,
            &own_script(),
            340_000,
        );
        assert_eq!(
            BsvSigner::transaction_id(&sign(&tx).unwrap()).unwrap(),
            "df163a02bfee50723190b21116a50ed0d33e6510a208842d3d1e66165f724e86"
        );
    }

    #[test]
    fn every_signature_is_low_s() {
        for sent in 1..=64 {
            let signed =
                sign(&unsigned_tx(&"22".repeat(32), &[1000], &own_script(), sent)).unwrap();
            let script = ExtendedTx::parse(&signed).unwrap().inputs[0].unlocking_script;
            let der = &script[1..script[0] as usize];
            let signature = k256::ecdsa::Signature::from_der(der).unwrap();
            assert!(signature.normalize_s().is_none());
        }
    }

    #[test]
    fn refuses_a_plain_transaction() {
        let plain = "0100000001ed2b5d1f8fb891803102035a5fc92451da16b5fa747ff902dfbe598edbcbfb040000000000ffffffff01409c0000000000001976a914751e76e8199196d454941c45d1b3a323f1433bd688ac00000000";
        assert_refused(&hex::decode(plain).unwrap(), "Extended Format");
    }

    #[test]
    fn refuses_an_input_locked_to_someone_else() {
        // The second input belongs to another key, so the first is not signed either.
        let other = hex::encode(p2pkh_script(&[7; 20]));
        let own = hex::encode(own_script());
        let second = TWO_UNSIGNED.match_indices(&own).nth(1).unwrap().0;
        let mut tx = TWO_UNSIGNED.to_string();
        tx.replace_range(second..second + own.len(), &other);
        assert_refused(
            &hex::decode(tx).unwrap(),
            "input 1 does not spend an output locked to this wallet's address",
        );

        // Not P2PKH at all, although it starts like the wallet's own script.
        let mut script = own_script();
        script.push(0x61);
        assert_refused(
            &unsigned_tx(&"22".repeat(32), &[1000], &script, 900),
            "input 0 does not spend an output locked to this wallet's address",
        );
    }

    #[test]
    fn refuses_a_transaction_that_is_already_signed() {
        assert_refused(
            &hex::decode(TWO_SIGNED).unwrap(),
            "input 0 already has an unlocking script",
        );
    }

    #[test]
    fn refuses_a_version_other_than_1() {
        let mut tx = hex::decode(ONE_UNSIGNED).unwrap();
        tx[0] = 2;
        assert_refused(&tx, "version 1");
    }

    #[test]
    fn refuses_outputs_above_inputs() {
        let tx = unsigned_tx(&"22".repeat(32), &[600, 400], &own_script(), 1001);
        assert_refused(
            &tx,
            "outputs total 1001 satoshis but inputs only provide 1000",
        );
    }

    #[test]
    fn refuses_a_transaction_without_inputs_or_outputs() {
        for body in ["0000", "0001e80300000000000000"] {
            let tx = format!("010000000000000000ef{body}00000000");
            assert_refused(&hex::decode(tx).unwrap(), "at least one input");
        }
    }

    #[test]
    fn refuses_malformed_bytes() {
        let valid = hex::decode(TWO_UNSIGNED).unwrap();
        for len in 0..valid.len() {
            assert!(sign(&valid[..len]).is_err(), "accepted {len} bytes");
        }

        let mut longer = valid.clone();
        longer.push(0);
        assert_refused(&longer, "1 unexpected bytes after the transaction");

        // The input count as a three-byte length, then as the largest possible value.
        let mut padded = valid.clone();
        padded.splice(10..11, [0xfd, 0x02, 0x00]);
        assert_refused(&padded, "shortest encoding");
        let mut huge = valid;
        huge.splice(10..11, [0xff; 9]);
        assert_refused(&huge, "transaction ends unexpectedly");
    }

    #[test]
    fn transaction_id_requires_a_signed_transaction() {
        let error = BsvSigner::transaction_id(&hex::decode(TWO_UNSIGNED).unwrap()).unwrap_err();
        assert!(error.to_string().contains("input 0 is not signed"));
    }

    #[test]
    fn policy_effects_come_from_the_transaction() {
        let tx = hex::decode(TWO_UNSIGNED).unwrap();
        let context = BsvSigner.make_transaction_context(&tx, None).unwrap();
        assert!(!BsvSigner.transaction_context_needs_rpc());
        assert_eq!(context.raw_hex, TWO_UNSIGNED);

        // 57,000 in, 15,900 of it back as change. The empty data output moves nothing.
        let effects: Vec<(&str, &str, &str)> = context
            .effects
            .iter()
            .map(|e| {
                (
                    e.address.as_str(),
                    e.diff[0].0.as_str(),
                    e.diff[0].1.as_str(),
                )
            })
            .collect();
        assert_eq!(
            effects,
            [
                (OTHER_ADDRESS, "satoshi", "40000"),
                (ADDRESS, "satoshi", "-41100"),
                ("517551", "satoshi", "1000"),
            ]
        );
    }

    #[test]
    fn signs_messages_like_the_reference_library() {
        for (message, signature) in [
            (
                b"hello bsv".to_vec(),
                "1ff5d37d2b6b0cd84afb03a463fb25f53d2961f799fb2ac37bbab989bf82d0959056a2ed9f3273aa4c5f32fbbe7a408472cab7f9187703c61fbe7ebabc3a6cc7a7",
            ),
            (
                vec![b'B'; 300],
                "1f401e975561f2b2f623555e7ecfd9a422003748d61a8fd5cb28f9ca0f1e5176737f8734658fbb22162794f402179de2ad69a345ad537a04843ac096a78769d454",
            ),
        ] {
            let output = BsvSigner
                .sign_message(key().expose(), &message, Some(ADDRESS))
                .unwrap();
            assert_eq!(hex::encode(&output.signature), signature);
            assert_eq!(output.recovery_id, Some(output.signature[0] - 31));
        }
    }

    #[test]
    fn sign_message_refuses_another_address() {
        assert!(matches!(
            BsvSigner.sign_message(key().expose(), b"hello", Some(OTHER_ADDRESS)),
            Err(SignerError::AddressMismatch)
        ));
    }

    #[test]
    fn sign_needs_a_32_byte_hash() {
        assert!(BsvSigner.sign(key().expose(), b"too short").is_err());
        let output = BsvSigner.sign(key().expose(), &[7; 32]).unwrap();
        assert_eq!(output.signature.len(), 65);
        assert_eq!(output.recovery_id, Some(output.signature[64]));
    }
}
