//! Bounded V7 envelope reader for full validation.

use std::io::{self, Read, Take};

use byteorder::ReadBytesExt;
use zcash_primitives::transaction::{zip248::BundleType, TxVersion};

use crate::{
    block::MAX_BLOCK_BYTES,
    serialization::{CompactSizeMessage, SerializationError, ZcashDeserialize},
};

/// The active NU8 registry slots for each map, in wire order.
///
/// Every supported type, the only supported variant (zero), and each maximum
/// entry count fit in a single-byte CompactSize. ZIP 233 is not active.
const DELTAS: &[BundleType] = &[
    BundleType::TRANSPARENT,
    BundleType::COINBASE,
    BundleType::SAPLING,
    BundleType::ORCHARD,
    BundleType::IRONWOOD,
    BundleType::FEE,
];
const EFFECTS: &[BundleType] = &[
    BundleType::TRANSPARENT,
    BundleType::COINBASE,
    BundleType::SAPLING,
    BundleType::ORCHARD,
    BundleType::IRONWOOD,
];
const AUTH: &[BundleType] = &[
    BundleType::TRANSPARENT,
    BundleType::SAPLING,
    BundleType::ORCHARD,
    BundleType::IRONWOOD,
];

/// Buffers exactly one V7 envelope under the block-size limit.
///
/// Copying the envelope before invoking the SDK keeps unsupported keys and
/// unfulfilled length claims out of its payload parser. No payload is
/// interpreted here: the SDK validates the buffered transaction and hashes it.
pub(super) fn read_envelope<R: Read>(
    header: [u8; 4],
    reader: R,
) -> Result<Vec<u8>, SerializationError> {
    let mut envelope = Envelope::new(header, reader);
    envelope.read_contents()?;
    Ok(envelope.bytes)
}

struct Envelope<R> {
    reader: Take<R>,
    bytes: Vec<u8>,
}

impl<R: Read> Envelope<R> {
    fn new(header: [u8; 4], reader: R) -> Self {
        Self {
            reader: reader.take(MAX_BLOCK_BYTES - 4),
            bytes: header.to_vec(),
        }
    }

    fn read_contents(&mut self) -> Result<(), SerializationError> {
        // Version group ID, consensus branch ID, expiry height.
        self.read_exact(&mut [0; 12])?;
        TxVersion::read(self.bytes.as_slice())?;

        let mut chunk = [0; 8 * 1024];
        for (allowed, length_prefixed) in [(DELTAS, false), (EFFECTS, true), (AUTH, true)] {
            let count = usize::from(self.read_u8()?);
            if count > allowed.len() {
                return Err(SerializationError::Parse("too many entries in a V7 map"));
            }
            let mut last = None;
            for _ in 0..count {
                let kind = BundleType::from_u64(u64::from(self.read_u8()?));
                if !allowed.contains(&kind) {
                    return Err(SerializationError::Parse("unsupported V7 map bundle type"));
                }
                if self.read_u8()? != 0 {
                    return Err(SerializationError::Parse("unsupported V7 bundle variant"));
                }
                if last.is_some_and(|last| last >= kind) {
                    return Err(SerializationError::Parse("V7 map keys are not increasing"));
                }
                last = Some(kind);

                let mut remaining = if length_prefixed {
                    usize::from(CompactSizeMessage::zcash_deserialize(&mut *self)?)
                } else {
                    8
                };
                if u64::try_from(remaining)? > self.reader.limit() {
                    return Err(SerializationError::Parse(
                        "V7 bundle exceeds the transaction byte limit",
                    ));
                }
                while remaining > 0 {
                    let len = remaining.min(chunk.len());
                    self.read_exact(&mut chunk[..len])?;
                    remaining -= len;
                }
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for Envelope<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.reader.read(buf)?;
        let required = self.bytes.len().saturating_add(read);
        if required > self.bytes.capacity() {
            // Grow only after receiving data, and cap geometric growth at the
            // same block-size limit as the reader.
            let max = usize::try_from(MAX_BLOCK_BYTES).expect("the block size fits in usize");
            let capacity = self
                .bytes
                .capacity()
                .saturating_mul(2)
                .max(required)
                .min(max);
            self.bytes.reserve_exact(capacity - self.bytes.len());
        }
        self.bytes.extend_from_slice(&buf[..read]);
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use zcash_protocol::consensus::BranchId;

    use super::*;
    use crate::transaction::Transaction;

    fn header() -> Vec<u8> {
        let mut wire = Vec::new();
        TxVersion::V7.write(&mut wire).unwrap();
        wire.extend_from_slice(&u32::from(BranchId::Nu8).to_le_bytes());
        wire.extend_from_slice(&0u32.to_le_bytes());
        wire
    }

    #[test]
    fn impossible_map_counts_stop_at_the_count() {
        // Empty earlier maps let the reader reach each map independently.
        for (earlier_maps, count) in [(0, 7), (1, 6), (2, 5), (0, 0xfe)] {
            let mut wire = header();
            wire.extend(std::iter::repeat_n(0, earlier_maps));
            wire.push(count);
            let stop = wire.len();
            wire.extend([0; 64]);

            let mut cursor = Cursor::new(wire);
            assert!(matches!(
                Transaction::zcash_deserialize(&mut cursor),
                Err(SerializationError::Parse("too many entries in a V7 map")),
            ));
            assert_eq!(cursor.position(), u64::try_from(stop).unwrap());
        }
    }

    #[test]
    fn unsupported_map_keys_stop_before_the_payload() {
        for (earlier_maps, kind) in [(0, 6), (1, 5), (2, 1), (1, 99)] {
            let mut wire = header();
            wire.extend(std::iter::repeat_n(0, earlier_maps));
            wire.extend([1, kind]);
            let stop = wire.len();
            wire.extend([0; 64]);

            let mut cursor = Cursor::new(wire);
            assert!(matches!(
                Transaction::zcash_deserialize(&mut cursor),
                Err(SerializationError::Parse("unsupported V7 map bundle type")),
            ));
            assert_eq!(cursor.position(), u64::try_from(stop).unwrap());
        }

        let mut wire = header();
        wire.extend([0, 1, 0, 1]); // no deltas, one effect with an unsupported variant
        let stop = wire.len();
        wire.extend([0; 64]);
        let mut cursor = Cursor::new(wire);
        assert!(matches!(
            Transaction::zcash_deserialize(&mut cursor),
            Err(SerializationError::Parse("unsupported V7 bundle variant")),
        ));
        assert_eq!(cursor.position(), u64::try_from(stop).unwrap());
    }

    #[test]
    fn truncated_payload_only_reserves_bytes_received() {
        let mut wire = header();
        wire.extend([0, 1, 0, 0, 0xfe]); // one transparent effect, four-byte length
        wire.extend(1_900_000u32.to_le_bytes());
        wire.extend([1, 2, 3]);

        let mut envelope = Envelope::new(wire[..4].try_into().unwrap(), &wire[4..]);
        let error = envelope.read_contents().unwrap_err();
        assert!(matches!(
            error,
            SerializationError::Io(error) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
        assert_eq!(envelope.bytes, wire);
        assert!(envelope.bytes.capacity() <= 2 * wire.len());
    }

    #[test]
    fn payload_over_remaining_wire_budget_is_not_read() {
        let mut wire = header();
        wire.extend([0, 1, 0, 0, 0xfe]);
        wire.extend(u32::try_from(MAX_BLOCK_BYTES).unwrap().to_le_bytes());
        let stop = wire.len();
        wire.extend([0; 64]);
        let mut cursor = Cursor::new(wire);
        assert!(matches!(
            Transaction::zcash_deserialize(&mut cursor),
            Err(SerializationError::Parse(
                "V7 bundle exceeds the transaction byte limit"
            )),
        ));
        assert_eq!(cursor.position(), u64::try_from(stop).unwrap());
    }
}
