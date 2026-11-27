//! Tuyau wire protocol: handshake frames + length-delimited CBOR codec.

mod codec;
mod error;
mod frame;

pub use codec::{FrameCodec, read_frame};
pub use error::ProtocolError;
pub use frame::{DataStreamHeader, Hello, HelloResponse, TlsMode};

/// QUIC ALPN advertised by both sides of a Tuyau handshake. A peer of another
/// version fails the handshake.
pub const ALPN: &[u8] = b"tuyau/2";

/// Maximum encoded payload size (excluding the 4-byte length prefix).
pub const MAX_FRAME_SIZE: usize = 64 * 1024;
