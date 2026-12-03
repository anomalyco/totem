//! The pure Companion Link framing codec.
//!
//! A Companion Link connection carries length-prefixed frames. This module owns exactly that
//! much: a four-byte header — one frame-type byte followed by a 24-bit big-endian payload length
//! — and the payload bytes, which [`crate::companion`] turns into control messages.
//!
//! Nothing here opens a connection: [`encode_frame`] produces the bytes a shell writes and
//! [`decode_frames`] reads whatever complete frames a shell has buffered so far, so a recorded
//! capture replays through the same functions a live connection uses.
//!
//! # Bounds
//!
//! A frame declaring more than [`MAX_FRAME_PAYLOAD`] bytes is refused before any allocation, and
//! [`decode_frames`] stops after [`MAX_FRAMES`] frames so one buffer cannot turn into unbounded
//! work. An incomplete tail is *not* an error: it is simply left unconsumed, which is what lets a
//! shell feed a stream in arbitrary chunks.
//!
//! # Example
//!
//! ```
//! use totem_adapter_appletv::frame::{decode_frames, encode_frame, FrameError};
//!
//! let first = encode_frame(1, b"one")?;
//! let second = encode_frame(2, b"two")?;
//! let mut stream = first.clone();
//! stream.extend_from_slice(&second);
//! stream.extend_from_slice(&[0x01, 0x00]); // the start of a third frame
//!
//! let (frames, consumed) = decode_frames(&stream)?;
//! assert_eq!(frames.len(), 2);
//! assert_eq!(frames[0].payload, b"one");
//! assert_eq!(frames[1].frame_type, 2);
//! assert_eq!(consumed, first.len() + second.len(), "the partial tail is left alone");
//! # Ok::<(), FrameError>(())
//! ```

use std::fmt;

/// Length of the fixed frame header: one type byte plus a 24-bit length.
pub const FRAME_HEADER_LEN: usize = 4;
/// Number of bytes the length field occupies.
pub const LENGTH_BYTES: usize = 3;
/// Largest payload one frame may declare, in bytes.
pub const MAX_FRAME_PAYLOAD: usize = 64 * 1024;
/// Largest number of frames one buffer is decoded into.
pub const MAX_FRAMES: usize = 64;
/// Largest value the 24-bit length field can express.
pub const MAX_DECLARED_LENGTH: usize = 0x00FF_FFFF;

/// One framed payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// The frame-type byte from the header.
    pub frame_type: u8,
    /// The payload, exactly as long as the header declared.
    pub payload: Vec<u8>,
}

/// Everything that can go wrong framing or unframing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// More bytes are needed before a frame can be read.
    Incomplete {
        /// Total bytes the frame needs, header included.
        needed: usize,
    },
    /// The header declares a payload larger than [`MAX_FRAME_PAYLOAD`].
    PayloadTooLarge {
        /// The cap that was exceeded.
        limit: usize,
        /// The length the header declared.
        declared: usize,
    },
    /// One buffer decoded into more than [`MAX_FRAMES`] frames.
    TooManyFrames {
        /// The cap that was exceeded.
        limit: usize,
    },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete { needed } => write!(f, "frame needs {needed} bytes"),
            Self::PayloadTooLarge { limit, declared } => write!(
                f,
                "frame declares {declared} bytes, more than the {limit} byte cap"
            ),
            Self::TooManyFrames { limit } => {
                write!(f, "buffer holds more than {limit} frames")
            }
        }
    }
}

/// Encodes one frame.
///
/// # Errors
///
/// [`FrameError::PayloadTooLarge`] when the payload is longer than [`MAX_FRAME_PAYLOAD`].
pub fn encode_frame(frame_type: u8, payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err(FrameError::PayloadTooLarge {
            limit: MAX_FRAME_PAYLOAD,
            declared: payload.len(),
        });
    }

    let len = payload.len();
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + len);
    out.push(frame_type);
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes the first complete frame in `bytes`, with the number of bytes it consumed.
///
/// # Errors
///
/// [`FrameError::Incomplete`] when the buffer does not yet hold a whole frame, and
/// [`FrameError::PayloadTooLarge`] when the header declares more than [`MAX_FRAME_PAYLOAD`].
pub fn decode_frame(bytes: &[u8]) -> Result<(Frame, usize), FrameError> {
    if bytes.len() < FRAME_HEADER_LEN {
        return Err(FrameError::Incomplete {
            needed: FRAME_HEADER_LEN,
        });
    }

    let declared =
        (usize::from(bytes[1]) << 16) | (usize::from(bytes[2]) << 8) | usize::from(bytes[3]);
    if declared > MAX_FRAME_PAYLOAD {
        return Err(FrameError::PayloadTooLarge {
            limit: MAX_FRAME_PAYLOAD,
            declared,
        });
    }

    let needed = FRAME_HEADER_LEN + declared;
    if bytes.len() < needed {
        return Err(FrameError::Incomplete { needed });
    }

    Ok((
        Frame {
            frame_type: bytes[0],
            payload: bytes[FRAME_HEADER_LEN..needed].to_vec(),
        },
        needed,
    ))
}

/// Decodes every complete frame in `bytes`, with the number of bytes consumed.
///
/// An incomplete trailing frame is left unconsumed rather than reported, so a shell can call this
/// after every read and keep the remainder for the next one.
///
/// # Errors
///
/// [`FrameError::PayloadTooLarge`] for a frame whose header overstates its payload, and
/// [`FrameError::TooManyFrames`] when the buffer holds more than [`MAX_FRAMES`] frames.
pub fn decode_frames(bytes: &[u8]) -> Result<(Vec<Frame>, usize), FrameError> {
    let mut frames: Vec<Frame> = Vec::new();
    let mut consumed = 0usize;

    while bytes.len() - consumed >= FRAME_HEADER_LEN {
        match decode_frame(&bytes[consumed..]) {
            Ok((frame, used)) => {
                if frames.len() == MAX_FRAMES {
                    return Err(FrameError::TooManyFrames { limit: MAX_FRAMES });
                }
                frames.push(frame);
                consumed += used;
            }
            Err(FrameError::Incomplete { .. }) => break,
            Err(other) => return Err(other),
        }
    }

    Ok((frames, consumed))
}

impl std::error::Error for FrameError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_round_trips() {
        for (frame_type, payload) in [
            (0u8, Vec::new()),
            (1, b"one".to_vec()),
            (255, vec![0xAB; 300]),
        ] {
            let bytes = encode_frame(frame_type, &payload).expect("frame encodes");
            assert_eq!(bytes.len(), FRAME_HEADER_LEN + payload.len());
            let (frame, consumed) = decode_frame(&bytes).expect("frame decodes");
            assert_eq!(frame.frame_type, frame_type);
            assert_eq!(frame.payload, payload);
            assert_eq!(consumed, bytes.len());
        }
    }

    #[test]
    fn the_header_is_one_type_byte_and_a_24_bit_length() {
        let bytes = encode_frame(0x07, &[0u8; 0x0102]).expect("frame encodes");
        assert_eq!(bytes[0], 0x07);
        assert_eq!(&bytes[1..4], &[0x00, 0x01, 0x02]);
    }

    #[test]
    fn an_oversized_payload_is_refused_on_both_sides() {
        let payload = vec![0u8; MAX_FRAME_PAYLOAD + 1];
        assert_eq!(
            encode_frame(1, &payload),
            Err(FrameError::PayloadTooLarge {
                limit: MAX_FRAME_PAYLOAD,
                declared: MAX_FRAME_PAYLOAD + 1,
            })
        );

        // A header may declare up to the 24-bit maximum; the cap refuses it before allocating.
        let hostile = [0x01, 0xFF, 0xFF, 0xFF];
        assert_eq!(
            decode_frame(&hostile),
            Err(FrameError::PayloadTooLarge {
                limit: MAX_FRAME_PAYLOAD,
                declared: MAX_DECLARED_LENGTH,
            })
        );
    }

    #[test]
    fn an_incomplete_frame_asks_for_more_bytes() {
        assert_eq!(
            decode_frame(&[0x01, 0x00]),
            Err(FrameError::Incomplete {
                needed: FRAME_HEADER_LEN
            })
        );
        assert_eq!(
            decode_frame(&[0x01, 0x00, 0x00, 0x05, 0xAA]),
            Err(FrameError::Incomplete { needed: 9 })
        );
    }

    #[test]
    fn a_stream_decodes_into_frames_and_leaves_the_tail() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&encode_frame(1, b"one").expect("first"));
        stream.extend_from_slice(&encode_frame(2, b"").expect("second"));
        stream.extend_from_slice(&[0x03, 0x00, 0x00, 0x04, 0xAA]); // a partial third

        let (frames, consumed) = decode_frames(&stream).expect("stream decodes");
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].payload, b"one");
        assert_eq!(frames[1].frame_type, 2);
        assert!(frames[1].payload.is_empty());
        assert_eq!(consumed, 11);

        // Feeding only the tail yields nothing and consumes nothing.
        let (frames, consumed) = decode_frames(&stream[consumed..]).expect("tail decodes");
        assert!(frames.is_empty());
        assert_eq!(consumed, 0);
    }

    #[test]
    fn a_buffer_of_many_frames_is_capped() {
        let mut stream = Vec::new();
        for _ in 0..(MAX_FRAMES + 1) {
            stream.extend_from_slice(&encode_frame(1, b"x").expect("frame"));
        }
        assert_eq!(
            decode_frames(&stream),
            Err(FrameError::TooManyFrames { limit: MAX_FRAMES })
        );

        let mut allowed = Vec::new();
        for _ in 0..MAX_FRAMES {
            allowed.extend_from_slice(&encode_frame(1, b"x").expect("frame"));
        }
        let (frames, consumed) = decode_frames(&allowed).expect("exactly the cap is fine");
        assert_eq!(frames.len(), MAX_FRAMES);
        assert_eq!(consumed, allowed.len());
    }

    #[test]
    fn a_hostile_header_stops_a_stream_without_allocating() {
        let mut stream = encode_frame(1, b"one").expect("first");
        stream.extend_from_slice(&[0x02, 0xFF, 0xFF, 0xFF]);
        assert!(matches!(
            decode_frames(&stream),
            Err(FrameError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn errors_describe_themselves() {
        for error in [
            FrameError::Incomplete { needed: 4 },
            FrameError::PayloadTooLarge {
                limit: 1,
                declared: 2,
            },
            FrameError::TooManyFrames { limit: 1 },
        ] {
            assert!(!error.to_string().is_empty(), "{error:?}");
        }
    }
}
