use bytes::Bytes;

use super::protocol::{MAX_FLOW_ID, ProtocolError};
pub const UDP_FRAME_DATA: u8 = 0;
pub const UDP_FRAME_FRAGMENT: u8 = 1;
pub const UDP_FRAME_CLOSE: u8 = 2;
pub const UDP_HEADER_LEN: usize = 4;
pub const UDP_FRAGMENT_HEADER_LEN: usize = 12;
pub const UDP_PACKET_MAX: usize = u16::MAX as usize;
const FRAME_TYPE_SHIFT: u32 = 30;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpFragment<P> {
    pub packet_id: u32,
    pub fragment_index: u8,
    pub fragment_count: u8,
    pub total_len: u16,
    pub payload: P,
}

pub type BorrowedUdpFragment<'a> = UdpFragment<&'a [u8]>;
pub type OwnedUdpFragment = UdpFragment<Bytes>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpFrame<'a> {
    Data {
        flow_id: u32,
        payload: &'a [u8],
    },
    Fragment {
        flow_id: u32,
        fragment: BorrowedUdpFragment<'a>,
    },
    Close {
        flow_id: u32,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OwnedUdpFrame {
    Data {
        flow_id: u32,
        payload: Bytes,
    },
    Fragment {
        flow_id: u32,
        fragment: OwnedUdpFragment,
    },
    Close {
        flow_id: u32,
    },
}

pub fn encode_udp_data_header(flow_id: u32) -> Result<[u8; UDP_HEADER_LEN], ProtocolError> {
    Ok(encode_base_word(UDP_FRAME_DATA, flow_id)?.to_be_bytes())
}

pub fn encode_udp_close(flow_id: u32) -> Result<[u8; UDP_HEADER_LEN], ProtocolError> {
    Ok(encode_base_word(UDP_FRAME_CLOSE, flow_id)?.to_be_bytes())
}

pub fn encode_udp_fragment_header(
    flow_id: u32,
    packet_id: u32,
    fragment_index: u8,
    fragment_count: u8,
    total_len: u16,
) -> Result<[u8; UDP_FRAGMENT_HEADER_LEN], ProtocolError> {
    validate_flow_id(flow_id)?;
    validate_packet_id(packet_id)?;
    validate_fragment_metadata(fragment_index, fragment_count, total_len)?;
    let mut output = [0; UDP_FRAGMENT_HEADER_LEN];
    if let Some(base) = output.get_mut(..4) {
        base.copy_from_slice(&encode_base_word(UDP_FRAME_FRAGMENT, flow_id)?.to_be_bytes());
    }
    if let Some(id) = output.get_mut(4..8) {
        id.copy_from_slice(&packet_id.to_be_bytes());
    }
    if let Some(index) = output.get_mut(8) {
        *index = fragment_index;
    }
    if let Some(count) = output.get_mut(9) {
        *count = fragment_count;
    }
    if let Some(len) = output.get_mut(10..12) {
        len.copy_from_slice(&total_len.to_be_bytes());
    }
    Ok(output)
}

pub fn encode_udp_fragments(
    flow_id: u32,
    packet_id: u32,
    payload: &[u8],
    max_datagram_size: usize,
) -> Result<UdpFragments<'_>, ProtocolError> {
    validate_flow_id(flow_id)?;
    validate_packet_id(packet_id)?;
    validate_udp_payload(payload)?;
    if max_datagram_size >= UDP_HEADER_LEN && payload.len() <= max_datagram_size - UDP_HEADER_LEN {
        return Err(ProtocolError::InvalidFlow);
    }
    let fragment_payload_max = max_datagram_size
        .checked_sub(UDP_FRAGMENT_HEADER_LEN)
        .filter(|capacity| *capacity != 0)
        .ok_or(ProtocolError::InvalidFlow)?;
    let fragment_count = payload.len().div_ceil(fragment_payload_max);
    if !(2..=usize::from(u8::MAX)).contains(&fragment_count) {
        return Err(ProtocolError::InvalidFlow);
    }
    Ok(UdpFragments {
        flow_id,
        packet_id,
        payload,
        fragment_payload_max,
        fragment_count: u8::try_from(fragment_count).map_err(|_| ProtocolError::InvalidFlow)?,
        next: 0,
    })
}

pub struct UdpFragments<'a> {
    flow_id: u32,
    packet_id: u32,
    payload: &'a [u8],
    fragment_payload_max: usize,
    fragment_count: u8,
    next: u8,
}

impl Iterator for UdpFragments<'_> {
    type Item = Result<Vec<u8>, ProtocolError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.fragment_count {
            return None;
        }
        let index = self.next;
        self.next += 1;
        let start = usize::from(index) * self.fragment_payload_max;
        let end = self.payload.len().min(start + self.fragment_payload_max);
        let header = match encode_udp_fragment_header(
            self.flow_id,
            self.packet_id,
            index,
            self.fragment_count,
            u16::try_from(self.payload.len()).ok()?,
        ) {
            Ok(header) => header,
            Err(error) => return Some(Err(error)),
        };
        let Some(part) = self.payload.get(start..end) else {
            return Some(Err(ProtocolError::InvalidFlow));
        };
        let mut frame = Vec::with_capacity(UDP_FRAGMENT_HEADER_LEN + part.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(part);
        Some(Ok(frame))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = usize::from(self.fragment_count - self.next);
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for UdpFragments<'_> {}

pub fn decode_udp_frame(input: &[u8]) -> Result<UdpFrame<'_>, ProtocolError> {
    let bytes = input
        .get(..UDP_HEADER_LEN)
        .ok_or(ProtocolError::InvalidFlow)?;
    let word: [u8; 4] = bytes.try_into().map_err(|_| ProtocolError::InvalidFlow)?;
    let base = u32::from_be_bytes(word);
    let frame_type = base >> FRAME_TYPE_SHIFT;
    let flow_id = base & MAX_FLOW_ID;
    validate_flow_id(flow_id)?;
    match frame_type {
        value if value == u32::from(UDP_FRAME_DATA) => {
            let payload = input
                .get(UDP_HEADER_LEN..)
                .ok_or(ProtocolError::InvalidFlow)?;
            validate_udp_payload(payload)?;
            Ok(UdpFrame::Data { flow_id, payload })
        }
        value if value == u32::from(UDP_FRAME_FRAGMENT) => decode_fragment(input, flow_id),
        value if value == u32::from(UDP_FRAME_CLOSE) => {
            if input.len() != UDP_HEADER_LEN {
                return Err(ProtocolError::InvalidFlow);
            }
            Ok(UdpFrame::Close { flow_id })
        }
        _ => Err(ProtocolError::InvalidFlow),
    }
}

pub fn decode_udp_frame_owned(input: Bytes) -> Result<OwnedUdpFrame, ProtocolError> {
    match decode_udp_frame(&input)? {
        UdpFrame::Data { flow_id, .. } => Ok(OwnedUdpFrame::Data {
            flow_id,
            payload: input.slice(UDP_HEADER_LEN..),
        }),
        UdpFrame::Fragment { flow_id, fragment } => Ok(OwnedUdpFrame::Fragment {
            flow_id,
            fragment: OwnedUdpFragment {
                packet_id: fragment.packet_id,
                fragment_index: fragment.fragment_index,
                fragment_count: fragment.fragment_count,
                total_len: fragment.total_len,
                payload: input.slice(UDP_FRAGMENT_HEADER_LEN..),
            },
        }),
        UdpFrame::Close { flow_id } => Ok(OwnedUdpFrame::Close { flow_id }),
    }
}

fn decode_fragment(input: &[u8], flow_id: u32) -> Result<UdpFrame<'_>, ProtocolError> {
    let bytes = input
        .get(..UDP_FRAGMENT_HEADER_LEN)
        .ok_or(ProtocolError::InvalidFlow)?;
    let id_bytes: [u8; 4] = bytes
        .get(4..8)
        .and_then(|v| v.try_into().ok())
        .ok_or(ProtocolError::InvalidFlow)?;
    let packet_id = u32::from_be_bytes(id_bytes);
    validate_packet_id(packet_id)?;
    let index = *bytes.get(8).ok_or(ProtocolError::InvalidFlow)?;
    let count = *bytes.get(9).ok_or(ProtocolError::InvalidFlow)?;
    let len_bytes: [u8; 2] = bytes
        .get(10..12)
        .and_then(|v| v.try_into().ok())
        .ok_or(ProtocolError::InvalidFlow)?;
    let total_len = u16::from_be_bytes(len_bytes);
    validate_fragment_metadata(index, count, total_len)?;
    let payload = input
        .get(UDP_FRAGMENT_HEADER_LEN..)
        .ok_or(ProtocolError::InvalidFlow)?;
    if payload.is_empty()
        || payload.len().saturating_add(usize::from(count) - 1) > usize::from(total_len)
    {
        return Err(ProtocolError::InvalidFlow);
    }
    Ok(UdpFrame::Fragment {
        flow_id,
        fragment: BorrowedUdpFragment {
            packet_id,
            fragment_index: index,
            fragment_count: count,
            total_len,
            payload,
        },
    })
}

fn encode_base_word(frame_type: u8, flow_id: u32) -> Result<u32, ProtocolError> {
    validate_flow_id(flow_id)?;
    if frame_type > UDP_FRAME_CLOSE {
        return Err(ProtocolError::InvalidFlow);
    }
    Ok((u32::from(frame_type) << FRAME_TYPE_SHIFT) | flow_id)
}

fn validate_flow_id(flow_id: u32) -> Result<(), ProtocolError> {
    if flow_id == 0 || flow_id > MAX_FLOW_ID {
        Err(ProtocolError::InvalidFlow)
    } else {
        Ok(())
    }
}

fn validate_packet_id(packet_id: u32) -> Result<(), ProtocolError> {
    if packet_id == 0 {
        Err(ProtocolError::InvalidFlow)
    } else {
        Ok(())
    }
}

pub(crate) fn validate_udp_payload(payload: &[u8]) -> Result<(), ProtocolError> {
    if payload.len() > UDP_PACKET_MAX {
        Err(ProtocolError::InvalidFlow)
    } else {
        Ok(())
    }
}

pub(crate) fn validate_fragment_metadata(
    index: u8,
    count: u8,
    total_len: u16,
) -> Result<(), ProtocolError> {
    if count < 2 || index >= count || total_len == 0 || total_len < u16::from(count) {
        Err(ProtocolError::InvalidFlow)
    } else {
        Ok(())
    }
}
