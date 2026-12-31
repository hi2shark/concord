use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use super::*;
use crate::nowhere::morph::MorphCipher;

struct Capture {
    limit: usize,
    vectored: bool,
    scalar_calls: usize,
    vectored_calls: usize,
    bytes: Vec<u8>,
    slice_count: usize,
    payload_addresses: Vec<usize>,
}

impl AsyncWrite for Capture {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.scalar_calls += 1;
        let count = input.len().min(self.limit);
        self.bytes
            .extend_from_slice(input.get(..count).unwrap_or_default());
        Poll::Ready(Ok(count))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        inputs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.vectored_calls += 1;
        self.slice_count = inputs.len();
        self.payload_addresses = inputs
            .iter()
            .skip(1)
            .step_by(2)
            .map(|input| input.as_ptr() as usize)
            .collect();
        let total: usize = inputs.iter().map(|input| input.len()).sum();
        let written = total.min(self.limit);
        let mut left = written;
        for input in inputs {
            let count = input.len().min(left);
            self.bytes
                .extend_from_slice(input.get(..count).unwrap_or_default());
            left -= count;
        }
        Poll::Ready(Ok(written))
    }

    fn is_write_vectored(&self) -> bool {
        self.vectored
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Capture {
    fn new(vectored: bool) -> Self {
        Self {
            limit: usize::MAX,
            vectored,
            scalar_calls: 0,
            vectored_calls: 0,
            bytes: Vec::new(),
            slice_count: 0,
            payload_addresses: Vec::new(),
        }
    }
}

fn state(record: Option<RecordState>, cipher: MorphCipher) -> WriteMorph {
    WriteMorph {
        cipher: TcpCipher::new(cipher, &[7; 32], &[8; 12]).unwrap(),
        record,
        offset: 0,
        buffer: Vec::new(),
    }
}

fn context() -> Context<'static> {
    Context::from_waker(Waker::noop())
}

fn record(payload: usize, fill: u8) -> Vec<u8> {
    let mut input = vec![23, 3, 3];
    input.extend_from_slice(&(payload as u16).to_be_bytes());
    input.resize(input.len() + payload, fill);
    input
}

fn input_slices(records: &[Vec<u8>]) -> Vec<IoSlice<'_>> {
    records.iter().map(|record| IoSlice::new(record)).collect()
}

fn plaintext(records: &[Vec<u8>]) -> Vec<u8> {
    records.iter().flatten().copied().collect()
}

fn expected_wire(records: &[Vec<u8>], cipher: MorphCipher) -> Vec<u8> {
    let mut cipher = TcpCipher::new(cipher, &[7; 32], &[8; 12]).unwrap();
    let mut expected = Vec::new();
    let mut offset = 0;
    for record in records {
        cipher.try_seek(offset).unwrap();
        let mut header = [0; 5];
        cipher
            .try_apply_keystream_b2b(record.get(..5).unwrap(), &mut header)
            .unwrap();
        expected.extend_from_slice(&header);
        expected.extend_from_slice(record.get(5..).unwrap());
        offset += record.len() as u64;
    }
    expected
}

fn record_view(record: &RecordState) -> (usize, usize, bool) {
    (record.header_len, record.payload_left, record.skip_payload)
}

#[test]
fn batches_two_through_four_records_without_copying_payloads() {
    for cipher in [MorphCipher::Aes, MorphCipher::ChaCha] {
        for count in 2..=4 {
            let sizes = [3, 17, 0, 41];
            let records: Vec<_> = (0..count)
                .map(|index| record(sizes.get(index).copied().unwrap(), index as u8 + 1))
                .collect();
            let slices = input_slices(&records);
            let mut inner = Capture::new(true);
            let mut morph = state(Some(RecordState::default()), cipher);
            let written = poll_write_vectored(&mut inner, &mut context(), &slices, &mut morph);
            assert!(matches!(written, Poll::Ready(Ok(n)) if n == plaintext(&records).len()));
            assert_eq!(inner.scalar_calls, 0);
            assert_eq!(inner.vectored_calls, 1);
            assert_eq!(inner.slice_count, count * 2);
            assert_eq!(inner.bytes, expected_wire(&records, cipher));
            assert_eq!(record_view(morph.record.as_ref().unwrap()), (0, 0, false));
            assert_eq!(morph.offset as usize, plaintext(&records).len());
            let expected_addresses: Vec<_> = records
                .iter()
                .map(|record| record.get(5..).unwrap().as_ptr() as usize)
                .collect();
            assert_eq!(inner.payload_addresses, expected_addresses);
        }
    }
}

#[test]
fn caps_batch_at_four_records() {
    let records: Vec<_> = (0..6).map(|index| record(9, index)).collect();
    let slices = input_slices(&records);
    let mut inner = Capture::new(true);
    let mut morph = state(Some(RecordState::default()), MorphCipher::Aes);
    let written = poll_write_vectored(&mut inner, &mut context(), &slices, &mut morph);
    let Some(first_four) = records.get(..4) else {
        panic!("four records");
    };
    assert!(matches!(written, Poll::Ready(Ok(n)) if n == plaintext(first_four).len()));
    assert_eq!(inner.slice_count, 8);
    assert_eq!(inner.bytes, expected_wire(first_four, MorphCipher::Aes));
    assert_eq!(record_view(morph.record.as_ref().unwrap()), (0, 0, false));
}

#[test]
fn partial_vectored_writes_advance_exact_record_state_and_resume() {
    let records = vec![record(7, 1), record(11, 2), record(13, 3)];
    let boundaries = [1, 4, 5, 6, 12, 13, 15, 19, 20, 25, 26, 28, 38];
    for cipher in [MorphCipher::Aes, MorphCipher::ChaCha] {
        for written in boundaries {
            let slices = input_slices(&records);
            let mut inner = Capture::new(true);
            inner.limit = written;
            let mut morph = state(Some(RecordState::default()), cipher);
            let result = poll_write_vectored(&mut inner, &mut context(), &slices, &mut morph);
            assert!(matches!(result, Poll::Ready(Ok(n)) if n == written));
            let expected = expected_wire(&records, cipher);
            assert_eq!(inner.bytes, expected.get(..written).unwrap());
            assert_eq!(morph.offset, written as u64);

            let mut scalar_inner = Capture::new(false);
            let mut scalar = state(Some(RecordState::default()), cipher);
            let plain = plaintext(&records);
            let result = poll_write(
                &mut scalar_inner,
                &mut context(),
                plain.get(..written).unwrap(),
                &mut scalar,
            );
            assert!(matches!(result, Poll::Ready(Ok(n)) if n == written));
            assert_eq!(
                record_view(morph.record.as_ref().unwrap()),
                record_view(scalar.record.as_ref().unwrap())
            );

            let mut resumed_inner = Capture::new(true);
            let remaining = plain.get(written..).unwrap();
            let resume_slices = [IoSlice::new(remaining)];
            let result = poll_write_vectored(
                &mut resumed_inner,
                &mut context(),
                &resume_slices,
                &mut morph,
            );
            assert!(matches!(result, Poll::Ready(Ok(n)) if n == plain.len() - written));
            let mut combined = inner.bytes;
            combined.extend_from_slice(&resumed_inner.bytes);
            assert_eq!(combined, expected_wire(&records, cipher));
            assert_eq!(record_view(morph.record.as_ref().unwrap()), (0, 0, true));
        }
    }
}

#[test]
fn one_complete_record_falls_back_to_scalar_write() {
    let records = vec![record(8, 1)];
    let mut inner = Capture::new(true);
    let mut morph = state(Some(RecordState::default()), MorphCipher::Aes);
    let result = poll_write_vectored(
        &mut inner,
        &mut context(),
        &input_slices(&records),
        &mut morph,
    );
    assert!(matches!(result, Poll::Ready(Ok(13))));
    assert_eq!((inner.scalar_calls, inner.vectored_calls), (1, 0));
    assert_eq!(inner.bytes, expected_wire(&records, MorphCipher::Aes));
}

#[test]
fn incomplete_or_non_skipped_second_record_falls_back_to_scalar_write() {
    let records = [record(8, 1), record(8, 2)];
    for replacement in [vec![23, 3, 3, 0, 9, 1], vec![22, 3, 3, 0, 8, 1, 2]] {
        let mut inputs = records.clone();
        *inputs.get_mut(1).unwrap() = replacement;
        let mut inner = Capture::new(true);
        let mut morph = state(Some(RecordState::default()), MorphCipher::Aes);
        let result = poll_write_vectored(
            &mut inner,
            &mut context(),
            &input_slices(&inputs),
            &mut morph,
        );
        assert!(matches!(result, Poll::Ready(Ok(13))));
        assert_eq!((inner.scalar_calls, inner.vectored_calls), (1, 0));
        let Some(first) = records.first() else {
            panic!("record");
        };
        assert_eq!(
            inner.bytes,
            expected_wire(std::slice::from_ref(first), MorphCipher::Aes)
        );
    }
}

#[test]
fn mid_record_and_full_morph_fall_back_to_scalar_write() {
    let records = vec![record(8, 1), record(8, 2)];
    let slices = input_slices(&records);
    for mid_record in [false, true] {
        let mut inner = Capture::new(true);
        let mut morph = state(
            if mid_record {
                Some(RecordState {
                    header_len: 2,
                    ..RecordState::default()
                })
            } else {
                None
            },
            MorphCipher::Aes,
        );
        let result = poll_write_vectored(&mut inner, &mut context(), &slices, &mut morph);
        assert!(matches!(result, Poll::Ready(Ok(13))));
        assert_eq!((inner.scalar_calls, inner.vectored_calls), (1, 0));
        assert_eq!(morph.offset, 13);
    }
}

#[test]
fn unsupported_inner_vectoring_falls_back_to_scalar_write() {
    let records = vec![record(8, 1), record(8, 2)];
    let mut inner = Capture::new(false);
    let mut morph = state(Some(RecordState::default()), MorphCipher::Aes);
    let result = poll_write_vectored(
        &mut inner,
        &mut context(),
        &input_slices(&records),
        &mut morph,
    );
    assert!(matches!(result, Poll::Ready(Ok(13))));
    assert_eq!((inner.scalar_calls, inner.vectored_calls), (1, 0));
}

#[test]
fn empty_slices_do_not_hide_the_first_record() {
    let records = [record(8, 1), record(8, 2)];
    let slices = vec![
        IoSlice::new(&[]),
        IoSlice::new(records.first().unwrap()),
        IoSlice::new(records.get(1).unwrap()),
    ];
    let mut inner = Capture::new(true);
    let mut morph = state(Some(RecordState::default()), MorphCipher::Aes);
    let result = poll_write_vectored(&mut inner, &mut context(), &slices, &mut morph);
    assert!(matches!(result, Poll::Ready(Ok(26))));
    assert_eq!(inner.vectored_calls, 1);
    assert_eq!(inner.slice_count, 4);
}

#[test]
fn stream_and_write_half_report_and_use_core_vectoring() {
    let records = vec![record(8, 1), record(8, 2)];
    let slices = input_slices(&records);
    let mut stream = MorphTcpStream {
        inner: Capture::new(true),
        morph: Some(TcpMorph {
            read_cipher: TcpCipher::new(MorphCipher::Aes, &[7; 32], &[8; 12]).unwrap(),
            write: state(Some(RecordState::default()), MorphCipher::Aes),
            read_record: Some(RecordState::default()),
            read_offset: 0,
        }),
    };
    assert!(stream.is_write_vectored());
    let result = Pin::new(&mut stream).poll_write_vectored(&mut context(), &slices);
    assert!(matches!(result, Poll::Ready(Ok(26))));
    assert_eq!(stream.morph.as_ref().unwrap().write.offset, 26);

    let mut half = MorphWriteHalf {
        inner: Box::new(Capture::new(true)),
        write: state(Some(RecordState::default()), MorphCipher::Aes),
    };
    assert!(half.is_write_vectored());
    let result = Pin::new(&mut half).poll_write_vectored(&mut context(), &slices);
    assert!(matches!(result, Poll::Ready(Ok(26))));
    assert_eq!(half.write.offset, 26);
    assert_eq!(
        record_view(half.write.record.as_ref().unwrap()),
        (0, 0, false)
    );

    half.write.record = None;
    assert!(!half.is_write_vectored());
    stream.morph.as_mut().unwrap().write.record = None;
    assert!(!stream.is_write_vectored());
}

#[test]
fn unmorphed_stream_delegates_vectoring_to_the_inner_writer() {
    for vectored in [false, true] {
        let stream = MorphTcpStream {
            inner: Capture::new(vectored),
            morph: None,
        };
        assert_eq!(stream.is_write_vectored(), vectored);
    }
}

#[test]
fn scalar_partial_write_advances_through_headers_and_payloads() {
    let input = [record(8, 1), record(8, 2)].concat();
    for written in [2, 5, 7, 13, 19, 25] {
        let mut inner = Capture::new(false);
        inner.limit = written;
        let mut morph = state(Some(RecordState::default()), MorphCipher::Aes);
        let result = poll_write(&mut inner, &mut context(), &input, &mut morph);
        assert!(matches!(result, Poll::Ready(Ok(n)) if n == written));
        assert_eq!(morph.offset, written as u64);
        let mut reference = RecordState::default();
        reference.advance_written(input.get(..written).unwrap());
        assert_eq!(
            record_view(morph.record.as_ref().unwrap()),
            record_view(&reference)
        );
    }
}

#[test]
fn zero_length_vectored_write_is_ready_without_touching_inner() {
    let mut inner = Capture::new(true);
    let mut morph = state(Some(RecordState::default()), MorphCipher::Aes);
    let result = poll_write_vectored(&mut inner, &mut context(), &[], &mut morph);
    assert!(matches!(result, Poll::Ready(Ok(0))));
    assert_eq!((inner.scalar_calls, inner.vectored_calls), (0, 0));
    assert_eq!(morph.offset, 0);
}
