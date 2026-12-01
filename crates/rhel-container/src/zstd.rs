//! Feed concatenated and skippable Zstandard frames into one layer tar stream.
use ruzstd::decoding::{
    errors::{FrameDecoderError, ReadFrameHeaderError},
    BlockDecodingStrategy, FrameDecoder,
};
use std::io::{self, BufRead, Read};
pub(crate) struct Frames<R> {
    source: R,
    decoder: FrameDecoder,
    active: bool,
    remaining: usize,
}
impl<R: BufRead> Frames<R> {
    pub fn new(source: R, frame_limit: usize) -> Self {
        let mut decoder = FrameDecoder::new();
        decoder.set_max_window_size(8 << 20);
        Self {
            source,
            decoder,
            active: false,
            remaining: frame_limit,
        }
    }
}
impl<R: BufRead> Read for Frames<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.active {
                if self.decoder.can_collect() > 0 {
                    return self.decoder.read(buf);
                }
                if !self.decoder.is_finished() {
                    self.decoder
                        .decode_blocks(&mut self.source, BlockDecodingStrategy::UptoBlocks(1))
                        .map_err(io::Error::other)?;
                    continue;
                }
                if self
                    .decoder
                    .get_checksum_from_data()
                    .is_some_and(|sum| Some(sum) != self.decoder.get_calculated_checksum())
                {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "zstd checksum"));
                }
                self.active = false;
            }
            if self.source.fill_buf()?.is_empty() {
                return Ok(0);
            }
            self.remaining = self
                .remaining
                .checked_sub(1)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "zstd frame limit"))?;
            match self.decoder.reset(&mut self.source) {
                Ok(()) => self.active = true,
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => {
                    let size = u64::from(length);
                    if io::copy(&mut self.source.by_ref().take(size), &mut io::sink())? != size {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                }
                Err(e) => return Err(io::Error::other(e)),
            }
        }
    }
}
