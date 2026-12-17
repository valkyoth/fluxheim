//! Both signals stream into the same bounded queue-ready owner.
use sanitization::SecretVec;
use std::io;

struct Buffer(SecretVec);

impl io::Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > crate::MAX_EXPORT_BYTES.saturating_sub(self.0.len()) {
            return Err(io::Error::other("OTLP payload too large"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn encode(payload: &impl serde::Serialize) -> serde_json::Result<SecretVec> {
    let mut buffer = Buffer(SecretVec::with_capacity(2048));
    serde_json::to_writer(&mut buffer, payload)?;
    Ok(buffer.0)
}
