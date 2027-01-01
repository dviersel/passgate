// SPDX-License-Identifier: GPL-3.0-or-later
//! The SSH wire types (RFC 4251 section 5) the parsers need.

/// Input that does not match the expected layout exactly. It says nothing about
/// the input, so it is always safe to log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("malformed SSH data")]
pub struct Malformed;

/// A reader that never goes past the end and never panics (INV-13).
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self(data)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Malformed> {
        let (head, tail) = self.0.split_at_checked(len).ok_or(Malformed)?;
        self.0 = tail;
        Ok(head)
    }

    pub(crate) fn byte(&mut self) -> Result<u8, Malformed> {
        Ok(self.take(1)?[0])
    }

    /// A boolean, strictly 0 or 1.
    pub(crate) fn boolean(&mut self) -> Result<bool, Malformed> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Malformed),
        }
    }

    pub(crate) fn uint32(&mut self) -> Result<u32, Malformed> {
        let bytes = self.take(4)?.try_into().map_err(|_| Malformed)?;
        Ok(u32::from_be_bytes(bytes))
    }

    /// A length-prefixed byte string.
    pub(crate) fn string(&mut self) -> Result<&'a [u8], Malformed> {
        let len = usize::try_from(self.uint32()?).map_err(|_| Malformed)?;
        self.take(len)
    }

    /// A string that is shown to a person: UTF-8, not empty, and without
    /// characters that could forge lines in a prompt (INV-6).
    pub(crate) fn name(&mut self) -> Result<&'a str, Malformed> {
        let name = std::str::from_utf8(self.string()?).map_err(|_| Malformed)?;
        if name.is_empty() || name.chars().any(breaks_line) {
            return Err(Malformed);
        }
        Ok(name)
    }

    /// Succeeds only when everything was consumed.
    pub(crate) fn finish(self) -> Result<(), Malformed> {
        if self.0.is_empty() { Ok(()) } else { Err(Malformed) }
    }
}

/// Control characters and the Unicode line and paragraph separators.
pub(crate) fn breaks_line(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

/// Appends a length-prefixed byte string. Everything written here is far below
/// the 4 GiB limit of the format.
pub(crate) fn put_string(out: &mut Vec<u8>, value: &[u8]) {
    put_len(out, value.len());
    out.extend_from_slice(value);
}

pub(crate) fn put_len(out: &mut Vec<u8>, len: usize) {
    let len = u32::try_from(len).expect("SSH strings are shorter than 4 GiB");
    out.extend_from_slice(&len.to_be_bytes());
}
