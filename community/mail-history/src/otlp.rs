// SPDX-License-Identifier: AGPL-3.0-only
//! A deliberately small, bounded decoder for the public OTLP Logs wire interface.
//! It never decodes log bodies, resource attributes or arbitrary nested values.
use crate::{Error, Result};

pub const MAX_RECORDS: usize = 4096;
const MAX_FIELDS: usize = 256;

#[derive(Default, Debug)]
pub struct Record<'a> {
    pub nanos: u64,
    pub name: &'a str,
    pub queue: Option<u64>,
    pub recipient: Option<&'a str>,
    /// Borrowed opt-in attribution; never persisted by the history repository.
    pub message_id: Option<&'a str>,
    pub sender_identity: Option<&'a str>,
    pub envelope_from: Option<&'a str>,
    pub submission_account: Option<u32>,
    pub attribution_recipients: Option<Vec<&'a str>>,
    pub code: Option<u16>,
    pub elapsed_ms: Option<u64>,
    pub trace: &'a [u8],
    pub span: &'a [u8],
}

enum Value<'a> {
    Integer(u64),
    Bytes(&'a [u8]),
}
struct Field<'a> {
    number: u32,
    value: Value<'a>,
}
struct Reader<'a> {
    data: &'a [u8],
    fields: usize,
}
impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, fields: 0 }
    }
    fn varint(&mut self) -> Result<u64> {
        let mut value = 0;
        for shift in (0..70).step_by(7) {
            let (&byte, rest) = self.data.split_first().ok_or(Error::InvalidOtlp)?;
            self.data = rest;
            if shift == 63 && byte > 1 {
                return Err(Error::InvalidOtlp);
            }
            value |= u64::from(byte & 127) << shift;
            if byte < 128 {
                return Ok(value);
            }
        }
        Err(Error::InvalidOtlp)
    }
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let value = self.data.get(..count).ok_or(Error::InvalidOtlp)?;
        self.data = &self.data[count..];
        Ok(value)
    }
    fn next(&mut self) -> Result<Option<Field<'a>>> {
        if self.data.is_empty() {
            return Ok(None);
        }
        self.fields += 1;
        if self.fields > MAX_FIELDS {
            return Err(Error::InvalidOtlp);
        }
        let tag = self.varint()?;
        let number = u32::try_from(tag >> 3).map_err(|_| Error::InvalidOtlp)?;
        if number == 0 || number > 0x1fffffff {
            return Err(Error::InvalidOtlp);
        }
        let value = match tag & 7 {
            0 => Value::Integer(self.varint()?),
            1 => Value::Integer(u64::from_le_bytes(self.take(8)?.try_into().unwrap())),
            2 => {
                let count = usize::try_from(self.varint()?).map_err(|_| Error::InvalidOtlp)?;
                Value::Bytes(self.take(count)?)
            }
            5 => {
                self.take(4)?;
                Value::Integer(0)
            }
            _ => return Err(Error::InvalidOtlp),
        };
        Ok(Some(Field { number, value }))
    }
}
fn text(bytes: &[u8]) -> Result<&str> {
    std::str::from_utf8(bytes).map_err(|_| Error::InvalidOtlp)
}

/// Parse only the fixed envelope depth: request -> resource -> scope -> record.
pub fn decode(data: &[u8]) -> Result<Vec<Record<'_>>> {
    if data.len() > crate::MAX_BODY {
        return Err(Error::TooManyRecords);
    }
    let mut records = Vec::new();
    let mut request = Reader::new(data);
    while let Some(field) = request.next()? {
        if let (1, Value::Bytes(resource)) = (field.number, field.value) {
            let mut resource = Reader::new(resource);
            while let Some(field) = resource.next()? {
                if let (2, Value::Bytes(scope)) = (field.number, field.value) {
                    let mut scope = Reader::new(scope);
                    // A scope may legitimately contain more than 256 records.
                    scope.fields = 0;
                    while !scope.data.is_empty() {
                        scope.fields = 0;
                        let field = scope.next()?.ok_or(Error::InvalidOtlp)?;
                        if let (2, Value::Bytes(record)) = (field.number, field.value) {
                            if records.len() >= MAX_RECORDS {
                                return Err(Error::TooManyRecords);
                            }
                            records.push(decode_record(record)?);
                        }
                    }
                }
            }
        }
    }
    Ok(records)
}
fn decode_record(data: &[u8]) -> Result<Record<'_>> {
    let mut result = Record::default();
    let mut reader = Reader::new(data);
    let mut seen = [false; 13];
    while let Some(field) = reader.next()? {
        let important = matches!(field.number, 1 | 9 | 10 | 12);
        if important && std::mem::replace(&mut seen[field.number as usize], true) {
            return Err(Error::InvalidOtlp);
        }
        match (field.number, field.value) {
            (1, Value::Integer(value)) => result.nanos = value,
            (9, Value::Bytes(value)) if value.len() == 16 => result.trace = value,
            (10, Value::Bytes(value)) if value.len() == 8 => result.span = value,
            (12, Value::Bytes(value)) => {
                result.name = text(value)?;
                if result.name.len() > 128 {
                    return Err(Error::InvalidOtlp);
                }
            }
            (9 | 10 | 12, _) => return Err(Error::InvalidOtlp),
            _ => {} // In particular: discard body, severity and unknown fields.
        }
    }
    // Ignore unrelated records without interpreting their attribute schemas.
    if crate::store::accepted(result.name) {
        let mut reader = Reader::new(data);
        while let Some(field) = reader.next()? {
            if let (6, Value::Bytes(attribute)) = (field.number, field.value) {
                decode_attribute(attribute, &mut result)?;
            }
        }
    }
    if result.name == "queue.authenticated-message-queued" && result.message_id.is_some() {
        let mut reader = Reader::new(data);
        while let Some(field) = reader.next()? {
            if let (6, Value::Bytes(attribute)) = (field.number, field.value)
                && let Some(recipients) = attribution_recipients(attribute)?
            {
                set_once(&mut result.attribution_recipients, recipients)?;
            }
        }
    }
    Ok(result)
}
fn decode_attribute<'a>(data: &'a [u8], result: &mut Record<'a>) -> Result<()> {
    let mut reader = Reader::new(data);
    let mut key = None;
    let mut value = None;
    while let Some(field) = reader.next()? {
        match (field.number, field.value) {
            (1, Value::Bytes(bytes)) if key.is_none() => key = Some(text(bytes)?),
            (2, Value::Bytes(bytes)) if value.is_none() => value = Some(bytes),
            (1 | 2, _) => return Err(Error::InvalidOtlp),
            _ => {}
        }
    }
    let Some(
        key @ ("queueId" | "to" | "code" | "elapsed" | "id" | "from" | "accountId" | "details"),
    ) = key
    else {
        return Ok(());
    };
    if matches!(key, "id" | "from" | "accountId" | "details")
        && result.name != "queue.authenticated-message-queued"
    {
        return Ok(());
    }
    let Some(value) = value else {
        return Err(Error::InvalidOtlp);
    };
    let mut reader = Reader::new(value);
    let Some(field) = reader.next()? else {
        return Ok(());
    };
    if reader.next()?.is_some() {
        return Err(Error::InvalidOtlp);
    }
    match (key, field.number, field.value) {
        ("queueId", 3, Value::Integer(number)) => set_once(&mut result.queue, number)?,
        ("queueId", 1, Value::Bytes(bytes)) => set_once(
            &mut result.queue,
            text(bytes)?.parse().map_err(|_| Error::InvalidOtlp)?,
        )?,
        ("to", 1, Value::Bytes(bytes)) => {
            let address = text(bytes)?;
            if address.len() > 320 {
                return Err(Error::InvalidOtlp);
            }
            set_once(&mut result.recipient, address)?;
        }
        ("code", 3, Value::Integer(number)) if (100..600).contains(&number) => {
            set_once(&mut result.code, number as u16)?
        }
        ("elapsed", 3, Value::Integer(number)) if number <= i64::MAX as u64 => {
            set_once(&mut result.elapsed_ms, number)?
        }
        ("id", 1, Value::Bytes(bytes)) if bytes.len() <= 254 => {
            set_once(&mut result.message_id, text(bytes)?)?
        }
        ("from", 1, Value::Bytes(bytes)) if bytes.len() <= 320 => {
            set_once(&mut result.envelope_from, text(bytes)?)?
        }
        ("accountId", 3, Value::Integer(number)) if number <= u32::MAX as u64 => {
            set_once(&mut result.submission_account, number as u32)?
        }
        ("details", 1, Value::Bytes(bytes)) if bytes.len() <= 64 => {
            set_once(&mut result.sender_identity, text(bytes)?)?
        }
        // Recipient arrays and all complex values remain opaque and unretained.
        ("to", 5, Value::Bytes(_)) => {}
        _ => return Err(Error::InvalidOtlp),
    }
    Ok(())
}
fn attribution_recipients(data: &[u8]) -> Result<Option<Vec<&str>>> {
    let mut reader = Reader::new(data);
    let mut key = None;
    let mut value = None;
    while let Some(field) = reader.next()? {
        match (field.number, field.value) {
            (1, Value::Bytes(bytes)) if key.is_none() => key = Some(text(bytes)?),
            (2, Value::Bytes(bytes)) if value.is_none() => value = Some(bytes),
            (1 | 2, _) => return Err(Error::InvalidOtlp),
            _ => {}
        }
    }
    if key != Some("to") {
        return Ok(None);
    }
    let mut reader = Reader::new(value.ok_or(Error::InvalidOtlp)?);
    let Some(Field {
        number: 5,
        value: Value::Bytes(array),
    }) = reader.next()?
    else {
        return Ok(None);
    };
    if reader.next()?.is_some() {
        return Err(Error::InvalidOtlp);
    }
    let mut array = Reader::new(array);
    let mut recipients = Vec::new();
    while let Some(field) = array.next()? {
        let (1, Value::Bytes(value)) = (field.number, field.value) else {
            return Err(Error::InvalidOtlp);
        };
        let mut value = Reader::new(value);
        let Some(Field {
            number: 1,
            value: Value::Bytes(value_text),
        }) = value.next()?
        else {
            return Err(Error::InvalidOtlp);
        };
        if value.next()?.is_some() || recipients.len() >= 64 || value_text.len() > 320 {
            return Err(Error::InvalidOtlp);
        }
        recipients.push(text(value_text)?);
    }
    Ok(Some(recipients))
}
fn set_once<T>(target: &mut Option<T>, value: T) -> Result<()> {
    if target.replace(value).is_some() {
        return Err(Error::InvalidOtlp);
    }
    Ok(())
}
