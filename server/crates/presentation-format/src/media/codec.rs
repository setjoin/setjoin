//! Bounded header preflight, not a decoder. MIME selects a parser, never a codec.
use super::{Codec, MediaError, MAX_MEDIA_PART_BYTES};
use MediaError::{UnknownCodec, Unplayable};

type Result<T> = std::result::Result<T, MediaError>;

pub(super) fn probe(mime: &str, bytes: &[u8]) -> Result<(Codec, u64)> {
    if bytes.len() > MAX_MEDIA_PART_BYTES {
        return Err(MediaError::PartTooLarge);
    }
    match mime {
        "audio/wav" | "audio/x-wav" | "audio/wave" => wav(bytes),
        "video/mp4" | "audio/mp4" => mp4(bytes, mime == "video/mp4"),
        _ => Err(UnknownCodec),
    }
}

fn field<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N]> {
    data.get(offset..)
        .and_then(|tail| tail.first_chunk())
        .copied()
        .ok_or(Unplayable)
}

fn wav(data: &[u8]) -> Result<(Codec, u64)> {
    if &field::<4>(data, 0)? != b"RIFF"
        || &field::<4>(data, 8)? != b"WAVE"
        || u32::from_le_bytes(field(data, 4)?) as usize != data.len() - 8
    {
        return Err(Unplayable);
    }
    let mut rest = &data[12..];
    let mut format = None;
    let mut samples = None;
    while !rest.is_empty() {
        let tag = field::<4>(rest, 0)?;
        let size = u32::from_le_bytes(field(rest, 4)?) as usize;
        let value = rest[8..].get(..size).ok_or(Unplayable)?;
        match &tag {
            b"fmt " if format.is_none() => format = Some(value),
            b"data" if samples.is_none() => samples = Some(size),
            b"fmt " | b"data" => return Err(Unplayable),
            _ => {}
        }
        rest = rest.get(8 + size + (size & 1)..).ok_or(Unplayable)?;
    }
    let fmt = format.ok_or(Unplayable)?;
    let size = samples.ok_or(Unplayable)?;
    if u16::from_le_bytes(field(fmt, 0)?) != 1 {
        return Err(UnknownCodec);
    }
    let channels = u16::from_le_bytes(field(fmt, 2)?);
    let rate = u32::from_le_bytes(field(fmt, 4)?);
    let bytes_per_second = u32::from_le_bytes(field(fmt, 8)?);
    let align = u16::from_le_bytes(field(fmt, 12)?);
    let bits = u16::from_le_bytes(field(fmt, 14)?);
    if !matches!(channels, 1 | 2)
        || !matches!(bits, 8 | 16 | 24 | 32)
        || !(8000..=192000).contains(&rate)
        || align != channels * (bits / 8)
        || bytes_per_second != rate * u32::from(align)
        || !size.is_multiple_of(align as usize)
    {
        return Err(Unplayable);
    }
    Ok((Codec::PcmWav, millis(size as u64, bytes_per_second)?))
}

fn millis(ticks: u64, scale: u32) -> Result<u64> {
    ticks
        .checked_mul(1000)
        .and_then(|n| n.checked_div(u64::from(scale)))
        .filter(|ms| *ms > 0)
        .ok_or(Unplayable)
}

fn be32(data: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_be_bytes(field(data, offset)?))
}

struct Atom<'a> {
    tag: [u8; 4],
    offset: usize,
    body: &'a [u8],
}

// Only visit known container levels. Never search payloads for codec strings.
fn boxes(data: &[u8]) -> Result<Vec<Atom<'_>>> {
    let mut atoms = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let size = be32(rest, 0)? as usize;
        if size < 8 || size > rest.len() || atoms.len() >= 4096 {
            return Err(Unplayable);
        }
        atoms.push(Atom {
            tag: field(rest, 4)?,
            offset: data.len() - rest.len() + 8,
            body: &rest[8..size],
        });
        rest = &rest[size..];
    }
    Ok(atoms)
}

fn one<'a>(atoms: &[Atom<'a>], tag: &[u8; 4]) -> Result<&'a [u8]> {
    let mut found = atoms.iter().filter(|a| a.tag == *tag);
    let body = found.next().ok_or(Unplayable)?.body;
    if found.next().is_some() {
        return Err(Unplayable);
    }
    Ok(body)
}

fn single_entry(data: &[u8]) -> Result<Atom<'_>> {
    if be32(data, 0)? != 0 || be32(data, 4)? != 1 {
        return Err(Unplayable);
    }
    let mut entries = boxes(&data[8..])?;
    if entries.len() != 1 {
        return Err(Unplayable);
    }
    entries.pop().ok_or(Unplayable)
}

fn mp4(data: &[u8], video: bool) -> Result<(Codec, u64)> {
    let top = boxes(data)?;
    let brands = one(&top, b"ftyp")?;
    if brands.len() < 8
        || !brands.len().is_multiple_of(4)
        || !brands.as_chunks::<4>().0.iter().enumerate().any(|(i, b)| {
            i != 1 && matches!(b, b"isom" | b"iso2" | b"mp41" | b"mp42" | b"M4A " | b"avc1")
        })
    {
        return Err(Unplayable);
    }
    let mdat = one(&top, b"mdat")?;
    let offset = top
        .iter()
        .find(|a| &a.tag == b"mdat")
        .ok_or(Unplayable)?
        .offset;
    let movie = boxes(one(&top, b"moov")?)?;
    let header = one(&movie, b"mvhd")?;
    let duration = match header.first() {
        Some(0) => millis(u64::from(be32(header, 16)?), be32(header, 12)?)?,
        Some(1) => millis(u64::from_be_bytes(field(header, 24)?), be32(header, 20)?)?,
        _ => return Err(Unplayable),
    };
    let mut has_video = false;
    let mut has_audio = false;
    for track in movie.iter().filter(|a| &a.tag == b"trak") {
        let media = boxes(one(&boxes(track.body)?, b"mdia")?)?;
        let handler = field::<4>(one(&media, b"hdlr")?, 8)?;
        let info = boxes(one(&media, b"minf")?)?;
        let refs = boxes(one(&info, b"dinf")?)?;
        let entry = single_entry(one(&refs, b"dref")?)?;
        // A local MP4 can itself refer to an external URL.
        if &entry.tag != b"url " || entry.body != [0, 0, 0, 1] {
            return Err(MediaError::ExternalOrLinked);
        }
        let table = boxes(one(&info, b"stbl")?)?;
        let sample = single_entry(one(&table, b"stsd")?)?;
        if field::<2>(sample.body, 6)? != [0, 1] {
            return Err(Unplayable);
        }
        match (&handler, &sample.tag) {
            (b"vide", b"avc1") if !has_video => {
                if field::<2>(sample.body, 24)? == [0; 2] || field::<2>(sample.body, 26)? == [0; 2]
                {
                    return Err(Unplayable);
                }
                let config = boxes(sample.body.get(78..).ok_or(Unplayable)?)?;
                avc(one(&config, b"avcC")?)?;
                has_video = true;
            }
            (b"soun", b"mp4a") if !has_audio => {
                let config = boxes(sample.body.get(28..).ok_or(Unplayable)?)?;
                aac(one(&config, b"esds")?)?;
                has_audio = true;
            }
            _ => return Err(UnknownCodec),
        }
        check_samples(&table, offset, mdat.len())?;
    }
    let codec = match (video, has_video, has_audio) {
        (true, true, aac_lc_audio) => Codec::H264 { aac_lc_audio },
        (false, false, true) => Codec::AacLc,
        _ => return Err(Unplayable),
    };
    Ok((codec, duration))
}

fn rows<const N: usize>(data: &[u8], limit: usize) -> Result<&[[u8; N]]> {
    let count = be32(data, 4)? as usize;
    if count == 0 || count > limit || data.len() != 8 + N * count {
        return Err(Unplayable);
    }
    Ok(data[8..].as_chunks::<N>().0)
}

// Cross-check the time, size and chunk maps. Each chunk must fit completely
// in the local mdat, including its last sample.
fn check_samples(table: &[Atom<'_>], offset: usize, len: usize) -> Result<()> {
    let sizes = one(table, b"stsz")?;
    let fixed = be32(sizes, 4)? as usize;
    let count = be32(sizes, 8)? as usize;
    if count == 0
        || count > len
        || count > 1_000_000
        || sizes.len() != if fixed == 0 { 12 + count * 4 } else { 12 }
    {
        return Err(Unplayable);
    }
    let mut timed = 0u64;
    for run in rows::<8>(one(table, b"stts")?, count)? {
        let samples = be32(run, 0)?;
        if samples == 0 || be32(run, 4)? == 0 {
            return Err(Unplayable);
        }
        timed += u64::from(samples);
    }
    if timed != count as u64 {
        return Err(Unplayable);
    }
    let chunks = rows::<4>(one(table, b"stco")?, count)?;
    let mappings = rows::<12>(one(table, b"stsc")?, chunks.len())?;
    let mut runs = mappings.iter().copied().peekable();
    let mut sample = 0;
    let mut previous_end = offset;
    let mut per_chunk = 0;
    for (index, chunk) in chunks.iter().enumerate() {
        if let Some(run) = runs.peek() {
            if be32(run, 0)? as usize == index + 1 {
                per_chunk = be32(run, 4)? as usize;
                if be32(run, 8)? != 1 {
                    return Err(Unplayable);
                }
                runs.next();
            }
        }
        let mut address = be32(chunk, 0)? as usize;
        if address < previous_end || per_chunk == 0 || per_chunk > count - sample {
            return Err(Unplayable);
        }
        for _ in 0..per_chunk {
            let size = if fixed == 0 {
                be32(sizes, 12 + sample * 4)? as usize
            } else {
                fixed
            };
            address = address.checked_add(size).ok_or(Unplayable)?;
            if size == 0 || address > offset + len {
                return Err(Unplayable);
            }
            sample += 1;
        }
        previous_end = address;
    }
    if sample != count || runs.next().is_some() {
        return Err(Unplayable);
    }
    Ok(())
}

fn avc(config: &[u8]) -> Result<()> {
    if config.first() != Some(&1)
        || !matches!(config.get(1), Some(66 | 77 | 88 | 100))
        || config.get(4) != Some(&255)
    {
        return Err(UnknownCodec);
    }
    let mut rest = config.get(5..).ok_or(Unplayable)?;
    for (mask, kind) in [(31, 7), (255, 8)] {
        let count = *rest.first().ok_or(Unplayable)? & mask;
        if count == 0 {
            return Err(Unplayable);
        }
        rest = &rest[1..];
        for _ in 0..count {
            let len = u16::from_be_bytes(field(rest, 0)?) as usize;
            if len < 2 || *rest.get(2).ok_or(Unplayable)? & 31 != kind {
                return Err(Unplayable);
            }
            rest = rest.get(2 + len..).ok_or(Unplayable)?;
        }
    }
    Ok(())
}

// MPEG-4 descriptors have a variable-length size (up to four 7-bit groups).
fn descriptor(data: &[u8], tag: u8) -> Result<&[u8]> {
    if data.first() != Some(&tag) {
        return Err(UnknownCodec);
    }
    let mut size = 0;
    for (i, byte) in data.iter().enumerate().skip(1).take(4) {
        size = (size << 7) | usize::from(byte & 127);
        if byte & 128 == 0 {
            return data[i + 1..].get(..size).ok_or(Unplayable);
        }
    }
    Err(Unplayable)
}

fn aac(esds: &[u8]) -> Result<()> {
    let es = descriptor(esds.get(4..).ok_or(Unplayable)?, 3)?;
    if *es.get(2).ok_or(Unplayable)? & 0xe0 != 0 {
        return Err(Unplayable);
    }
    let decoder = descriptor(&es[3..], 4)?;
    if decoder.first() != Some(&0x40) || decoder.get(1).map(|b| b >> 2) != Some(5) {
        return Err(UnknownCodec);
    }
    let asc = descriptor(decoder.get(13..).ok_or(Unplayable)?, 5)?;
    let config = u16::from_be_bytes(field(asc, 0)?);
    if config >> 11 != 2 || (config >> 7) & 15 > 12 || !matches!((config >> 3) & 15, 1 | 2) {
        return Err(UnknownCodec);
    }
    Ok(())
}
