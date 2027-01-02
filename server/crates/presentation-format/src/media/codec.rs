//! Bounded header preflight, not a decoder. MIME selects a parser, never a codec.
use super::{Codec, MediaError, SourceDuration, MAX_MEDIA_PART_BYTES};
use MediaError::{UnknownCodec, Unplayable};

type Result<T> = std::result::Result<T, MediaError>;

pub(super) fn probe(mime: &str, bytes: &[u8]) -> Result<(Codec, SourceDuration)> {
    if bytes.len() > MAX_MEDIA_PART_BYTES {
        return Err(MediaError::PartTooLarge);
    }
    match mime {
        "audio/wav" | "audio/x-wav" | "audio/wave" => wav(bytes),
        "audio/mpeg" | "audio/mp3" => mp3(bytes),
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

fn wav(data: &[u8]) -> Result<(Codec, SourceDuration)> {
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
    let frames = size / usize::from(align);
    Ok((Codec::PcmWav, SourceDuration::new(frames as u64, rate)?))
}

// Only plain ID3v2.3/2.4 headers. Never search a tag or arbitrary prefix for sync.
fn skip_id3v2(data: &[u8]) -> Result<&[u8]> {
    if !data.starts_with(b"ID3") {
        return Ok(data);
    }
    if !matches!(field::<3>(data, 3)?, [3 | 4, 0, 0]) {
        return Err(Unplayable);
    }
    let mut size = 0usize;
    for byte in field::<4>(data, 6)? {
        if byte >= 128 {
            return Err(Unplayable);
        }
        size = (size << 7) | usize::from(byte);
    }
    data.get(10 + size..).ok_or(Unplayable)
}

// MPEG Layer III. Walk every frame, including VBR and padding changes, so
// duration never depends on a nominal bit rate or an untrusted tag count.
fn mp3(data: &[u8]) -> Result<(Codec, SourceDuration)> {
    const MPEG1_KBPS: [u32; 16] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0,
    ];
    const MPEG2_KBPS: [u32; 16] = [
        0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0,
    ];
    let mut rest = skip_id3v2(data)?;
    let mut stream = None;
    let mut samples = 0u64;
    let mut available = 0usize;
    while !rest.is_empty() {
        if rest.len() == 128 && rest.starts_with(b"TAG") {
            break; // ID3v1 at a frame boundary
        }
        let [sync, flags, rates, mode] = field::<4>(rest, 0)?;
        if sync != 0xff || flags & 0xe0 != 0xe0 {
            return Err(Unplayable);
        }
        if flags & 0x06 != 0x02 {
            return Err(UnknownCodec);
        }
        let (divisor, bitrates, frame_samples) = match (flags >> 3) & 3 {
            3 => (1u32, &MPEG1_KBPS, 1152u32),
            2 => (2, &MPEG2_KBPS, 576),
            0 => (4, &MPEG2_KBPS, 576),
            _ => return Err(Unplayable),
        };
        let rate = [44_100u32, 48_000, 32_000, 0][usize::from((rates >> 2) & 3)] / divisor;
        let kbps = bitrates[usize::from(rates >> 4)];
        let mono = mode >> 6 == 3;
        if rate == 0 || kbps == 0 || mode & 3 == 2 {
            return Err(Unplayable);
        }
        if *stream.get_or_insert((rate, mono)) != (rate, mono) {
            return Err(Unplayable);
        }
        let padding = u32::from((rates >> 1) & 1);
        let size = (frame_samples / 8 * 1000 * kbps / rate + padding) as usize;
        let frame = rest.get(..size).ok_or(Unplayable)?;
        // main_data_begin can only reach back into earlier main data. Exclude
        // headers, optional CRCs and side information from the reservoir.
        let side = if flags & 1 == 0 { 6 } else { 4 };
        let [first, second] = field::<2>(frame, side)?;
        let (back, side_len) = if divisor == 1 {
            (
                usize::from(u16::from_be_bytes([first, second]) >> 7),
                if mono { 17 } else { 32 },
            )
        } else {
            (usize::from(first), if mono { 9 } else { 17 })
        };
        if back > available {
            return Err(Unplayable);
        }
        available = back + frame.get(side + side_len..).ok_or(Unplayable)?.len();
        samples += u64::from(frame_samples);
        rest = &rest[size..];
    }
    let (rate, _) = stream.ok_or(Unplayable)?;
    Ok((Codec::Mp3, SourceDuration::new(samples, rate)?))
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

fn mp4(data: &[u8], video: bool) -> Result<(Codec, SourceDuration)> {
    let top = boxes(data)?;
    if top.iter().any(|a| &a.tag == b"moof") {
        return Err(Unplayable);
    }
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
    if movie.iter().any(|a| &a.tag == b"mvex") {
        return Err(Unplayable);
    }
    let duration = header_duration(one(&movie, b"mvhd")?)?;
    let mut has_video = false;
    let mut has_audio = false;
    for track in movie.iter().filter(|a| &a.tag == b"trak") {
        let track = boxes(track.body)?;
        if track.iter().any(|a| &a.tag == b"edts") {
            return Err(Unplayable);
        }
        let media = boxes(one(&track, b"mdia")?)?;
        let media_duration = header_duration(one(&media, b"mdhd")?)?;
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
        check_samples(&table, offset, mdat.len(), media_duration.ticks)?;
        check_track_duration(&track, media_duration, duration)?;
    }
    let codec = match (video, has_video, has_audio) {
        (true, true, aac_lc_audio) => Codec::H264 { aac_lc_audio },
        (false, false, true) => Codec::AacLc,
        _ => return Err(Unplayable),
    };
    Ok((codec, duration))
}

fn header_duration(header: &[u8]) -> Result<SourceDuration> {
    // mvhd and mdhd share the same clock fields. All-ones means unknown.
    let (ticks, scale, unknown) = match be32(header, 0)? {
        0 => (
            u64::from(be32(header, 16)?),
            be32(header, 12)?,
            u64::from(u32::MAX),
        ),
        0x0100_0000 => (
            u64::from_be_bytes(field(header, 24)?),
            be32(header, 20)?,
            u64::MAX,
        ),
        _ => return Err(Unplayable),
    };
    if ticks == unknown {
        return Err(Unplayable);
    }
    SourceDuration::new(ticks, scale)
}

fn check_track_duration(
    track: &[Atom<'_>],
    media: SourceDuration,
    movie: SourceDuration,
) -> Result<()> {
    // Only admit tracks spanning the entire unedited movie. Compare exact
    // fractions so rounding to milliseconds cannot hide a short track.
    if u128::from(media.ticks) * u128::from(movie.timescale)
        != u128::from(movie.ticks) * u128::from(media.timescale)
    {
        // Preserve the over-limit window diagnostic for an invalid movie.
        // Consistent long sources can still be trimmed per clip.
        if movie.units() > movie.ms_units(super::MAX_TRIM_MS) {
            return Err(MediaError::InvalidTrim);
        }
        return Err(Unplayable);
    }
    // When present, tkhd expresses the track duration in movie ticks.
    if track.iter().any(|a| &a.tag == b"tkhd") {
        let header = one(track, b"tkhd")?;
        let (ticks, unknown) = match header.first() {
            Some(0) => (u64::from(be32(header, 20)?), u64::from(u32::MAX)),
            Some(1) => (u64::from_be_bytes(field(header, 28)?), u64::MAX),
            _ => return Err(Unplayable),
        };
        if ticks == unknown || ticks != movie.ticks {
            return Err(Unplayable);
        }
    }
    Ok(())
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
fn check_samples(table: &[Atom<'_>], offset: usize, len: usize, ticks: u64) -> Result<()> {
    if table.iter().any(|a| matches!(&a.tag, b"stz2" | b"co64")) {
        return Err(Unplayable);
    }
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
    // Without composition offsets the decode timeline is the presentation timeline.
    let stts = one(table, b"stts")?;
    if be32(stts, 0)? != 0 || table.iter().any(|a| matches!(&a.tag, b"ctts" | b"cslg")) {
        return Err(Unplayable);
    }
    let mut remaining = count;
    let mut elapsed = 0u64;
    for run in rows::<8>(stts, count)? {
        let samples = be32(run, 0)? as usize;
        let delta = be32(run, 4)?;
        if samples == 0 || samples > remaining || delta == 0 {
            return Err(Unplayable);
        }
        remaining -= samples;
        // At most one million samples, each with a u32 delta.
        elapsed += samples as u64 * u64::from(delta);
    }
    if remaining != 0 || elapsed != ticks {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(header: [u8; 4], size: usize) -> Vec<u8> {
        let mut bytes = header.to_vec();
        bytes.resize(size, 0);
        bytes
    }

    #[test]
    fn mp3_counts_samples_across_tags_padding_and_variable_bitrates() {
        let mut bytes = b"ID3\x04\0\0\0\0\0\x04\0\0\0\0".to_vec();
        bytes.extend(frame([0xff, 0xfb, 0x90, 0x64], 417));
        bytes.extend(frame([0xff, 0xfb, 0xa2, 0x64], 523));
        bytes.extend(b"TAG");
        bytes.extend([0; 125]);
        for mime in ["audio/mpeg", "audio/mp3"] {
            assert_eq!(
                probe(mime, &bytes),
                Ok((Codec::Mp3, SourceDuration::new(2304, 44_100).unwrap()))
            );
        }
        assert_eq!(probe("audio/wav", &bytes), Err(Unplayable));
        for (flags, size, rate) in [(0xf3, 208, 22_050), (0xe3, 417, 11_025)] {
            let bytes = frame([0xff, flags, 0x80, 0xc0], size);
            assert_eq!(
                probe("audio/mpeg", &bytes),
                Ok((Codec::Mp3, SourceDuration::new(576, rate).unwrap()))
            );
        }
    }

    #[test]
    fn mp3_rejects_false_sync_bad_headers_and_partial_streams() {
        let good = frame([0xff, 0xfb, 0x90, 0x64], 417);
        assert_eq!(probe("audio/mpeg", b"ID3\x03\0\0\0\0\0\0"), Err(Unplayable));
        for cut in 0..good.len() {
            assert!(probe("audio/mpeg", &good[..cut]).is_err());
        }
        for prefix in [
            b"junk".as_slice(),
            b"ID3\x03\0\0\0\0\0\x80",
            b"ID3\x04\0\0\0\0\x04\0",
            b"ID3\x04\0\x10\0\0\0\0",
        ] {
            assert!(probe("audio/mpeg", &[prefix, good.as_slice()].concat()).is_err());
        }
        for (index, invalid) in [
            (0, 0),
            (1, 0xeb),
            (1, 0xfd),
            (2, 0),
            (2, 0xf0),
            (2, 0x9c),
            (3, 0x02),
            (4, 1),
            (5, 0x80),
        ] {
            let mut bytes = good.clone();
            bytes[index] = invalid;
            assert!(probe("audio/mpeg", &bytes).is_err());
        }
        for tail in [
            vec![0],
            good[..416].to_vec(),
            frame([0xff, 0xfb, 0x94, 0x64], 384),
            frame([0xff, 0xfb, 0x90, 0xc0], 417),
        ] {
            assert!(probe("audio/mpeg", &[good.as_slice(), tail.as_slice()].concat()).is_err());
        }
    }

    #[test]
    fn sub_millisecond_pcm_keeps_its_sample_clock() {
        let mut wav = b"RIFF\x26\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0".to_vec();
        wav.extend(44_100u32.to_le_bytes());
        wav.extend(88_200u32.to_le_bytes());
        wav.extend(b"\x02\0\x10\0data\x02\0\0\0\0\0");
        let (_, duration) = probe("audio/wav", &wav).unwrap();
        assert_eq!(duration, SourceDuration::new(1, 44_100).unwrap());
        assert_eq!(duration.ceil_ms(), 1);
    }

    #[test]
    fn movie_clocks_preserve_fractions_and_reject_unknown_or_unrepresentable_times() {
        let mut header = [0u8; 32];
        header[12..16].copy_from_slice(&3u32.to_be_bytes());
        header[16..20].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(header_duration(&header), SourceDuration::new(1, 3));
        header[16..20].fill(0xff);
        assert_eq!(header_duration(&header), Err(Unplayable));

        header[0] = 1;
        header[20..24].copy_from_slice(&1000u32.to_be_bytes());
        header[24..].copy_from_slice(&(u64::MAX - 1).to_be_bytes());
        assert_eq!(header_duration(&header).unwrap().ceil_ms(), u64::MAX - 1);
        header[20..24].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(header_duration(&header), Err(Unplayable));
        header[24..].fill(0xff);
        header[20..24].fill(0xff);
        assert_eq!(header_duration(&header), Err(Unplayable));
        assert_eq!(SourceDuration::new(0, 1), Err(Unplayable));
        assert_eq!(SourceDuration::new(1, 0), Err(Unplayable));
    }

    fn atom(tag: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut bytes = (8 + body.len() as u32).to_be_bytes().to_vec();
        bytes.extend(tag);
        bytes.extend(body);
        bytes
    }

    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_be_bytes()).collect()
    }

    // Three samples in one chunk. Fragment names in the payload are inert.
    fn timed_mp4() -> Vec<u8> {
        let mut file = atom(b"ftyp", b"isom\0\0\0\0");
        let offset = file.len() as u32 + 8;
        file.extend(atom(b"mdat", b"moofmvexdata"));
        let mut avc = vec![0; 78];
        avc[7] = 1;
        avc[24..28].copy_from_slice(&[0, 16, 0, 16]);
        avc.extend(atom(
            b"avcC",
            &[1, 66, 0, 10, 255, 225, 0, 2, 103, 0, 1, 0, 2, 104, 0],
        ));
        let table = [
            atom(b"stsd", &[words(&[0, 1]), atom(b"avc1", &avc)].concat()),
            atom(b"stsz", &words(&[0, 4, 3])),
            atom(b"stco", &words(&[0, 1, offset])),
            atom(b"stsc", &words(&[0, 1, 1, 3, 1])),
            atom(b"stts", &words(&[0, 2, 2, 12_000, 1, 24_000])),
            atom(b"skip", &[]),
        ]
        .concat();
        let refs = atom(
            b"dref",
            &[words(&[0, 1]), atom(b"url ", &words(&[1]))].concat(),
        );
        let info = [atom(b"dinf", &refs), atom(b"stbl", &table)].concat();
        let mut media = atom(
            b"mdhd",
            &words(&[0x0100_0000, 0, 0, 0, 0, 48_000, 0, 48_000, 0]),
        );
        media.extend(atom(b"hdlr", b"\0\0\0\0\0\0\0\0vide"));
        media.extend(atom(b"minf", &info));
        let mut track = atom(b"tkhd", &words(&[3, 0, 0, 1, 0, 1000]));
        track.extend(atom(b"mdia", &media));
        let mut movie = atom(b"mvhd", &words(&[0, 0, 0, 1000, 1000]));
        movie.extend(atom(b"trak", &track));
        movie.extend(atom(b"free", &[]));
        file.extend(atom(b"moov", &movie));
        file
    }

    fn replace_word(file: &mut [u8], tag: &[u8; 4], offset: usize, value: [u8; 4]) {
        let pos = file.windows(4).position(|w| w == tag).unwrap() + offset;
        file[pos..pos + 4].copy_from_slice(&value);
    }

    #[test]
    fn insert_and_retrim_video_keeps_pending_audio_edits_and_both_originals() {
        use crate::media::{inspect, MediaId, Start};
        use crate::tests::fixture::Fixture;
        use crate::{Bounds, ObjectId, SlideId};

        let audio = MediaId {
            slide: SlideId(256),
            object: ObjectId(5),
        };
        let video = MediaId {
            object: ObjectId(6),
            ..audio
        };
        let bounds = Bounds::new(0, 0, 914_400, 914_400).unwrap();
        let sound = frame([0xff, 0xfb, 0x90, 0x64], 417);
        let movie = timed_mp4();
        let base = Fixture::standard().bytes();
        let first = inspect(&base)
            .insert_media(audio, bounds, "audio/mpeg", &sound, 0, None)
            .unwrap();
        let mut deck = inspect(&first);
        deck.set_trim(audio, 1, 20).unwrap();
        let mut unsupported = movie.clone();
        replace_word(&mut unsupported, b"avc1", 0, *b"xxxx");
        assert_eq!(
            deck.insert_media(video, bounds, "video/mp4", &unsupported, 0, None),
            Err(UnknownCodec)
        );
        let second = deck
            .insert_media(video, bounds, "video/mp4", &movie, 100, Some(900))
            .unwrap();
        assert_eq!(deck.original_bytes(), first);
        let mut both = inspect(&second);
        assert_eq!(both.clips()[&audio], deck.clips()[&audio]);
        let clip = &both.clips()[&video];
        assert_eq!(clip.start, Start::OnClick(Some(video.object)));
        assert_eq!((clip.start_ms, clip.end_ms), (100, 900));
        both.set_trim(video, 250, 750).unwrap();
        assert_eq!(
            both.set_trim(video, 500, 1001),
            Err(MediaError::InvalidTrim)
        );
        let copy = both.to_bytes().unwrap();
        let saved = inspect(&copy);
        assert_eq!(saved.clips(), both.clips());
        assert_eq!(saved.payload(video), Some(movie.as_slice()));
        assert_eq!(saved.payload(audio), Some(sound.as_slice()));
        assert_eq!(both.original_bytes(), second);
        let mut player = saved.controller();
        player.enter_slide(video.slide).unwrap();
        player.click(Some(video.object));
        assert_eq!(player.positions()[&video], 250);
        player.advance(500);
        assert!(player.positions().is_empty());
    }

    #[test]
    fn mp4_reconciles_sample_runs_and_exact_track_clocks() {
        let file = timed_mp4();
        let (_, duration) = probe("video/mp4", &file).unwrap();
        assert_eq!(duration, SourceDuration::new(1000, 1000).unwrap());

        let mut inflated = file.clone();
        replace_word(&mut inflated, b"mvhd", 20, 10_000u32.to_be_bytes());
        replace_word(&mut inflated, b"tkhd", 24, 10_000u32.to_be_bytes());
        assert_eq!(probe("video/mp4", &inflated), Err(Unplayable));

        for (tag, offset, value) in [
            (b"mdhd", 0, u32::from_be_bytes(*b"free")),
            (b"mdhd", 4, 0x0200_0000),
            (b"mdhd", 24, 0),
            (b"mdhd", 24, 48_001), // still rounds up to 1000 ms
            (b"mdhd", 32, 47_999),
            (b"tkhd", 24, 999),
            (b"stts", 4, 0x0100_0000),
            (b"stts", 12, u32::MAX),
            (b"stts", 16, 0),
            (b"stts", 16, 12_001),
            (b"stts", 24, 23_999),
        ] {
            let mut invalid = file.clone();
            replace_word(&mut invalid, tag, offset, value.to_be_bytes());
            let result = probe("video/mp4", &invalid);
            assert_eq!(result, Err(Unplayable), "{tag:?} at {offset}");
        }
    }

    #[test]
    fn mp4_rejects_competing_sample_size_and_chunk_offset_tables() {
        for tag in [b"stz2", b"co64"] {
            let mut file = timed_mp4();
            replace_word(&mut file, b"skip", 0, *tag);
            assert_eq!(probe("video/mp4", &file), Err(Unplayable));
        }
    }

    #[test]
    fn mp4_rejects_edits_and_composition_offsets() {
        for (tag, replacement) in [(b"tkhd", b"edts"), (b"skip", b"ctts"), (b"skip", b"cslg")] {
            let mut file = timed_mp4();
            replace_word(&mut file, tag, 0, *replacement);
            assert_eq!(probe("video/mp4", &file), Err(Unplayable));
        }
    }

    #[test]
    fn mp4_rejects_fragment_markers_alongside_complete_sample_tables() {
        let mut file = timed_mp4();
        file.extend(atom(b"moof", &[]));
        assert_eq!(probe("video/mp4", &file), Err(Unplayable));

        let mut file = timed_mp4();
        replace_word(&mut file, b"free", 0, *b"mvex");
        assert_eq!(probe("video/mp4", &file), Err(Unplayable));
    }
}
