//! D13 (#1107). Insert media into a synthetic package at the OOXML boundary.
//! The public editor preserves these decks read-only. Trims live in MediaDeck.

use setjoin_presentation_format::{
    media::{
        inspect, Codec, MediaDiagnostic, MediaError, MediaId, PlaybackError, Start,
        MAX_MEDIA_ITEMS, MAX_MEDIA_PART_BYTES, MAX_TRIM_MS,
    },
    open, ObjectId, ReadOnlyCode, SlideId,
};

#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// Store the shared fixture verbatim so repetitive samples exercise the media
// size limit without hitting the archive compression ratio limit first.
mod archive {
    use std::io::{Cursor, Write};
    use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

    pub type Entries = std::collections::BTreeMap<String, Vec<u8>>;

    pub fn write_archive(entries: &Entries) -> zip::result::ZipResult<Vec<u8>> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for (name, data) in entries {
            zip.start_file(name.as_str(), options)?;
            zip.write_all(data)?;
        }
        Ok(zip.finish()?.into_inner())
    }
}

const SLIDE: &str = "ppt/slides/slide1.xml";
const AUDIO: MediaId = MediaId {
    slide: SlideId(256),
    object: ObjectId(5),
};
const VIDEO: MediaId = MediaId {
    slide: SlideId(256),
    object: ObjectId(6),
};

fn wav(samples: u32) -> Vec<u8> {
    let mut bytes = b"RIFF".to_vec();
    bytes.extend((36 + samples).to_le_bytes());
    bytes.extend(b"WAVEfmt \x10\0\0\0\x01\0\x01\0");
    bytes.extend(8000_u32.to_le_bytes());
    bytes.extend(8000_u32.to_le_bytes());
    bytes.extend(b"\x01\0\x08\0data");
    bytes.extend(samples.to_le_bytes());
    bytes.resize(44 + samples as usize, 128);
    bytes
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

// One local AVC sample and a millisecond timescale for metadata inspection.
fn movie(duration_ms: u32) -> Vec<u8> {
    let mut bytes = atom(b"ftyp", b"isom\0\0\0\0mp42");
    let offset = bytes.len() as u32 + 8;
    let sample = [0, 0, 0, 4, 0x65, 0x88, 0x84, 0x20];
    bytes.extend(atom(b"mdat", &sample));

    let mut avc = vec![0; 78];
    avc[7] = 1;
    avc[24..28].copy_from_slice(&[0, 16, 0, 16]);
    avc.extend(atom(
        b"avcC",
        &[
            1, 66, 0, 10, 255, 225, 0, 6, 103, 66, 0, 10, 251, 200, 1, 0, 4, 104, 206, 60, 128,
        ],
    ));
    let table = [
        atom(b"stsd", &[words(&[0, 1]), atom(b"avc1", &avc)].concat()),
        atom(b"stsz", &words(&[0, sample.len() as u32, 1])),
        atom(b"stco", &words(&[0, 1, offset])),
        atom(b"stsc", &words(&[0, 1, 1, 1, 1])),
        atom(b"stts", &words(&[0, 1, 1, duration_ms])),
    ]
    .concat();
    let reference = atom(
        b"dref",
        &[words(&[0, 1]), atom(b"url ", &words(&[1]))].concat(),
    );
    let info = [atom(b"dinf", &reference), atom(b"stbl", &table)].concat();
    let media = [
        atom(b"mdhd", &words(&[0, 0, 0, 1000, duration_ms, 0])),
        atom(b"hdlr", b"\0\0\0\0\0\0\0\0vide"),
        atom(b"minf", &info),
    ]
    .concat();
    let mut movie = atom(b"mvhd", &words(&[0, 0, 0, 1000, duration_ms]));
    movie.extend(atom(b"trak", &atom(b"mdia", &media)));
    bytes.extend(atom(b"moov", &movie));
    bytes
}

fn picture(id: usize, rel: &str, trim: &str) -> String {
    format!(
        r#"<p:pic><p:nvPicPr><p:cNvPr id="{id}" name="Clip {id}"/><p:cNvPicPr/>
        <p:nvPr><p:extLst><p:ext uri="media">
        <p14:media xmlns:p14="http://schemas.microsoft.com/office/powerpoint/2010/main"
                   r:embed="{rel}">{trim}</p14:media>
        </p:ext></p:extLst></p:nvPr></p:nvPicPr></p:pic>"#
    )
}

fn insert_pictures(deck: &mut fixture::Fixture, pictures: &str) {
    deck.replace(SLIDE, "</p:spTree>", &format!("{pictures}</p:spTree>"));
}

fn insert_media(deck: &mut fixture::Fixture, duration_ms: u32) {
    deck.set("ppt/media/cue.wav", wav(8000));
    deck.set("ppt/media/film.mp4", movie(duration_ms));
    deck.replace(
        fixture::CONTENT_TYPES_PART,
        "</Types>",
        r#"<Default Extension="wav" ContentType="audio/wav"/>
        <Override PartName="/ppt/media/film.mp4" ContentType="video/mp4"/></Types>"#,
    );
    let kind = "http://schemas.microsoft.com/office/2007/relationships/media";
    deck.replace(
        "ppt/slides/_rels/slide1.xml.rels",
        "</Relationships>",
        &format!(
            r#"<Relationship Id="cue" Type="{kind}" Target="../media/cue.wav"/>
            <Relationship Id="film" Type="{kind}" Target="/ppt/media/film.mp4"/></Relationships>"#
        ),
    );
    insert_pictures(
        deck,
        &picture(5, "cue", r#"<p14:trim st="100" end="900"/>"#),
    );
    insert_pictures(deck, &picture(6, "film", r#"<p14:trim st="1"/>"#));
    deck.replace(
        SLIDE,
        "</p:sld>",
        r#"<p:timing><p:tnLst><p:audio><p:cMediaNode vol="42000">
        <p:cTn id="1"><p:stCondLst><p:cond delay="0"/></p:stCondLst></p:cTn>
        <p:tgtEl><p:spTgt spid="5"/></p:tgtEl>
        </p:cMediaNode></p:audio></p:tnLst></p:timing></p:sld>"#,
    );
}

#[test]
fn inserted_audio_and_video_keep_distinct_sources_and_triggers() {
    let mut package = fixture::Fixture::standard();
    assert!(open(package.bytes()).is_editable());
    insert_media(&mut package, 2000);
    let bytes = package.bytes();
    let original = open(bytes.clone()).into_read_only().expect("media deck");
    assert!(original.has_code(ReadOnlyCode::UnsupportedPart));
    assert_eq!(original.original_bytes(), bytes);

    let mut deck = inspect(&bytes);
    assert!(deck.diagnostics().is_empty(), "{:?}", deck.diagnostics());
    assert_eq!(deck.clips().len(), 2);
    let audio = &deck.clips()[&AUDIO];
    assert_eq!(audio.codec, Codec::PcmWav);
    assert_eq!(
        (audio.duration_ms, audio.start_ms, audio.end_ms),
        (1000, 100, 900)
    );
    assert_eq!((audio.start, audio.volume), (Start::OnEnter, 42_000));
    let video = &deck.clips()[&VIDEO];
    assert_eq!(
        video.codec,
        Codec::H264 {
            aac_lc_audio: false
        }
    );
    assert_eq!(
        (video.duration_ms, video.start_ms, video.end_ms),
        (2000, 1, 2000)
    );
    assert_eq!(video.start, Start::OnClick(Some(VIDEO.object)));

    deck.set_trim(AUDIO, 250, 750).unwrap();
    deck.set_trim(VIDEO, 1500, 2000).unwrap();
    let mut player = deck.controller();
    player.enter_slide(AUDIO.slide).unwrap();
    assert_eq!(player.positions().get(&AUDIO), Some(&250));
    assert_eq!(player.seek(VIDEO, 1500), Err(PlaybackError::Inactive));
    player.advance(100);
    player.click(Some(VIDEO.object));
    assert_eq!(player.positions()[&AUDIO], 350);
    assert_eq!(player.positions()[&VIDEO], 1500);
    player.advance(400);
    assert!(!player.positions().contains_key(&AUDIO));
    assert_eq!(player.positions()[&VIDEO], 1900);
    player.advance(100);
    assert!(player.positions().is_empty());
    assert_eq!(deck.payload(AUDIO), Some(wav(8000).as_slice()));
    assert_eq!(deck.payload(VIDEO), Some(movie(2000).as_slice()));
    assert_eq!(deck.original_bytes(), bytes);
    let reopened = inspect(deck.original_bytes());
    assert_eq!(reopened.clips()[&AUDIO].start_ms, 100);
    assert_eq!(reopened.clips()[&VIDEO].start_ms, 1);
}

#[test]
fn trim_limit_applies_to_window_length_even_for_shared_long_movies() {
    let mut package = fixture::Fixture::standard();
    let end = MAX_TRIM_MS + 1;
    insert_media(&mut package, end as u32);
    // The same part exceeds the window limit when played from zero.
    insert_pictures(&mut package, &picture(7, "film", ""));
    let rejected = MediaId {
        object: ObjectId(7),
        ..VIDEO
    };
    let bytes = package.bytes();
    let mut deck = inspect(&bytes);
    assert_eq!(
        deck.diagnostics(),
        &[MediaDiagnostic {
            id: Some(rejected),
            error: MediaError::InvalidTrim,
        }]
    );
    assert_eq!(deck.payload(rejected), None);
    assert_eq!(
        deck.set_trim(rejected, 1, end),
        Err(MediaError::UnknownClip)
    );
    assert_eq!(deck.clips()[&VIDEO].end_ms, end);
    deck.set_trim(VIDEO, 0, MAX_TRIM_MS).unwrap();
    deck.set_trim(VIDEO, 1, end).unwrap();
    let before = deck.clips().clone();
    for (start, stop) in [(0, end), (2, end + 1), (end, end), (end, 1), (1, u64::MAX)] {
        assert_eq!(
            deck.set_trim(VIDEO, start, stop),
            Err(MediaError::InvalidTrim)
        );
        assert_eq!(deck.clips(), &before);
    }

    let mut player = deck.controller();
    player.enter_slide(VIDEO.slide).unwrap();
    player.click(Some(VIDEO.object));
    player.seek(VIDEO, end - 1).unwrap();
    for outside in [0, end, u64::MAX] {
        assert_eq!(player.seek(VIDEO, outside), Err(PlaybackError::OutsideTrim));
        assert_eq!(player.positions()[&VIDEO], end - 1);
    }
    player.advance(1);
    assert!(!player.positions().contains_key(&VIDEO));
    assert_eq!(player.positions()[&AUDIO], 101);
}

#[test]
fn rejected_bindings_count_toward_the_deck_limit_even_when_parts_are_shared() {
    let mut package = fixture::Fixture::standard();
    insert_media(&mut package, 2000);
    let mut extra = picture(7, "cue", r#"<p14:trim end="1001"/>"#);
    for id in 8..8 + MAX_MEDIA_ITEMS - 3 {
        extra.push_str(&picture(id, "film", ""));
    }
    insert_pictures(&mut package, &extra);
    let bytes = package.bytes();
    let deck = inspect(&bytes);
    assert_eq!(deck.clips().len(), MAX_MEDIA_ITEMS - 1);
    assert_eq!(
        deck.diagnostics(),
        &[MediaDiagnostic {
            id: Some(MediaId {
                object: ObjectId(7),
                ..AUDIO
            }),
            error: MediaError::InvalidTrim,
        }]
    );
    insert_pictures(&mut package, &picture(8 + MAX_MEDIA_ITEMS, "cue", ""));
    let bytes = package.bytes();
    let blocked = inspect(&bytes);
    assert_eq!(
        blocked.diagnostics(),
        &[
            MediaDiagnostic {
                id: Some(MediaId {
                    object: ObjectId(7),
                    ..AUDIO
                }),
                error: MediaError::InvalidTrim,
            },
            MediaDiagnostic {
                id: None,
                error: MediaError::TooManyItems,
            },
        ]
    );
    assert!(blocked.slides().is_empty());
    assert!(blocked.clips().is_empty());
    assert_eq!(blocked.payload(VIDEO), None);
    assert_eq!(blocked.original_bytes(), bytes);
}

#[test]
fn part_size_limit_is_inclusive_and_only_excludes_the_oversized_clip() {
    let mut package = fixture::Fixture::standard();
    insert_media(&mut package, 2000);
    package.set("ppt/media/cue.wav", wav((MAX_MEDIA_PART_BYTES - 44) as u32));
    {
        let bytes = package.bytes();
        let deck = inspect(&bytes);
        assert!(deck.diagnostics().is_empty(), "{:?}", deck.diagnostics());
        assert_eq!(deck.payload(AUDIO).unwrap().len(), MAX_MEDIA_PART_BYTES);
    }
    package.set("ppt/media/cue.wav", vec![0; MAX_MEDIA_PART_BYTES + 1]);
    let bytes = package.bytes();
    let deck = inspect(&bytes);
    assert_eq!(
        deck.diagnostics(),
        &[MediaDiagnostic {
            id: Some(AUDIO),
            error: MediaError::PartTooLarge,
        }]
    );
    assert_eq!(deck.payload(AUDIO), None);
    assert_eq!(deck.payload(VIDEO), Some(movie(2000).as_slice()));
}
