//! All ZIP, timing, wave and ISO BMFF fixtures are synthesized in memory.
//! The MP4 exercises container metadata and sample tables, not a decoder.
#![forbid(unsafe_code)]
use setjoin_presentation_format::{media::*, open, ObjectId, OpenOutcome, SlideId};
use std::io::{Cursor, Write};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

const PM: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const MEDIA: &str = "http://schemas.microsoft.com/office/2007/relationships/media";
const AUDIO: MediaId = MediaId {
    slide: SlideId(300),
    object: ObjectId(2),
};
const VIDEO: MediaId = MediaId {
    slide: SlideId(300),
    object: ObjectId(3),
};
const CLICK: &str =
    r#"<p:cond evt="onClick" delay="0"><p:tgtEl><p:spTgt spid="2"/></p:tgtEl></p:cond>"#;
const ENTER: &str = r#"<p:cond delay="0"/>"#;
const TRIM: &str = r#"<p14:trim st="100" end="900"/>"#;

fn wav() -> Vec<u8> {
    let mut data = b"RIFF".to_vec();
    data.extend(8036u32.to_le_bytes());
    data.extend(b"WAVEfmt \x10\0\0\0\x01\0\x01\0");
    data.extend(8000u32.to_le_bytes());
    data.extend(8000u32.to_le_bytes());
    data.extend(b"\x01\0\x08\0data");
    data.extend(8000u32.to_le_bytes());
    data.resize(8044, 128);
    data
}

fn atom(tag: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32 + 8).to_be_bytes().to_vec();
    out.extend(tag);
    out.extend(payload);
    out
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn track(video: bool, offset: u32, len: u32) -> Vec<u8> {
    let mut sample = vec![0; if video { 78 } else { 28 }];
    sample[7] = 1;
    let (tag, handler) = if video {
        sample[24..28].copy_from_slice(&[0, 16, 0, 16]);
        sample.extend(atom(
            b"avcC",
            &[
                1, 66, 0, 10, 255, 225, 0, 6, 103, 66, 0, 10, 251, 200, 1, 0, 4, 104, 206, 60, 128,
            ],
        ));
        (b"avc1", b"vide")
    } else {
        sample[17] = 2;
        sample[19] = 16;
        sample[24..26].copy_from_slice(&44100u16.to_be_bytes());
        let mut esds = vec![0, 0, 0, 0, 3, 25, 0, 1, 0, 4, 17, 0x40, 0x15];
        esds.extend([0; 11]);
        esds.extend([5, 2, 0x12, 0x10, 6, 1, 2]);
        sample.extend(atom(b"esds", &esds));
        (b"mp4a", b"soun")
    };
    let desc = atom(b"stsd", &[words(&[0, 1]), atom(tag, &sample)].concat());
    let table = atom(
        b"stbl",
        &[
            desc,
            atom(b"stsz", &words(&[0, len, 1])),
            atom(b"stco", &words(&[0, 1, offset])),
            atom(b"stsc", &words(&[0, 1, 1, 1, 1])),
            atom(b"stts", &words(&[0, 1, 1, 1000])),
        ]
        .concat(),
    );
    let reference = atom(
        b"dref",
        &[words(&[0, 1]), atom(b"url ", &words(&[1]))].concat(),
    );
    let info = atom(b"minf", &[atom(b"dinf", &reference), table].concat());
    let mut hdlr = vec![0; 24];
    hdlr[8..12].copy_from_slice(handler);
    let mdia = atom(
        b"mdia",
        &[
            atom(b"mdhd", &words(&[0, 0, 0, 1000, 1000, 0])),
            atom(b"hdlr", &hdlr),
            info,
        ]
        .concat(),
    );
    atom(b"trak", &mdia)
}

fn mp4(video: bool, audio: bool, duration: u32) -> Vec<u8> {
    let mut out = atom(b"ftyp", b"isom\0\0\0\0isommp42");
    let mut data = Vec::new();
    let mut mvhd = words(&[0, 0, 0, 1000, duration]);
    mvhd.resize(100, 0);
    let mut movie = atom(b"mvhd", &mvhd);
    if video {
        let sample = [0, 0, 0, 4, 0x65, 0x88, 0x84, 0x20];
        movie.extend(track(true, out.len() as u32 + 8, sample.len() as u32));
        data.extend(sample);
    }
    if audio {
        let sample = [0x21, 0x10, 0x04, 0x60, 0x8c, 0x1c];
        movie.extend(track(
            false,
            (out.len() + data.len()) as u32 + 8,
            sample.len() as u32,
        ));
        data.extend(sample);
    }
    out.extend(atom(b"mdat", &data));
    out.extend(atom(b"moov", &movie));
    out
}

fn picture(id: usize, rid: &str, trim: &str) -> String {
    format!(
        r#"<p:pic><p:nvPicPr><p:cNvPr id="{id}" name="clip"/><p:cNvPicPr/><p:nvPr><p:extLst><p:ext uri="media"><p14:media r:embed="{rid}">{trim}</p14:media></p:ext></p:extLst></p:nvPr></p:nvPicPr></p:pic>"#
    )
}

fn timing(id: u32, condition: &str, attrs: &str, looping: bool) -> String {
    let kind = if id == 2 { "audio" } else { "video" };
    let repeat = if looping {
        r#"repeatCount="indefinite""#
    } else {
        ""
    };
    format!(
        r#"<p:{kind}><p:cMediaNode {attrs}><p:cTn id="{id}" {repeat}><p:stCondLst>{condition}</p:stCondLst></p:cTn><p:tgtEl><p:spTgt spid="{id}"/></p:tgtEl></p:cMediaNode></p:{kind}>"#
    )
}

struct Fixture {
    shapes: String,
    timing: String,
    rels: String,
    types: String,
    parts: Vec<(&'static str, Vec<u8>)>,
}

fn fixture() -> Fixture {
    Fixture {
        shapes: picture(2, "sound", TRIM),
        timing: timing(2, ENTER, r#"vol="42000" mute="1" numSld="2""#, true),
        rels: format!(r#"<Relationship Id="sound" Type="{MEDIA}" Target="../media/a.wav"/>"#),
        types: r#"<Default Extension="WAV" ContentType="audio/wav"/>"#.into(),
        parts: vec![("ppt/media/a.wav", wav())],
    }
}

impl Fixture {
    fn video(&mut self) {
        self.shapes.push_str(
            &picture(3, "movie", TRIM)
                .replace("<p:nvPr>", r#"<p:nvPr><a:videoFile r:link="fallback"/>"#),
        );
        self.timing.push_str(&timing(3, CLICK, "", false));
        self.rels.push_str(&format!(r#"<Relationship Id="movie" Type="{MEDIA}" Target="/ppt/media/v.mp4"/><Relationship Id="fallback" Type="{R}/video" Target="../media/v.mp4"/>"#));
        self.types.push_str(r#"<Default Extension="mp4" ContentType="application/octet-stream"/><Override PartName="/ppt/media/v.mp4" ContentType="video/mp4"/>"#);
        self.parts.push(("ppt/media/v.mp4", mp4(true, true, 1000)));
    }

    fn bytes(&self) -> Vec<u8> {
        self.bytes_with_transition("")
    }

    fn bytes_with_transition(&self, transition: &str) -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        let mut put = |name: &str, data: &[u8]| {
            zip.start_file(
                name,
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            )
            .unwrap();
            zip.write_all(data).unwrap();
        };
        put("[Content_Types].xml",format!(r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>{}</Types>"#,self.types).as_bytes());
        put("_rels/.rels",format!(r#"<Relationships xmlns="{REL}"><Relationship Id="doc" Type="{R}/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#).as_bytes());
        let mut slides = String::new();
        let mut rels = String::new();
        for (idx, id) in [(3, 300), (1, 256), (2, 257)] {
            slides.push_str(&format!(r#"<p:sldId id="{id}" r:id="s{idx}"/>"#));
            rels.push_str(&format!(
                r#"<Relationship Id="s{idx}" Type="{R}/slide" Target="slides/slide{idx}.xml"/>"#
            ));
            let transition = if id == 300 { transition } else { "" };
            let (shapes, timing) = if id == 300 {
                (self.shapes.as_str(), self.timing.as_str())
            } else {
                ("", "")
            };
            put(&format!("ppt/slides/slide{idx}.xml"),format!(r#"<p:sld xmlns:p="{PM}" xmlns:r="{R}" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p14="http://schemas.microsoft.com/office/powerpoint/2010/main"><p:cSld><p:spTree>{shapes}</p:spTree></p:cSld>{transition}<p:timing><p:tnLst>{timing}</p:tnLst></p:timing></p:sld>"#).as_bytes());
        }
        put("ppt/presentation.xml",format!(r#"<p:presentation xmlns:p="{PM}" xmlns:r="{R}"><p:sldIdLst>{slides}</p:sldIdLst></p:presentation>"#).as_bytes());
        put(
            "ppt/_rels/presentation.xml.rels",
            format!(r#"<Relationships xmlns="{REL}">{rels}</Relationships>"#).as_bytes(),
        );
        put(
            "ppt/slides/_rels/slide3.xml.rels",
            format!(
                r#"<Relationships xmlns="{REL}">{}</Relationships>"#,
                self.rels
            )
            .as_bytes(),
        );
        for (part, bytes) in &self.parts {
            put(part, bytes);
        }
        zip.finish().unwrap().into_inner()
    }
}

fn blocked(fixture: &Fixture, error: MediaError) {
    let bytes = fixture.bytes();
    let deck = inspect(&bytes);
    assert_eq!(deck.original_bytes(), bytes);
    assert_eq!(
        deck.diagnostics(),
        &[MediaDiagnostic {
            id: Some(AUDIO),
            error
        }]
    );
    assert!(deck.clips().is_empty());
    assert_eq!(deck.payload(AUDIO), None);
    let mut player = deck.controller();
    player.enter_slide(AUDIO.slide).unwrap();
    player.click(Some(AUDIO.object));
    assert!(player.positions().is_empty());
}

#[test]
fn embedded_parts_and_metadata_survive_inspection_and_read_only_open() {
    let mut f = fixture();
    f.video();
    let bytes = f.bytes();
    let deck = inspect(&bytes);
    assert_eq!(deck.original_bytes(), bytes);
    assert_eq!(deck.diagnostics(), &[]);
    assert_eq!(deck.slides(), &[SlideId(300), SlideId(256), SlideId(257)]);
    assert_eq!(deck.clips().len(), 2);
    let audio = &deck.clips()[&AUDIO];
    assert_eq!(audio.part, "ppt/media/a.wav");
    assert_eq!(audio.relationship_id, "sound");
    assert_eq!(audio.mime, "audio/wav");
    assert_eq!(audio.codec, Codec::PcmWav);
    assert_eq!(
        (audio.start_ms, audio.end_ms, audio.duration_ms),
        (100, 900, 1000)
    );
    assert_eq!(
        (audio.volume, audio.muted, audio.slide_span, audio.looping),
        (42000, true, 2, true)
    );
    assert_eq!(audio.start, Start::OnEnter);
    let video = &deck.clips()[&VIDEO];
    assert_eq!(video.codec, Codec::H264 { aac_lc_audio: true });
    assert_eq!(video.mime, "video/mp4");
    assert_eq!(video.start, Start::OnClick(Some(AUDIO.object)));
    assert_eq!(
        (video.volume, video.muted, video.slide_span, video.looping),
        (100_000, false, 1, false)
    );
    assert_eq!(deck.payload(AUDIO), Some(wav().as_slice()));
    assert_eq!(deck.payload(VIDEO), Some(mp4(true, true, 1000).as_slice()));
    let OpenOutcome::ReadOnly(original) = open(bytes.clone()) else {
        panic!("media became writable")
    };
    assert_eq!(original.original_bytes(), bytes);
}

fn fixture_with_poster() -> Fixture {
    let mut f = fixture();
    f.video();
    // The audio and video shapes share a poster with an ordinary picture.
    let fill = r#"<p:blipFill><a:blip r:embed="poster"/></p:blipFill><p:spPr/>"#;
    f.shapes = f.shapes.replace("</p:pic>", &format!("{fill}</p:pic>"));
    f.shapes.push_str(&format!(
        r#"<p:pic><p:nvPicPr><p:cNvPr id="4" name="Still"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr>
        {fill}</p:pic>"#
    ));
    f.rels.push_str(&format!(
        r#"<Relationship Id="poster" Type="{R}/image" Target="../media/poster.gif"/>"#
    ));
    f.types
        .push_str(r#"<Default Extension="gif" ContentType="image/gif"/>"#);
    // One black pixel, with a two-entry palette.
    let gif = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff\
                ,\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0;";
    f.parts.push(("ppt/media/poster.gif", gif.to_vec()));
    f
}

#[test]
fn shared_poster_keeps_playback_bound_to_the_inserted_clips() {
    let bytes = fixture_with_poster().bytes();
    let deck = inspect(&bytes);
    assert_eq!(deck.diagnostics(), &[]);
    assert_eq!(deck.clips().len(), 2);
    assert_eq!(deck.payload(AUDIO), Some(wav().as_slice()));
    assert_eq!(deck.payload(VIDEO), Some(mp4(true, true, 1000).as_slice()));
    let mut player = deck.controller();
    player.enter_slide(AUDIO.slide).unwrap();
    player.advance(25);
    player.click(Some(ObjectId(4)));
    assert_eq!(player.positions().len(), 1);
    assert_eq!(player.positions()[&AUDIO], 125);

    // The video is triggered by the audio shape. Replay starts at the trim
    // point while the looping audio keeps its own position.
    for _ in 0..2 {
        player.click(Some(AUDIO.object));
        assert_eq!(player.positions()[&VIDEO], 100);
        player.advance(799);
        assert_eq!(player.positions()[&VIDEO], 899);
        player.advance(1);
        assert!(!player.positions().contains_key(&VIDEO));
        assert_eq!(player.positions()[&AUDIO], 125);
    }
    assert_eq!(deck.original_bytes(), bytes);
}

#[test]
fn missing_movie_leaves_the_poster_in_the_original_and_audio_playable() {
    let mut f = fixture_with_poster();
    f.parts.retain(|(name, _)| *name != "ppt/media/v.mp4");
    let bytes = f.bytes();
    let original = open(bytes.clone()).into_read_only().unwrap();
    assert_eq!(original.original_bytes(), bytes);
    let deck = inspect(original.original_bytes());
    assert_eq!(
        deck.diagnostics(),
        &[MediaDiagnostic {
            id: Some(VIDEO),
            error: MediaError::MissingPart("ppt/media/v.mp4".into()),
        }]
    );
    assert_eq!(deck.payload(VIDEO), None);
    assert_eq!(deck.payload(AUDIO), Some(wav().as_slice()));
    let mut player = deck.controller();
    player.enter_slide(AUDIO.slide).unwrap();
    player.click(Some(AUDIO.object));
    player.advance(25);
    assert_eq!(player.positions().len(), 1);
    assert_eq!(player.positions()[&AUDIO], 125);
    assert_eq!(player.seek(VIDEO, 100), Err(PlaybackError::Inactive));
    assert_eq!(deck.original_bytes(), bytes);
}

#[test]
fn narration_stays_separate_from_read_only_embedded_audio() {
    use setjoin_presentation_format::{
        courseware::{Courseware, RecordingPermission::Granted},
        SlideshowDeck, SlideshowSlide,
    };

    let bytes = fixture().bytes();
    let media = inspect(&bytes);
    let deck = SlideshowDeck::new(
        media
            .slides()
            .iter()
            .map(|&id| SlideshowSlide::new(id, false, vec![], ""))
            .collect(),
    );
    let mut course = Courseware::new(media.original_bytes(), &deck);
    assert!(course.recordings().track(AUDIO.slide).is_none());
    let take = b"separate narration";
    course.start_recording(AUDIO.slide, Granted).unwrap();
    course
        .attach_recording(AUDIO.slide, Granted, take, 500)
        .unwrap();
    let track = course.recordings().track(AUDIO.slide).unwrap();
    assert_eq!((track.bytes, track.duration_ms), (take.len(), 500));
    assert_eq!(media.payload(AUDIO), Some(wav().as_slice()));
    let original = open(media.original_bytes().to_vec())
        .into_read_only()
        .unwrap();
    assert_eq!(original.original_bytes(), bytes);
}

#[test]
fn click_synchronizes_tracks_pause_resume_and_exact_end() {
    let mut f = fixture();
    f.timing = timing(2, CLICK, "", false);
    f.video();
    let bytes = f.bytes();
    let deck = inspect(&bytes);
    let mut player = deck.controller();
    player.enter_slide(AUDIO.slide).unwrap();
    player.click(None);
    player.click(Some(VIDEO.object));
    player.advance(500);
    assert!(player.positions().is_empty());
    player.click(Some(AUDIO.object));
    player.advance(299);
    player.pause();
    player.advance(u64::MAX);
    assert_eq!(player.positions()[&AUDIO], 399);
    assert_eq!(player.positions()[&VIDEO], 399);
    player.resume();
    player.advance(500);
    assert_eq!(player.positions()[&AUDIO], 899);
    assert_eq!(player.positions()[&VIDEO], 899);
    player.advance(1);
    assert!(player.positions().is_empty());
    assert_eq!(player.seek(VIDEO, 100), Err(PlaybackError::Inactive));
}

#[test]
fn seeking_stays_inside_trim_and_long_ticks_wrap_without_overflow() {
    let bytes = fixture().bytes();
    let deck = inspect(&bytes);
    let mut player = deck.controller();
    player.enter_slide(AUDIO.slide).unwrap();
    player.pause();
    player.seek(AUDIO, 899).unwrap();
    for ms in [99, 900, u64::MAX] {
        assert_eq!(player.seek(AUDIO, ms), Err(PlaybackError::OutsideTrim));
    }
    player.advance(20);
    assert_eq!(player.positions()[&AUDIO], 899);
    player.resume();
    player.advance(1);
    assert_eq!(player.positions()[&AUDIO], 100);
    player.advance(u64::MAX);
    assert_eq!(player.positions()[&AUDIO], 100 + u64::MAX % 800);
}

#[test]
fn only_spanning_tracks_survive_sequential_steps_in_slide_order() {
    let mut f = fixture();
    f.video();
    let bytes = f.bytes();
    let deck = inspect(&bytes);
    let mut player = deck.controller();
    player.enter_slide(AUDIO.slide).unwrap();
    player.click(Some(AUDIO.object));
    assert_eq!(player.positions().len(), 2);
    player.advance(100);
    player.pause();
    player.enter_slide(SlideId(256)).unwrap();
    player.advance(100);
    assert_eq!(player.positions().len(), 1);
    assert_eq!(player.positions()[&AUDIO], 200);
    player.resume();
    player.advance(120);
    assert_eq!(player.positions()[&AUDIO], 320);
    player.pause();
    player.enter_slide(SlideId(257)).unwrap();
    assert!(player.positions().is_empty());
    assert!(!player.is_paused());
    player.enter_slide(AUDIO.slide).unwrap();
    player.enter_slide(SlideId(257)).unwrap();
    assert!(player.positions().is_empty());
}

#[test]
fn stop_exit_reentry_and_close_discard_all_state() {
    let bytes = fixture().bytes();
    let deck = inspect(&bytes);
    let mut player = deck.controller();
    player.enter_slide(AUDIO.slide).unwrap();
    player.pause();
    player.stop(AUDIO);
    assert!(!player.is_paused());
    player.resume();
    player.advance(100);
    assert!(player.positions().is_empty());
    player.enter_slide(AUDIO.slide).unwrap();
    player.advance(400);
    player.exit_slide();
    assert!(player.positions().is_empty());
    assert_eq!(player.current_slide(), None);
    player.enter_slide(AUDIO.slide).unwrap();
    assert_eq!(player.positions()[&AUDIO], 100);
    assert_eq!(
        player.enter_slide(SlideId(999)),
        Err(PlaybackError::UnknownSlide)
    );
    assert!(player.positions().is_empty());
    player.enter_slide(AUDIO.slide).unwrap();
    player.pause();
    player.close();
    player.click(Some(AUDIO.object));
    player.resume();
    player.advance(400);
    assert_eq!(player.current_slide(), None);
    assert_eq!(player.enter_slide(AUDIO.slide), Err(PlaybackError::Closed));
    assert!(player.positions().is_empty());
    assert!(!player.is_paused());
}

#[test]
fn missing_unknown_and_broken_parts_are_flagged_before_play() {
    let mut f = fixture();
    f.parts.clear();
    blocked(&f, MediaError::MissingPart("ppt/media/a.wav".into()));
    let mut f = fixture();
    f.parts[0].1[20] = 99;
    blocked(&f, MediaError::UnknownCodec);
    f.parts[0].1 = b"RIFF".to_vec();
    blocked(&f, MediaError::Unplayable);
    f.types.clear();
    blocked(&f, MediaError::MissingContentType);
    f.types = r#"<Default Extension="wav" ContentType="audio/mystery"/>"#.into();
    blocked(&f, MediaError::UnknownCodec);
}

#[test]
fn linked_external_and_ambiguous_targets_never_supply_embedded_media() {
    for target in [
        "https://example.invalid/a.wav",
        "//example.invalid/a.wav",
        "file:///a.wav",
        "../media/%2e%2e/a.wav",
    ] {
        let mut f = fixture();
        f.rels = f.rels.replace("../media/a.wav", target);
        blocked(&f, MediaError::ExternalOrLinked);
    }
    let mut f = fixture();
    f.rels = f
        .rels
        .replace("Target=", r#"TargetMode="External" Target="#);
    blocked(&f, MediaError::ExternalOrLinked);
    let mut f = fixture();
    f.shapes = f.shapes.replace("r:embed", "r:link");
    blocked(&f, MediaError::ExternalOrLinked);
    let mut f = fixture();
    f.rels = f.rels.replace("../media/a.wav", "../../ppt/media/a.wav");
    blocked(&f, MediaError::InvalidRelationship);
    let mut f = fixture();
    f.rels = f.rels.replace(MEDIA, &format!("{R}/image"));
    blocked(&f, MediaError::InvalidRelationship);
}

#[test]
fn invalid_trim_timing_and_missing_trigger_are_rejected() {
    for attrs in [
        r#"st="500" end="500""#,
        r#"st="600" end="500""#,
        r#"end="1001""#,
        r#"st="-1""#,
        r#"st="18446744073709551616""#,
    ] {
        let mut f = fixture();
        f.shapes = picture(2, "sound", &format!("<p14:trim {attrs}/>"));
        blocked(&f, MediaError::InvalidTrim);
    }
    for attrs in [r#"vol="100001""#, r#"mute="maybe""#, r#"numSld="0""#] {
        let mut f = fixture();
        f.timing = timing(2, ENTER, attrs, false);
        blocked(&f, MediaError::InvalidTiming);
    }
    let mut f = fixture();
    f.timing = timing(2, &CLICK.replace("2", "9"), "", false);
    blocked(&f, MediaError::InvalidTiming);
}

fn replace_field(bytes: &mut [u8], key: &[u8], offset: usize, replacement: &[u8]) {
    let pos = bytes.windows(key.len()).position(|v| v == key).unwrap() + offset;
    bytes[pos..pos + replacement.len()].copy_from_slice(replacement);
}

#[test]
fn bad_video_or_audio_track_blocks_whole_movie_but_preserves_other_clips() {
    for (key, offset, value, error) in [
        (
            b"avc1".as_slice(),
            0,
            b"xxxx".as_slice(),
            MediaError::UnknownCodec,
        ),
        (b"mp4a", 0, b"Opus", MediaError::UnknownCodec),
        (b"esds", 30, &[0xff], MediaError::UnknownCodec),
        (b"url ", 7, &[0], MediaError::ExternalOrLinked),
        (b"stco", 12, &[0xff; 4], MediaError::Unplayable),
        (b"stsc", 16, &[0; 4], MediaError::Unplayable),
        (b"stts", 12, &[0; 4], MediaError::Unplayable),
        (b"stsz", 8, &[0xff; 4], MediaError::Unplayable),
        (b"moov", 4, &[0; 4], MediaError::Unplayable),
    ] {
        let mut f = fixture();
        f.video();
        replace_field(&mut f.parts[1].1, key, offset, value);
        let bytes = f.bytes();
        let deck = inspect(&bytes);
        assert_eq!(
            deck.diagnostics(),
            &[MediaDiagnostic {
                id: Some(VIDEO),
                error
            }]
        );
        assert_eq!(deck.payload(VIDEO), None);
        assert_eq!(deck.payload(AUDIO), Some(wav().as_slice()));
        assert_eq!(deck.original_bytes(), bytes);
    }
}

#[test]
fn audio_only_mp4_and_duration_cap() {
    let mut f = fixture();
    f.parts[0].1 = mp4(false, true, 1000);
    f.types = f.types.replace("audio/wav", "audio/mp4");
    f.shapes = picture(2, "sound", "");
    let bytes = f.bytes();
    let deck = inspect(&bytes);
    assert_eq!(deck.clips()[&AUDIO].codec, Codec::AacLc);
    f.parts[0].1 = mp4(false, true, MAX_TRIM_MS as u32 + 1);
    blocked(&f, MediaError::InvalidTrim);
}

#[test]
fn media_item_and_part_limits_fail_closed() {
    let mut f = fixture();
    f.parts[0].1.resize(MAX_MEDIA_PART_BYTES + 1, 0);
    blocked(&f, MediaError::PartTooLarge);
    let mut f = fixture();
    f.shapes = (2..2 + MAX_MEDIA_ITEMS)
        .map(|id| picture(id, "sound", ""))
        .collect();
    let bytes = f.bytes();
    assert_eq!(inspect(&bytes).clips().len(), MAX_MEDIA_ITEMS);
    f.shapes.push_str(&picture(999, "sound", ""));
    let bytes = f.bytes();
    let deck = inspect(&bytes);
    assert_eq!(
        deck.diagnostics(),
        &[MediaDiagnostic {
            id: None,
            error: MediaError::TooManyItems
        }]
    );
    assert!(deck.clips().is_empty());
    assert_eq!(deck.original_bytes(), bytes);
}

#[test]
fn broken_archive_keeps_input_without_exposing_partial_state() {
    let bytes = b"not a package";
    let deck = inspect(bytes);
    assert!(matches!(
        deck.diagnostics(),
        [MediaDiagnostic {
            id: None,
            error: MediaError::Package(_)
        }]
    ));
    assert_eq!(deck.original_bytes(), bytes);
    assert!(deck.slides().is_empty());
}

#[test]
fn trim_changes_are_atomic_and_never_change_media_bytes() {
    let mut f = fixture();
    f.video();
    let bytes = f.bytes();
    let mut deck = inspect(&bytes);
    for id in [AUDIO, VIDEO] {
        deck.set_trim(id, 250, 500).unwrap();
        assert_eq!(deck.set_trim(id, 400, 1001), Err(MediaError::InvalidTrim));
        assert_eq!(deck.set_trim(id, 250, 250), Err(MediaError::InvalidTrim));
        assert_eq!(
            (deck.clips()[&id].start_ms, deck.clips()[&id].end_ms),
            (250, 500)
        );
    }
    let mut player = deck.controller();
    player.enter_slide(AUDIO.slide).unwrap();
    player.click(Some(AUDIO.object));
    player.advance(249);
    assert_eq!(player.positions()[&VIDEO], 499);
    player.advance(1);
    assert!(!player.positions().contains_key(&VIDEO));
    assert_eq!(player.positions()[&AUDIO], 250);
    assert_eq!(deck.original_bytes(), bytes);
    assert_eq!(deck.payload(VIDEO), Some(f.parts[1].1.as_slice()));
    assert_eq!(deck.payload(AUDIO), Some(f.parts[0].1.as_slice()));
    assert_eq!(inspect(&bytes).clips()[&VIDEO].start_ms, 100);
}

#[test]
fn legacy_wave_embed_accepts_a_slide_click_but_link_alone_is_blocked() {
    let mut f = fixture();
    f.rels = f.rels.replace(MEDIA, &format!("{R}/audio"));
    f.shapes = picture(2, "sound", "").replace("p14:media", "a:wavAudioFile");
    f.timing = timing(2, r#"<p:cond evt="onClick"/>"#, "", false);
    let bytes = f.bytes();
    let deck = inspect(&bytes);
    let mut player = deck.controller();
    player.enter_slide(AUDIO.slide).unwrap();
    player.click(Some(AUDIO.object));
    assert!(player.positions().is_empty());
    player.click(None);
    assert_eq!(player.positions()[&AUDIO], 0);
    f.shapes = f
        .shapes
        .replace("a:wavAudioFile", "a:audioFile")
        .replace("r:embed", "r:link");
    blocked(&f, MediaError::ExternalOrLinked);
}

#[test]
fn conflicting_bindings_and_relationship_ids_block_the_deck() {
    let mut rels = fixture();
    rels.rels = rels.rels.repeat(2);
    let mut timing = fixture();
    timing.timing = timing.timing.repeat(2);
    for (f, error) in [
        (rels, MediaError::InvalidRelationship),
        (timing, MediaError::InvalidTiming),
    ] {
        let bytes = f.bytes();
        let deck = inspect(&bytes);
        assert!(deck.clips().is_empty());
        assert_eq!(deck.diagnostics(), &[MediaDiagnostic { id: None, error }]);
    }
}

use proptest::prelude::*;
use proptest::test_runner::RngSeed;

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(1107),
        ..ProptestConfig::default()
    })]
    #[test]
    fn truncated_media_never_starts_or_changes_the_original(video in any::<bool>(), cut in any::<usize>()) {
        let mut f = fixture();
        if video {
            f.video();
        }
        let media = &mut f.parts[usize::from(video)].1;
        media.truncate(cut % media.len());
        let bytes = f.bytes();
        let deck = inspect(&bytes);
        let id = if video { VIDEO } else { AUDIO };
        prop_assert_eq!(deck.original_bytes(), bytes.as_slice());
        prop_assert!(deck.payload(id).is_none());
        prop_assert_eq!(deck.diagnostics().len(),1);
        prop_assert_eq!(deck.diagnostics()[0].id,Some(id));
        let mut player = deck.controller();
        player.enter_slide(AUDIO.slide).unwrap();
        player.click(Some(AUDIO.object));
        prop_assert!(!player.positions().contains_key(&id));
    }
}

#[test]
fn mixed_timing_keeps_transition_animation_and_media_triggers_independent() {
    use setjoin_presentation_format::{
        AnimationEffect, AnimationStartMode, AnimationStep, AnimationTimeline, CardinalDirection,
        ComplexTransition, MotionPath, SlideTransition, SpatialTransition, TransitionEffect,
    };

    let mut f = fixture();
    f.video();
    // Keep media time-node IDs distinct from the animation writer's IDs.
    f.timing = f.timing.replace("<p:cTn id=\"", "<p:cTn id=\"10");
    let animation = AnimationTimeline::new(vec![AnimationStep {
        target: VIDEO.object,
        start: AnimationStartMode::OnShapeClick(AUDIO.object),
        effect: AnimationEffect::MotionPath(MotionPath::parse("M 0 0 L 1 1").unwrap()),
        duration_ms: 200,
        delay_ms: 30,
        repeat_count: 1,
    }])
    .unwrap()
    .to_xml();
    let (_, list) = animation.split_once("<p:tnLst>").unwrap();
    f.timing
        .push_str(list.strip_suffix("</p:tnLst></p:timing>").unwrap());

    for effect in [
        TransitionEffect::Spatial(SpatialTransition::Pan(CardinalDirection::Left)),
        TransitionEffect::Complex(ComplexTransition::Wind),
    ] {
        let transition = SlideTransition::new(effect)
            .to_alternate_content_xml()
            .unwrap();
        let bytes = f.bytes_with_transition(&transition);
        let original = open(bytes.clone()).into_read_only().unwrap();
        assert_eq!(original.original_bytes(), bytes);
        let mut deck = inspect(original.original_bytes());
        assert!(deck.diagnostics().is_empty());
        assert_eq!(deck.clips().len(), 2);
        deck.set_trim(VIDEO, 200, 700).unwrap();
        let mut player = deck.controller();
        player.enter_slide(AUDIO.slide).unwrap();
        assert_eq!(player.positions().len(), 1);
        assert_eq!(player.positions()[&AUDIO], 100);
        player.click(Some(AUDIO.object));
        assert_eq!(player.positions()[&VIDEO], 200);
        assert_eq!(deck.original_bytes(), bytes);
        let reopened = inspect(deck.original_bytes());
        assert_eq!(reopened.clips()[&VIDEO].start_ms, 100);
        assert_eq!(
            reopened.payload(VIDEO),
            Some(mp4(true, true, 1000).as_slice())
        );
    }
}
