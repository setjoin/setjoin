//! Versioned canonical little-endian snapshot. All lengths and indexes are
//! bounded before encoding. The decoder borrows strings until limits pass.
use super::*;

const MAGIC: &[u8; 4] = b"SJR1";

#[derive(Default)]
struct Encoder(Vec<u8>);

impl Encoder {
    fn number(&mut self, value: u32) {
        self.0.extend(value.to_le_bytes());
    }

    fn string(&mut self, text: &str) {
        self.number(text.len() as u32);
        self.0.extend(text.as_bytes());
    }

    fn stamp(&mut self, stamp: &Stamp) {
        self.string(&stamp.actor);
        self.string(&stamp.date);
    }

    fn optional(&mut self, stamp: &Option<Stamp>) {
        self.0.push(u8::from(stamp.is_some()));
        if let Some(value) = stamp {
            self.stamp(value);
        }
    }
}

struct Decoder<'a>(&'a [u8]);

impl<'a> Decoder<'a> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (bytes, rest) = self.0.split_first_chunk().ok_or(InvalidSnapshot)?;
        self.0 = rest;
        Ok(*bytes)
    }

    fn number(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take()?))
    }

    fn count(&mut self, max: usize) -> Result<usize> {
        let n = self.number()? as usize;
        if n > max {
            return Err(Limit);
        }
        Ok(n)
    }

    fn flag(&mut self) -> Result<bool> {
        match self.take()? {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(InvalidSnapshot),
        }
    }

    fn string(&mut self, max: usize) -> Result<&'a str> {
        let n = self.count(max)?;
        let (bytes, rest) = self.0.split_at_checked(n).ok_or(InvalidSnapshot)?;
        self.0 = rest;
        std::str::from_utf8(bytes).map_err(|_| InvalidSnapshot)
    }

    fn stamp(&mut self) -> Result<Stamp> {
        Stamp::new(self.string(MAX_AUTHOR_BYTES)?, self.string(10)?)
    }

    fn optional(&mut self) -> Result<Option<Stamp>> {
        self.flag()?.then(|| self.stamp()).transpose()
    }

    fn slide(&mut self) -> Result<ReviewSlide> {
        let id = SlideId(self.number()?);
        let hidden = self.flag()?;
        let mut shapes = Vec::new();
        for _ in 0..self.count(MAX_SHAPES)? {
            shapes.push(ReviewShape {
                id: ObjectId(self.number()?),
                text: self.string(MAX_TEXT_BYTES)?.into(),
            });
        }
        Ok(ReviewSlide { id, hidden, shapes })
    }

    fn thread(&mut self) -> Result<CommentThread> {
        let slide = SlideId(self.number()?);
        let object = match self.number()? {
            0 => None,
            id => Some(ObjectId(id)),
        };
        let position = if self.flag()? {
            Some((self.number()?, self.number()?))
        } else {
            None
        };
        let mut thread = CommentThread {
            anchor: Anchor {
                slide,
                object,
                position,
            },
            resolved_by: self.optional()?,
            messages: Vec::new(),
        };
        for _ in 0..self.count(MAX_REPLIES + 1)? {
            let parent = self.count(MAX_REPLIES + 1)?.checked_sub(1);
            let author = self.stamp()?;
            let edited = self.optional()?;
            let text = self.string(MAX_TEXT_BYTES)?;
            check_text(text)?;
            thread.push(Comment {
                parent,
                author,
                edited,
                text: text.into(),
            })?;
        }
        Ok(thread)
    }
}

impl DeckVersion {
    pub fn export(&self, member: Member<'_>) -> Result<Vec<u8>> {
        member.read(self.revision)?;
        let mut out = Encoder::default();
        out.0.extend(MAGIC);
        out.0.extend(self.revision.to_le_bytes());
        out.number(self.slides.len() as u32);
        for slide in &self.slides {
            out.number(slide.id.0);
            out.0.push(slide.hidden.into());
            out.number(slide.shapes.len() as u32);
            for shape in &slide.shapes {
                out.number(shape.id.0);
                out.string(&shape.text);
            }
        }
        out.number(self.threads.len() as u32);
        for (&id, thread) in &self.threads {
            out.number(id);
            out.number(thread.anchor.slide.0);
            out.number(thread.anchor.object.map_or(0, ObjectId::get));
            out.0.push(thread.anchor.position.is_some().into());
            if let Some((x, y)) = thread.anchor.position {
                out.number(x);
                out.number(y);
            }
            out.optional(&thread.resolved_by);
            out.number(thread.messages.len() as u32);
            for message in &thread.messages {
                out.number(message.parent.map_or(0, |index| index as u32 + 1));
                out.stamp(&message.author);
                out.optional(&message.edited);
                out.string(&message.text);
            }
        }
        Ok(out.0)
    }

    /// The host must supply the authoritative revision independently of the bytes.
    pub fn reopen(member: Member<'_>, expected_revision: u64, bytes: &[u8]) -> Result<Self> {
        member.read(expected_revision)?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(Limit);
        }
        let mut input = Decoder(bytes);
        if &input.take()? != MAGIC {
            return Err(InvalidSnapshot);
        }
        let revision = u64::from_le_bytes(input.take()?);
        if revision != expected_revision {
            return Err(Denied);
        }
        let mut slides = Vec::new();
        for _ in 0..input.count(MAX_SLIDES)? {
            slides.push(input.slide()?);
        }
        let mut deck = Self::build(revision, slides)?;
        let mut previous = 0;
        for _ in 0..input.count(MAX_THREADS)? {
            let id = input.number()?;
            if id <= previous {
                return Err(InvalidThread);
            }
            previous = id;
            deck.insert_thread(id, input.thread()?)?;
        }
        if !input.0.is_empty() {
            return Err(InvalidSnapshot);
        }
        Ok(deck)
    }
}
