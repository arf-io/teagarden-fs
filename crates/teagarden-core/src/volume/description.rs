//! A group description that reads as English and carries an encrypted note.
//!
//! The shared storage group needs a description like any other group, and an
//! empty one is a signal of its own. This module turns bytes into short
//! English-looking sentences and back, and wraps a user's note in a small
//! authenticated encryption first, so the sentences are the only thing
//! Telegram sees.
//!
//! # Grammar
//!
//! A description is one to six sentences. Each sentence is one of four
//! templates, listed here with an example:
//!
//! | # | Template | Example |
//! |---|----------|---------|
//! | 0 | `Adj Plural Verb Adj Plural.` | Quiet otters wander old harbors. |
//! | 1 | `Adj Plural Verb the Adj Noun.` | Quiet otters guard the old harbor. |
//! | 2 | `the Adj Noun Verbs Adj Plural.` | The quiet otter guards old harbors. |
//! | 3 | `Adj Plural Verb in Adj Plural.` | Quiet otters wander in old harbors. |
//!
//! `Adj`, `Noun` and `Verb` each draw from a list of exactly 256 words, so a
//! slot carries one byte. `Plural` is the noun with `s` added and `Verbs` is the
//! verb with `s` added: each is a list of 256 words of its own. The template
//! number carries two more bits, so a sentence holds 2 + 5 x 8 = 42 bits.
//!
//! The payload is the byte string `[length] ++ data`, written most significant
//! bit first into the sentences; whatever bits remain in the last sentence are
//! random filler that the decoder ignores. All five lists, and the fixed words
//! `the` and `in`, are disjoint, so each word names exactly one list and index,
//! and the sequence of lists names the template.
//!
//! # Capacity
//!
//! Telegram allows 255 characters in a supergroup description. The encoder
//! promises that any payload up to [`crate::volume::description::codec_capacity`] bytes fits, whatever its
//! bits: the capacity is derived from the longest word of each list, not from
//! averages.
//!
//! # Encryption
//!
//! Every description is exactly [`crate::volume::description::codec_capacity`] (30) codec bytes, so it is
//! always six sentences and the codec's own length byte is always 30: the text
//! shows neither the note's length nor whether there is a note.
//!
//! The note is placed in a fixed-size block, `length byte ++ note ++ random
//! pad`, and the block is encrypted under a 32-byte description key with a
//! synthetic nonce: the nonce is the first 12 bytes of a keyed BLAKE3 hash of
//! the whole block (pad included), it doubles as the authentication tag, and
//! ChaCha20 under a second subkey masks the block. The key is never used
//! directly: two BLAKE3 `derive_key` contexts give the MAC key and the cipher
//! key. Because the pad is random, the same note gives different text each
//! time. The pad shrinks as the note grows; a note of the longest length has
//! no pad, so it gives the same text each time. The codec's data is `tag ++
//! ciphertext`.
//!
//! What stays visible: the word lists and templates are fixed, so the text
//! marks itself as this codec to anyone who has the lists. It hides the note
//! and its length, not that the codec is in use.
//!
//! The word lists are the format. Changing a word makes every description
//! written with the old list unreadable, so the lists do not change once a
//! release has used them.

use std::collections::HashMap;
use std::sync::OnceLock;

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use rand::RngCore;
use subtle::ConstantTimeEq;

use super::description_words::{ADJECTIVES, NOUNS, VERBS};

/// Telegram's limit on a supergroup description, in characters.
pub const ABOUT_LIMIT: usize = 255;

/// Length of the description key.
pub const KEY_LEN: usize = 32;

/// Length of the synthetic nonce, which is also the authentication tag.
pub const TAG_LEN: usize = 12;

const TEMPLATE_BITS: usize = 2;
const SLOT_BITS: usize = 8;
const SLOTS_PER_SENTENCE: usize = 5;
const SENTENCE_BITS: usize = TEMPLATE_BITS + SLOTS_PER_SENTENCE * SLOT_BITS;

/// Why a description could not be produced or read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DescriptionError {
    /// The data does not fit in 255 characters.
    #[error("the description is {len} bytes; the limit is {max} bytes")]
    TooLong {
        /// Size of what was given.
        len: usize,
        /// Largest size that fits.
        max: usize,
    },
    /// The text is not made of the codec's sentences.
    #[error("the text is not a TeaGarden description: {0}")]
    Malformed(String),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Adj,
    Noun,
    Plural,
    Verb,
    Verbs,
}

#[derive(Clone, Copy)]
enum Slot {
    Word(Kind),
    Fixed(&'static str),
}

use Kind::{Adj, Noun, Plural, Verb, Verbs};
use Slot::{Fixed, Word};

const TEMPLATES: [&[Slot]; 4] = [
    &[Word(Adj), Word(Plural), Word(Verb), Word(Adj), Word(Plural)],
    &[
        Word(Adj),
        Word(Plural),
        Word(Verb),
        Fixed("the"),
        Word(Adj),
        Word(Noun),
    ],
    &[
        Fixed("the"),
        Word(Adj),
        Word(Noun),
        Word(Verbs),
        Word(Adj),
        Word(Plural),
    ],
    &[
        Word(Adj),
        Word(Plural),
        Word(Verb),
        Fixed("in"),
        Word(Adj),
        Word(Plural),
    ],
];

struct Vocab {
    /// The five lists, indexed by `Kind as usize`.
    lists: [Vec<String>; 5],
    /// Word to its list and index.
    index: HashMap<String, (Kind, u8)>,
}

fn vocab() -> &'static Vocab {
    static VOCAB: OnceLock<Vocab> = OnceLock::new();
    VOCAB.get_or_init(|| {
        let plain = |l: &[&str; 256]| l.iter().map(|w| (*w).to_string()).collect::<Vec<_>>();
        let with_s = |l: &[&str; 256]| l.iter().map(|w| format!("{w}s")).collect::<Vec<_>>();
        let lists = [
            plain(&ADJECTIVES),
            plain(&NOUNS),
            with_s(&NOUNS),
            plain(&VERBS),
            with_s(&VERBS),
        ];
        let kinds = [Adj, Noun, Plural, Verb, Verbs];
        let mut index = HashMap::new();
        for (kind, list) in kinds.iter().zip(&lists) {
            for (i, w) in list.iter().enumerate() {
                let prev = index.insert(w.clone(), (*kind, i as u8));
                assert!(prev.is_none(), "word {w} is in two lists");
            }
        }
        Vocab { lists, index }
    })
}

fn longest(kind: Kind) -> usize {
    vocab().lists[kind as usize]
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
}

/// The longest sentence template `t` can produce, in characters, with its
/// full stop.
fn longest_sentence(t: usize) -> usize {
    let slots = TEMPLATES[t];
    let words: usize = slots
        .iter()
        .map(|s| match s {
            Word(k) => longest(*k),
            Fixed(w) => w.len(),
        })
        .sum();
    words + (slots.len() - 1) + 1
}

/// The longest any sentence can be.
fn longest_any_sentence() -> usize {
    (0..TEMPLATES.len())
        .map(longest_sentence)
        .max()
        .unwrap_or(0)
}

/// Characters needed, at worst, for `sentences` sentences joined by spaces.
fn worst_case_len(sentences: usize) -> usize {
    sentences * longest_any_sentence() + sentences.saturating_sub(1)
}

fn sentences_for(data_len: usize) -> usize {
    (8 * (data_len + 1)).div_ceil(SENTENCE_BITS)
}

/// The most bytes the codec can carry in 255 characters, whatever their
/// values. One byte of the capacity is the length the decoder reads first, and
/// is not counted here.
pub fn codec_capacity() -> usize {
    (0..=255usize)
        .rev()
        .find(|n| worst_case_len(sentences_for(*n)) <= ABOUT_LIMIT)
        .unwrap_or(0)
}

/// Size of the encrypted block: the codec payload less the tag.
fn block_len() -> usize {
    codec_capacity().saturating_sub(TAG_LEN)
}

/// The longest note [`encode_description`] accepts, in bytes of UTF-8: the
/// block less its length byte.
pub fn plaintext_capacity() -> usize {
    block_len().saturating_sub(1)
}

// ---------------------------------------------------------------------------
// Bits
// ---------------------------------------------------------------------------

struct BitReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl BitReader<'_> {
    fn take(&mut self, n: usize) -> usize {
        let mut v = 0usize;
        for _ in 0..n {
            let bit = (self.bytes[self.pos / 8] >> (7 - self.pos % 8)) & 1;
            v = (v << 1) | usize::from(bit);
            self.pos += 1;
        }
        v
    }
}

#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    bits: usize,
}

impl BitWriter {
    fn put(&mut self, value: usize, n: usize) {
        for i in (0..n).rev() {
            if self.bits.is_multiple_of(8) {
                self.bytes.push(0);
            }
            let bit = ((value >> i) & 1) as u8;
            *self.bytes.last_mut().expect("a byte was pushed") |= bit << (7 - self.bits % 8);
            self.bits += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// Codec
// ---------------------------------------------------------------------------

/// Turn `data` into English-looking sentences of at most 255 characters.
///
/// Fails with [`DescriptionError::TooLong`] above [`crate::volume::description::codec_capacity`] bytes.
pub fn encode_bytes(data: &[u8]) -> Result<String, DescriptionError> {
    let max = codec_capacity();
    if data.len() > max {
        return Err(DescriptionError::TooLong {
            len: data.len(),
            max,
        });
    }
    let sentences = sentences_for(data.len());
    let mut payload = Vec::with_capacity(data.len() + 8);
    payload.push(data.len() as u8);
    payload.extend_from_slice(data);
    // Random filler for the bits after the data, so the last sentence is not
    // recognisable by an all-zero tail.
    let needed = (sentences * SENTENCE_BITS).div_ceil(8);
    let mut filler = vec![0u8; needed.saturating_sub(payload.len())];
    rand::thread_rng().fill_bytes(&mut filler);
    payload.extend_from_slice(&filler);

    let mut reader = BitReader {
        bytes: &payload,
        pos: 0,
    };
    let v = vocab();
    let mut out = Vec::with_capacity(sentences);
    for _ in 0..sentences {
        let template = reader.take(TEMPLATE_BITS);
        let mut words: Vec<String> = Vec::new();
        for slot in TEMPLATES[template] {
            match slot {
                Word(kind) => {
                    let i = reader.take(SLOT_BITS) as u8;
                    words.push(v.lists[*kind as usize][usize::from(i)].clone());
                }
                Fixed(w) => words.push((*w).to_string()),
            }
        }
        let mut sentence = words.join(" ");
        if let Some(first) = sentence.get_mut(0..1) {
            first.make_ascii_uppercase();
        }
        sentence.push('.');
        out.push(sentence);
    }
    let text = out.join(" ");
    debug_assert!(text.len() <= ABOUT_LIMIT, "{} characters", text.len());
    Ok(text)
}

/// Read the bytes back out of sentences made by [`encode_bytes`].
pub fn decode_bytes(text: &str) -> Result<Vec<u8>, DescriptionError> {
    let bad = |m: &str| DescriptionError::Malformed(m.to_string());
    let v = vocab();
    let text = text.trim();
    if !text.ends_with('.') {
        return Err(bad("it does not end with a full stop"));
    }
    let mut bits = BitWriter::default();
    for sentence in text.trim_end_matches('.').split('.') {
        let tokens: Vec<String> = sentence
            .split_whitespace()
            .map(str::to_ascii_lowercase)
            .collect();
        let mut matched = None;
        'templates: for (t, slots) in TEMPLATES.iter().enumerate() {
            if slots.len() != tokens.len() {
                continue;
            }
            let mut indices = Vec::with_capacity(SLOTS_PER_SENTENCE);
            for (slot, token) in slots.iter().zip(&tokens) {
                match slot {
                    Fixed(w) if token == w => {}
                    Word(kind) => match v.index.get(token) {
                        Some((k, i)) if k == kind => indices.push(*i),
                        _ => continue 'templates,
                    },
                    Fixed(_) => continue 'templates,
                }
            }
            matched = Some((t, indices));
            break;
        }
        let (t, indices) = matched.ok_or_else(|| bad("a sentence does not match any template"))?;
        bits.put(t, TEMPLATE_BITS);
        for i in indices {
            bits.put(usize::from(i), SLOT_BITS);
        }
    }
    let bytes = bits.bytes;
    let len = usize::from(*bytes.first().ok_or_else(|| bad("it is empty"))?);
    if bits.bits < 8 * (len + 1) {
        return Err(bad("it is shorter than its length says"));
    }
    Ok(bytes[1..=len].to_vec())
}

// ---------------------------------------------------------------------------
// Encryption
// ---------------------------------------------------------------------------

/// A new random description key.
pub fn generate_key() -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    rand::thread_rng().fill_bytes(&mut key);
    key
}

fn subkeys(key: &[u8; KEY_LEN]) -> ([u8; 32], [u8; 32]) {
    (
        blake3::derive_key("teagarden group description mac v1", key),
        blake3::derive_key("teagarden group description cipher v1", key),
    )
}

fn tag_for(mac_key: &[u8; 32], plaintext: &[u8]) -> [u8; TAG_LEN] {
    let hash = blake3::keyed_hash(mac_key, plaintext);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&hash.as_bytes()[..TAG_LEN]);
    tag
}

fn apply_keystream(cipher_key: &[u8; 32], nonce: &[u8; TAG_LEN], data: &mut [u8]) {
    let mut cipher = ChaCha20::new(cipher_key.into(), nonce.into());
    cipher.apply_keystream(data);
}

/// `tag ++ ciphertext` for `plaintext` under `key`.
fn seal(key: &[u8; KEY_LEN], plaintext: &[u8]) -> Vec<u8> {
    let (mac_key, cipher_key) = subkeys(key);
    let tag = tag_for(&mac_key, plaintext);
    let mut out = Vec::with_capacity(TAG_LEN + plaintext.len());
    out.extend_from_slice(&tag);
    out.extend_from_slice(plaintext);
    apply_keystream(&cipher_key, &tag, &mut out[TAG_LEN..]);
    out
}

/// The plaintext in `sealed`, or `None` if it was not made with `key`.
fn open(key: &[u8; KEY_LEN], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < TAG_LEN {
        return None;
    }
    let (mac_key, cipher_key) = subkeys(key);
    let (tag, ct) = sealed.split_at(TAG_LEN);
    let nonce: [u8; TAG_LEN] = tag.try_into().ok()?;
    let mut plaintext = ct.to_vec();
    apply_keystream(&cipher_key, &nonce, &mut plaintext);
    let expected = tag_for(&mac_key, &plaintext);
    bool::from(expected.ct_eq(&nonce)).then_some(plaintext)
}

/// Refuse a note that [`encode_description`] could not carry, with a message
/// that states the limit. Cheap and local, so callers can run it before they
/// contact Telegram.
pub fn check_description(plaintext: &str) -> Result<(), DescriptionError> {
    let max = plaintext_capacity();
    if plaintext.len() > max {
        return Err(DescriptionError::TooLong {
            len: plaintext.len(),
            max,
        });
    }
    Ok(())
}

/// `length byte ++ note ++ random pad`, [`block_len`] bytes.
fn note_block(note: &[u8]) -> Vec<u8> {
    let mut block = Vec::with_capacity(block_len());
    block.push(note.len() as u8);
    block.extend_from_slice(note);
    let pad_start = block.len();
    block.resize(block_len(), 0);
    rand::thread_rng().fill_bytes(&mut block[pad_start..]);
    block
}

/// The group description text for `plaintext` under `key`: always six
/// sentences, [`crate::volume::description::codec_capacity`] codec bytes.
///
/// With `None` the text carries random bytes, so a group without a note still
/// has an ordinary-looking description of the same shape; it cannot be told
/// from an encrypted note without the key, and with the key it reads as "no
/// note".
pub fn encode_description(
    key: &[u8; KEY_LEN],
    plaintext: Option<&str>,
) -> Result<String, DescriptionError> {
    match plaintext {
        Some(p) => {
            check_description(p)?;
            encode_bytes(&seal(key, &note_block(p.as_bytes())))
        }
        None => {
            let mut random = vec![0u8; codec_capacity()];
            rand::thread_rng().fill_bytes(&mut random);
            encode_bytes(&random)
        }
    }
}

/// The note hidden in `about`, or `None` when `about` holds no note made with
/// `key` (an empty description, a group made without a note, another key, or
/// text that was edited).
pub fn decode_description(
    key: &[u8; KEY_LEN],
    about: &str,
) -> Result<Option<String>, DescriptionError> {
    if about.trim().is_empty() {
        return Ok(None);
    }
    let sealed = decode_bytes(about)?;
    let Some(block) = open(key, &sealed) else {
        return Ok(None);
    };
    if block.len() != block_len() {
        return Ok(None);
    }
    let len = usize::from(block[0]);
    if len > plaintext_capacity() {
        return Ok(None);
    }
    Ok(String::from_utf8(block[1..=len].to_vec()).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn random_bytes(n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        rand::thread_rng().fill_bytes(&mut v);
        v
    }

    #[test]
    fn capacity_is_as_documented() {
        // 6 sentences of at most 41 characters (+5 spaces) fit in 255; 7 do
        // not. 6 x 42 bits = 252 bits = 31 bytes, one of them the length.
        assert_eq!(codec_capacity(), 30);
        assert_eq!(plaintext_capacity(), 17);
    }

    #[test]
    fn lists_are_256_lowercase_words_and_disjoint() {
        let v = vocab();
        let mut all = HashSet::new();
        for list in &v.lists {
            assert_eq!(list.len(), 256);
            for w in list {
                assert!(w.chars().all(|c| c.is_ascii_lowercase()), "{w}");
                assert!(all.insert(w.clone()), "{w} is in two lists");
            }
        }
        for fixed in ["the", "in"] {
            assert!(all.insert(fixed.to_string()), "{fixed} is in a list");
        }
        assert_eq!(v.index.len(), 5 * 256);
    }

    #[test]
    fn capacity_is_the_true_worst_case() {
        // Build the longest possible sentence of each template from the longest
        // word of each list and check the arithmetic against real text.
        let v = vocab();
        let longest_word = |k: Kind| {
            v.lists[k as usize]
                .iter()
                .max_by_key(|w| w.len())
                .unwrap()
                .clone()
        };
        let mut worst = 0;
        for slots in TEMPLATES {
            let words: Vec<String> = slots
                .iter()
                .map(|s| match s {
                    Word(k) => longest_word(*k),
                    Fixed(w) => (*w).to_string(),
                })
                .collect();
            worst = worst.max(words.join(" ").len() + 1);
        }
        assert_eq!(worst, longest_any_sentence());
        let n = codec_capacity();
        assert!(sentences_for(n) * worst + sentences_for(n) - 1 <= ABOUT_LIMIT);
        assert!(
            sentences_for(n + 1) * worst + sentences_for(n + 1) - 1 > ABOUT_LIMIT,
            "one more byte would not be guaranteed to fit"
        );
    }

    #[test]
    fn every_length_round_trips_and_fits() {
        for n in 0..=codec_capacity() {
            for _ in 0..150 {
                let data = random_bytes(n);
                let text = encode_bytes(&data).unwrap();
                assert!(text.chars().count() <= ABOUT_LIMIT, "{n}: {text}");
                assert!(text.is_ascii());
                assert_eq!(decode_bytes(&text).unwrap(), data, "{n}: {text}");
            }
        }
    }

    #[test]
    fn extreme_payloads_round_trip_and_fit() {
        for fill in [0x00u8, 0xFF, 0xAA, 0x55] {
            let data = vec![fill; codec_capacity()];
            let text = encode_bytes(&data).unwrap();
            assert!(text.len() <= ABOUT_LIMIT, "{fill:#x}: {} chars", text.len());
            assert_eq!(decode_bytes(&text).unwrap(), data);
        }
    }

    #[test]
    fn every_word_in_every_slot_round_trips() {
        // Each of the 256 values in every byte position of a 12-byte payload.
        for pos in 0..12 {
            for value in 0..=255u8 {
                let mut data = vec![0x5Au8; 12];
                data[pos] = value;
                let text = encode_bytes(&data).unwrap();
                assert_eq!(decode_bytes(&text).unwrap(), data);
            }
        }
    }

    #[test]
    fn output_is_only_listed_words_and_punctuation() {
        let v = vocab();
        for n in [0, 1, 7, 13, codec_capacity()] {
            let text = encode_bytes(&random_bytes(n)).unwrap();
            assert!(text.ends_with('.'));
            for sentence in text.split(". ").map(|s| s.trim_end_matches('.')) {
                let first = sentence.chars().next().unwrap();
                assert!(first.is_ascii_uppercase(), "{sentence}");
                for token in sentence.split(' ') {
                    let lower = token.to_ascii_lowercase();
                    assert!(
                        v.index.contains_key(&lower) || lower == "the" || lower == "in",
                        "{token:?} in {text}"
                    );
                    assert!(
                        token.chars().skip(1).all(|c| c.is_ascii_lowercase()),
                        "{token:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn all_templates_appear() {
        let mut seen = HashSet::new();
        for _ in 0..200 {
            let text = encode_bytes(&random_bytes(codec_capacity())).unwrap();
            for sentence in text.split(". ") {
                let lower = sentence.to_ascii_lowercase();
                seen.insert((
                    lower.starts_with("the "),
                    lower.contains(" the "),
                    lower.contains(" in "),
                ));
            }
        }
        assert_eq!(seen.len(), 4, "{seen:?}");
    }

    #[test]
    fn over_capacity_is_refused_with_the_limit() {
        let err = encode_bytes(&vec![0u8; codec_capacity() + 1]).unwrap_err();
        assert_eq!(err, DescriptionError::TooLong { len: 31, max: 30 });
        assert!(err.to_string().contains("limit is 30 bytes"), "{err}");
        let key = generate_key();
        let note = "x".repeat(plaintext_capacity() + 1);
        let err = encode_description(&key, Some(&note)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "the description is 18 bytes; the limit is 17 bytes"
        );
        assert_eq!(check_description(&note).unwrap_err(), err);
        assert!(check_description(&"x".repeat(17)).is_ok());
    }

    #[test]
    fn decode_rejects_text_that_is_not_ours() {
        for text in ["", "Hello there.", "Quiet otters wander.", "no full stop"] {
            assert!(
                decode_bytes(text).is_err(),
                "{text:?} should not decode: {:?}",
                decode_bytes(text)
            );
        }
        // A real text with one word swapped for a word of the wrong kind.
        let text = encode_bytes(&[1, 2, 3]).unwrap();
        let broken = text.replacen(' ', " zzz ", 1);
        assert!(decode_bytes(&broken).is_err());
    }

    #[test]
    fn note_round_trips_under_its_key() {
        let key = generate_key();
        for note in [
            "",
            "a",
            "meet at six",
            "snowed in",
            "olé, 17 bytes!!!",
            "exactly 17 bytes!",
        ] {
            assert!(note.len() <= 17, "{note}");
            let text = encode_description(&key, Some(note)).unwrap();
            assert!(text.len() <= ABOUT_LIMIT);
            assert_eq!(
                decode_description(&key, &text).unwrap().as_deref(),
                Some(note)
            );
        }
    }

    #[test]
    fn wrong_key_does_not_open_a_note() {
        let (k1, k2) = (generate_key(), generate_key());
        let text = encode_description(&k1, Some("the secret")).unwrap();
        assert_eq!(decode_description(&k2, &text).unwrap(), None);
        assert_eq!(
            decode_description(&k1, &text).unwrap().as_deref(),
            Some("the secret")
        );
    }

    #[test]
    fn edited_text_is_not_accepted() {
        let key = generate_key();
        let v = vocab();
        for _ in 0..50 {
            let text = encode_description(&key, Some("hello")).unwrap();
            // Change the second word of the text to the next word of its own
            // list: the text still parses, but the bytes differ.
            let mut tokens: Vec<String> = text.split(' ').map(str::to_string).collect();
            let second = tokens[1].trim_end_matches('.').to_ascii_lowercase();
            let (kind, i) = v.index[&second];
            tokens[1] = v.lists[kind as usize][usize::from(i.wrapping_add(1))].clone();
            let edited = tokens.join(" ");
            assert_ne!(edited, text);
            assert_eq!(decode_description(&key, &edited).unwrap(), None, "{edited}");
        }
    }

    #[test]
    fn the_same_note_gives_different_text_each_time() {
        let (k1, k2) = (generate_key(), generate_key());
        for note in ["", "a", "same", "twelve bytes"] {
            let a = encode_description(&k1, Some(note)).unwrap();
            let b = encode_description(&k1, Some(note)).unwrap();
            assert_ne!(a, b, "{note:?}");
            // Different from the very first sentence: the tag covers the pad.
            assert_ne!(a.split(". ").next(), b.split(". ").next(), "{note:?}");
            for t in [&a, &b] {
                assert_eq!(decode_description(&k1, t).unwrap().as_deref(), Some(note));
            }
            let c = encode_description(&k2, Some(note)).unwrap();
            assert_ne!(a.split(". ").next(), c.split(". ").next());
        }
    }

    #[test]
    fn a_note_with_no_room_for_a_pad_is_the_known_exception() {
        // The longest note fills the block, so nothing varies. Recorded in the
        // module docs and the TDD; this pins it.
        let key = generate_key();
        let note = "x".repeat(plaintext_capacity());
        let a = encode_description(&key, Some(&note)).unwrap();
        let b = encode_description(&key, Some(&note)).unwrap();
        assert_eq!(
            a.split(". ").take(5).collect::<Vec<_>>(),
            b.split(". ").take(5).collect::<Vec<_>>()
        );
        assert_eq!(
            decode_description(&key, &a).unwrap().as_deref(),
            Some(note.as_str())
        );
    }

    #[test]
    fn without_the_key_the_length_is_always_30_whatever_the_note() {
        let key = generate_key();
        let mut texts: Vec<String> = Vec::new();
        for n in 0..=plaintext_capacity() {
            texts.push(encode_description(&key, Some(&"n".repeat(n))).unwrap());
        }
        for _ in 0..20 {
            texts.push(encode_description(&key, None).unwrap());
        }
        for text in texts {
            // No key: the public codec alone gives the length byte and the data.
            let bytes = decode_bytes(&text).unwrap();
            assert_eq!(bytes.len(), 30, "{text}");
            assert_eq!(bytes.len(), codec_capacity());
            // The length byte is the constant 30: read it from the raw bits.
            let sentences = text.matches('.').count();
            assert_eq!(sentences, 6, "{text}");
            assert!(text.len() <= ABOUT_LIMIT);
        }
    }

    #[test]
    fn a_17_byte_note_works_and_18_is_refused_clearly() {
        let key = generate_key();
        let note = "seventeen bytes!!";
        assert_eq!(note.len(), 17);
        let text = encode_description(&key, Some(note)).unwrap();
        assert_eq!(
            decode_description(&key, &text).unwrap().as_deref(),
            Some(note)
        );
        let err = encode_description(&key, Some("eighteen bytes!!!!!")).unwrap_err();
        assert_eq!(
            err.to_string(),
            "the description is 19 bytes; the limit is 17 bytes"
        );
        let err = encode_description(&key, Some(&"y".repeat(18))).unwrap_err();
        assert_eq!(
            err.to_string(),
            "the description is 18 bytes; the limit is 17 bytes"
        );
    }

    #[test]
    fn no_note_encodes_random_text_that_reads_as_no_note() {
        let key = generate_key();
        let mut lengths = HashSet::new();
        for _ in 0..200 {
            let text = encode_description(&key, None).unwrap();
            assert!(!text.is_empty() && text.len() <= ABOUT_LIMIT);
            assert_eq!(decode_description(&key, &text).unwrap(), None);
            lengths.insert(text.len());
        }
        assert!(lengths.len() > 5, "text length varies");
        assert_eq!(decode_description(&key, "").unwrap(), None);
    }

    #[test]
    fn seal_and_open_work_on_raw_bytes() {
        let key = generate_key();
        for n in [0usize, 1, 17, 18, 100] {
            let p = random_bytes(n);
            let sealed = seal(&key, &p);
            assert_eq!(sealed.len(), TAG_LEN + n);
            assert_eq!(open(&key, &sealed), Some(p.clone()));
            if n > 0 {
                let mut bad = sealed.clone();
                *bad.last_mut().unwrap() ^= 1;
                assert_eq!(open(&key, &bad), None);
                assert_ne!(
                    &sealed[TAG_LEN..],
                    &p[..],
                    "the note is not stored in clear"
                );
            }
        }
        assert_eq!(open(&key, &[0u8; 5]), None);
    }
}
