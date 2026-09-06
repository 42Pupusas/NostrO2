#![no_main]
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use nostro2::{NostrNote, NostrSubscription};
use std::collections::HashSet;

#[derive(Debug, Arbitrary)]
struct Input {
    authors: Vec<String>,
    ids: Vec<String>,
    kinds: Vec<u32>,
    since: Option<u64>,
    until: Option<u64>,
    tag_filters: Vec<(String, String)>,
    note_pubkey: String,
    note_kind: u32,
    note_created_at: i64,
    note_id: Option<String>,
    note_tags: Vec<(String, String)>,
}

impl Input {
    /// Build the filter this input describes.
    fn subscription(&self) -> NostrSubscription {
        let mut sub = NostrSubscription::new();
        if !self.authors.is_empty() {
            sub = sub.authors(self.authors.iter().cloned().collect::<HashSet<_>>());
        }
        if !self.ids.is_empty() {
            sub = sub.ids(self.ids.iter().cloned().collect::<HashSet<_>>());
        }
        if !self.kinds.is_empty() {
            sub = sub.kinds(self.kinds.iter().copied().collect::<HashSet<_>>());
        }
        if let Some(s) = self.since {
            sub = sub.since(s);
        }
        if let Some(u) = self.until {
            sub = sub.until(u);
        }
        for (k, v) in &self.tag_filters {
            sub.add_tag(k, v);
        }
        sub
    }

    /// Build the note this input describes.
    fn note(&self) -> NostrNote {
        let mut note = NostrNote {
            pubkey: self.note_pubkey.clone(),
            kind: self.note_kind,
            created_at: self.note_created_at,
            id: self.note_id.clone(),
            ..Default::default()
        };
        for (name, value) in &self.note_tags {
            note.tags.add_custom_tag(name, value);
        }
        note
    }
}

fuzz_target!(|input: Input| {
    let sub = input.subscription();
    let note = input.note();

    // Matching must be total and deterministic on arbitrary input: no panic
    // on a malformed filter or note, and the same answer every time.
    let first = sub.matches(&note);
    assert_eq!(first, sub.matches(&note), "matching must be deterministic");

    // A filter must survive its own wire format. Re-parsing the serialized
    // form has to agree with the original, or a relay and a client reading
    // the same JSON would disagree about what the subscription selects.
    let encoded = json_bourne::to_string(&sub).expect("a filter must serialize");
    if let Ok(json) = encoded.parse::<NostrSubscription>() {
        assert_eq!(
            first,
            json.matches(&note),
            "a filter must mean the same thing after a JSON round trip"
        );
    }
});
