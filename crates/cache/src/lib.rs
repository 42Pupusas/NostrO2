use std::sync::{Arc, Mutex};

/// Event ID deduplication cache using std::sync::Mutex with LRU eviction
///
/// A `std::sync::Mutex` guarding an [`lru::LruCache`]. Not lock-free — the
/// mutex is held for the duration of each operation — but it was the fastest
/// strategy in benchmarks under realistic multi-threaded relay pool scenarios
/// (10-20 concurrent connections), beating sharded and lock-free alternatives.
///
/// Properties:
/// - Automatic LRU eviction, bounded memory
/// - Excellent performance under realistic concurrency
/// - Zero external dependencies beyond the `lru` crate
/// - Simple, predictable behavior
pub struct Cache {
    cache: Arc<Mutex<lru::LruCache<String, ()>>>,
}

impl Cache {
    /// Create a new cache with the specified capacity
    ///
    /// # Arguments
    /// * `capacity` - Maximum number of event IDs to cache
    ///
    /// # Panics
    /// Panics if `capacity` is `0`; an LRU cache must hold at least one entry.
    ///
    /// # Example
    /// ```
    /// use nostro2_cache::Cache;
    ///
    /// let cache = Cache::new(10_000);
    /// ```
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            cache: Arc::new(Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(capacity).unwrap(),
            ))),
        }
    }

    /// Insert an event ID into the cache
    ///
    /// Returns `true` if this is a new event (not seen before),
    /// `false` if the event was already in the cache (duplicate).
    ///
    /// # Example
    /// ```
    /// use nostro2_cache::Cache;
    ///
    /// let cache = Cache::new(10_000);
    ///
    /// if cache.insert("event_id_123".to_string()) {
    ///     println!("New event!");
    /// } else {
    ///     println!("Duplicate, skip");
    /// }
    /// ```
    pub fn insert(&self, id: String) -> bool {
        let mut cache = self.cache.lock().unwrap();
        cache.put(id, ()).is_none()
    }

    /// Check if the cache contains an event ID
    pub fn contains(&self, id: &str) -> bool {
        let mut cache = self.cache.lock().unwrap();
        cache.get(id).is_some()
    }

    /// Forget an event ID, returning whether it was present.
    ///
    /// [`insert`](Self::insert) doubles as a claim: the first caller to insert
    /// an id owns delivery of that event. A caller that then fails to deliver
    /// it must release the claim, or every later copy of the same event is
    /// suppressed as a duplicate of one that never arrived.
    pub fn remove(&self, id: &str) -> bool {
        let mut cache = self.cache.lock().unwrap();
        cache.pop(id).is_some()
    }

    /// Get the current number of cached event IDs
    pub fn len(&self) -> usize {
        self.cache.lock().unwrap().len()
    }

    /// Check if the cache is empty
    pub fn is_empty(&self) -> bool {
        self.cache.lock().unwrap().is_empty()
    }
}

impl Clone for Cache {
    fn clone(&self) -> Self {
        Self {
            cache: Arc::clone(&self.cache),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cache_basic() {
        let cache = Cache::new(10);
        assert!(cache.insert("id1".to_string()));
        assert!(!cache.insert("id1".to_string())); // Duplicate
        assert!(cache.contains("id1"));
    }

    #[test]
    fn test_cache_lru_eviction() {
        let cache = Cache::new(3);

        // Fill cache
        cache.insert("id1".to_string());
        cache.insert("id2".to_string());
        cache.insert("id3".to_string());

        // Insert 4th item, should evict oldest (id1)
        cache.insert("id4".to_string());

        assert!(!cache.contains("id1")); // Evicted
        assert!(cache.contains("id2"));
        assert!(cache.contains("id3"));
        assert!(cache.contains("id4"));
    }

    #[test]
    fn a_removed_id_can_be_inserted_again() {
        let cache = Cache::new(10);
        assert!(cache.insert("id1".to_string()));
        assert!(!cache.insert("id1".to_string()));

        assert!(cache.remove("id1"));
        assert!(!cache.contains("id1"));
        // The id is claimable again, which is the whole point of releasing it.
        assert!(cache.insert("id1".to_string()));
    }

    #[test]
    fn removing_an_absent_id_reports_it() {
        let cache = Cache::new(10);
        assert!(!cache.remove("never-seen"));
    }

    #[test]
    fn test_cache_len() {
        let cache = Cache::new(10);
        assert_eq!(cache.len(), 0);

        cache.insert("id1".to_string());
        assert_eq!(cache.len(), 1);

        cache.insert("id1".to_string()); // Duplicate
        assert_eq!(cache.len(), 1);

        cache.insert("id2".to_string());
        assert_eq!(cache.len(), 2);
    }
}
