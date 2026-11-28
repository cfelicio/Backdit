//! Bounded LRU map without external crate dependencies.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

/// Fixed-capacity LRU map with amortized O(1) lookup, touch, and eviction.
pub struct BoundedLruMap<K, V> {
    capacity: usize,
    seq: u64,
    map: HashMap<K, (V, u64)>,
    order: VecDeque<(K, u64)>,
}

impl<K, V> BoundedLruMap<K, V>
where
    K: Eq + Hash + Clone,
{
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            seq: 0,
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        if self.seq == 0 {
            // Re-number in-place on 64-bit wraparound (practically unreachable).
            let mut ordered: Vec<(K, u64)> =
                self.map.iter().map(|(k, (_, s))| (k.clone(), *s)).collect();
            ordered.sort_by_key(|(_, s)| *s);
            self.order.clear();
            let mut s = 1u64;
            for (k, _) in ordered {
                if let Some((_, entry_seq)) = self.map.get_mut(&k) {
                    *entry_seq = s;
                    self.order.push_back((k, s));
                    s += 1;
                }
            }
            self.seq = s;
        }
        self.seq
    }

    fn compact_if_needed(&mut self) {
        if self.order.len() <= self.capacity.saturating_mul(4) {
            return;
        }
        let mut live: Vec<(K, u64)> = self.map.iter().map(|(k, (_, s))| (k.clone(), *s)).collect();
        live.sort_by_key(|(_, s)| *s);
        self.order = live.into_iter().collect();
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        if !self.map.contains_key(key) {
            return None;
        }
        let seq = self.next_seq();
        if let Some((_, entry_seq)) = self.map.get_mut(key) {
            *entry_seq = seq;
            self.order.push_back((key.clone(), seq));
        }
        self.compact_if_needed();
        self.map.get_mut(key).map(|(v, _)| v)
    }

    pub fn get_or_insert_with(&mut self, key: K, init: impl FnOnce() -> V) -> &mut V {
        let seq = self.next_seq();
        if self.map.contains_key(&key) {
            self.order.push_back((key.clone(), seq));
            self.compact_if_needed();
            let entry = self.map.entry(key).or_insert_with(|| (init(), seq));
            entry.1 = seq;
            return &mut entry.0;
        }
        while self.map.len() >= self.capacity {
            let mut evicted = false;
            while let Some((oldest_key, oldest_seq)) = self.order.pop_front() {
                if self
                    .map
                    .get(&oldest_key)
                    .is_some_and(|(_, cur_seq)| *cur_seq == oldest_seq)
                {
                    self.map.remove(&oldest_key);
                    evicted = true;
                    break;
                }
            }
            if !evicted {
                if let Some(any_key) = self.map.keys().next().cloned() {
                    self.map.remove(&any_key);
                } else {
                    break;
                }
            }
        }
        self.order.push_back((key.clone(), seq));
        self.compact_if_needed();
        &mut self.map.entry(key).or_insert_with(|| (init(), seq)).0
    }

    pub fn peek(&self, key: &K) -> Option<&V> {
        self.map.get(key).map(|(v, _)| v)
    }

    pub fn contains_key(&self, key: &K) -> bool {
        self.map.contains_key(key)
    }
}
