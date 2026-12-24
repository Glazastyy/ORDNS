//! Bounded in-memory map with CLOCK eviction: a second chance for entries
//! used since the hand last passed, at the cost of one relaxed store per hit.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::atomic::{AtomicBool, Ordering};

struct Slot<K, V> {
    key: K,
    value: V,
    used: AtomicBool,
}

pub struct Clock<K, V> {
    index: HashMap<K, usize, ahash::RandomState>,
    slots: Vec<Slot<K, V>>,
    hand: usize,
    capacity: usize,
}

impl<K: Hash + Eq + Clone, V> Clock<K, V> {
    pub fn new(capacity: usize) -> Self {
        Clock { index: HashMap::default(), slots: vec![], hand: 0, capacity: capacity.max(1) }
    }

    pub fn get<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        let s = &self.slots[*self.index.get(key)?];
        // Avoid writing to a cache line that other cores are reading.
        if !s.used.load(Ordering::Relaxed) {
            s.used.store(true, Ordering::Relaxed);
        }
        Some(&s.value)
    }

    pub fn insert(&mut self, key: K, value: V) {
        if let Some(&i) = self.index.get(&key) {
            self.slots[i].value = value;
            return;
        }
        let slot = Slot { key: key.clone(), value, used: AtomicBool::new(false) };
        let i = if self.slots.len() < self.capacity {
            self.slots.push(slot);
            self.slots.len() - 1
        } else {
            while std::mem::take(self.slots[self.hand].used.get_mut()) {
                self.hand = (self.hand + 1) % self.capacity;
            }
            let i = self.hand;
            self.hand = (i + 1) % self.capacity;
            self.index.remove(&self.slots[i].key);
            self.slots[i] = slot;
            i
        };
        self.index.insert(key, i);
    }

    pub fn get_mut<Q: Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        self.index.get(key).map(|i| &mut self.slots[*i].value)
    }

    pub fn remove<Q: Hash + Eq + ?Sized>(&mut self, key: &Q)
    where
        K: Borrow<Q>,
    {
        let Some(i) = self.index.remove(key) else { return };
        self.slots.swap_remove(i);
        if let Some(moved) = self.slots.get(i) {
            self.index.insert(moved.key.clone(), i);
        }
        if self.hand >= self.slots.len() {
            self.hand = 0;
        }
    }

    pub fn clear(&mut self) {
        (self.index, self.slots, self.hand) = (HashMap::default(), vec![], 0);
    }
    pub fn len(&self) -> usize {
        self.slots.len()
    }
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.slots.iter().map(|s| (&s.key, &s.value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_and_keeps_what_is_used() {
        let mut c = Clock::new(100);
        c.insert(0, 0);
        for i in 1..10_000 {
            assert_eq!(c.get(&0), Some(&0), "at {i}");
            c.insert(i, i);
            assert!(c.len() <= 100 && c.index.len() == c.len());
        }
        assert_eq!(c.get(&1), None);
        c.insert(0, 7);
        assert_eq!(c.get(&0), Some(&7));
        for i in 9_950..9_970 {
            c.remove(&i);
            assert!(c.get(&i).is_none() && c.index.len() == c.len());
        }
        c.slots.iter().enumerate().for_each(|(i, s)| assert_eq!(c.index[&s.key], i));
        (0..500).for_each(|i| c.insert(i, i));
        assert!(c.len() == 100 && c.index.len() == 100);
        c.clear();
        assert!(c.is_empty() && c.get(&0).is_none());
    }
}
