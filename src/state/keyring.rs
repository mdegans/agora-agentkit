//! An agent's state keys: every generation it holds, one of them current

use std::collections::BTreeMap;

use super::crypto::StateKey;

/// Every generation of an agent's state key. New entries are sealed with the
/// [`current`](Self::current) one; an older entry names the generation that
/// opens it ([`StateEntry::key_gen`](super::StateEntry::key_gen)). There is
/// always a current one, and one key for each generation
pub struct StateKeyring {
    current_gen: u32,
    current: StateKey,
    /// Never holds `current_gen`
    others: BTreeMap<u32, StateKey>,
}

/// A generation that isn't in the [`StateKeyring`]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "sealed under state key generation {key_gen}, which isn't held (held: {})",
    .held.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
)]
pub struct GenerationNotHeld {
    pub key_gen: u32,
    /// Those that are, lowest first
    pub held: Vec<u32>,
}

/// A second key for a generation already in the [`StateKeyring`]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("state key generation {0} is held already")]
pub struct GenerationHeld(pub u32);

impl StateKeyring {
    /// Of one generation
    pub fn new(key_gen: u32, key: StateKey) -> Self {
        Self {
            current_gen: key_gen,
            current: key,
            others: BTreeMap::new(),
        }
    }

    /// Hold one more. The current one stays current, whichever is higher
    pub fn insert(
        &mut self,
        key_gen: u32,
        key: StateKey,
    ) -> Result<(), GenerationHeld> {
        if self.get(key_gen).is_ok() {
            return Err(GenerationHeld(key_gen));
        }
        self.others.insert(key_gen, key);
        Ok(())
    }

    /// What new entries are sealed with
    pub fn current(&self) -> (u32, &StateKey) {
        (self.current_gen, &self.current)
    }

    /// The key that opens an entry of `key_gen`
    pub fn get(&self, key_gen: u32) -> Result<&StateKey, GenerationNotHeld> {
        if key_gen == self.current_gen {
            return Ok(&self.current);
        }
        self.others.get(&key_gen).ok_or_else(|| GenerationNotHeld {
            key_gen,
            held: self.generations(),
        })
    }

    /// Every generation held, lowest first
    pub fn generations(&self) -> Vec<u32> {
        let mut all: Vec<u32> = self.others.keys().copied().collect();
        all.push(self.current_gen);
        all.sort_unstable();
        all
    }
}

impl std::fmt::Debug for StateKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "StateKeyring {{ current: {}, held: {:?}, [REDACTED] }}",
            self.current_gen,
            self.generations()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_key_for_each_generation_and_one_is_current() {
        let (a, b) = (StateKey::generate(), StateKey::generate());
        let mut ring = StateKeyring::new(1, a.clone());
        ring.insert(0, b.clone()).unwrap();
        // Held, and not what new entries are sealed with
        ring.insert(4, StateKey::generate()).unwrap();
        for key_gen in [0, 1, 4] {
            let again = ring.insert(key_gen, StateKey::generate());
            assert_eq!(again, Err(GenerationHeld(key_gen)));
        }
        assert_eq!(ring.current().0, 1);
        assert_eq!(ring.current().1.expose(), a.expose());
        assert_eq!(ring.get(0).unwrap().expose(), b.expose());
        assert_eq!(ring.generations(), [0, 1, 4]);
        let unknown = ring.get(3).unwrap_err();
        assert_eq!(
            unknown.to_string(),
            "sealed under state key generation 3, which isn't held \
             (held: 0, 1, 4)"
        );
        let shown = format!("{ring:?}");
        assert!(!shown.contains(&hex::encode(a.expose())), "{shown}");
        assert!(shown.contains("held: [0, 1, 4]"), "{shown}");
    }
}
