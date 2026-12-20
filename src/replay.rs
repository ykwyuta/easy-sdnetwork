//! Sliding-window replay protection for transport counters (RFC 6479 style).

const WINDOW: u64 = 2048;
const WORDS: usize = (WINDOW / 64) as usize;

#[derive(Clone, Debug)]
pub struct ReplayWindow {
    /// Highest counter accepted so far (+1; 0 = nothing seen).
    top: u64,
    bits: [u64; WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub fn new() -> Self {
        ReplayWindow {
            top: 0,
            bits: [0; WORDS],
        }
    }

    fn bit(&self, c: u64) -> (usize, u64) {
        let i = c % WINDOW;
        ((i / 64) as usize, 1u64 << (i % 64))
    }

    /// Returns true (and records the counter) if `c` was not seen before and
    /// is not too old. Call only after the packet authenticated.
    pub fn check_and_update(&mut self, c: u64) -> bool {
        let next = c + 1;
        if next > self.top {
            // advance: clear the bits the window slides over
            let span = (next - self.top).min(WINDOW);
            for k in 0..span {
                let (w, b) = self.bit(self.top + k);
                self.bits[w] &= !b;
            }
            self.top = next;
            let (w, b) = self.bit(c);
            self.bits[w] |= b;
            return true;
        }
        if self.top - c > WINDOW - 64 {
            return false;
        }
        let (w, b) = self.bit(c);
        if self.bits[w] & b != 0 {
            return false;
        }
        self.bits[w] |= b;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_update(0));
        assert!(!w.check_and_update(0));
        assert!(w.check_and_update(5));
        assert!(w.check_and_update(3));
        assert!(!w.check_and_update(3));
        assert!(w.check_and_update(4000));
        assert!(!w.check_and_update(5));
        assert!(w.check_and_update(3999));
        assert!(!w.check_and_update(3999));
        assert!(w.check_and_update(100_000));
        assert!(!w.check_and_update(4000));
    }
}
