//! Translation of normalised desktop input into IronRDP input operations.

use std::time::Duration;

use ironrdp_input::{MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use tokio::time::{Instant, sleep_until};
use warpgate_core::DesktopInput;

use crate::clipboard::OfferAcks;

/// inputs queued while waiting for clipboard ack from target to avoid races between clipboard sets and pasting
pub struct InputHold {
    acks: OfferAcks,
    timeout: Duration,
    ops: Vec<Operation>,
    deadline: Option<Instant>,
}

impl InputHold {
    pub const fn new(acks: OfferAcks, timeout: Duration) -> Self {
        Self {
            acks,
            timeout,
            ops: Vec::new(),
            deadline: None,
        }
    }

    /// return or queues ops
    pub fn admit(&mut self, ops: Vec<Operation>) -> Option<Vec<Operation>> {
        if self.deadline.is_none() && !self.acks.pending() {
            return Some(ops);
        }
        self.ops.extend(ops);
        self.deadline
            .get_or_insert_with(|| Instant::now() + self.timeout);
        None
    }

    pub async fn released(&mut self) -> Vec<Operation> {
        let Some(deadline) = self.deadline else {
            return std::future::pending().await;
        };
        if self.acks.pending() {
            sleep_until(deadline).await;
            self.acks.abandon();
        }
        self.deadline = None;
        std::mem::take(&mut self.ops)
    }
}

/// RDP expresses wheel movement in rotation units; one notch is 120 of them.
const WHEEL_UNITS_PER_NOTCH: i16 = 120;

/// Append the IronRDP operations for one input event. Events RDP has no equivalent for
/// (clipboard, refresh) produce nothing.
pub fn translate(input: &DesktopInput, ops: &mut Vec<Operation>) {
    match *input {
        DesktopInput::Pointer { x, y, buttons } => {
            ops.push(Operation::MouseMove(MousePosition { x, y }));
            // Reconcile button state from the bitmask (bit0=left, bit1=middle, bit2=right).
            for (bit, button) in [
                (0u8, MouseButton::Left),
                (1, MouseButton::Middle),
                (2, MouseButton::Right),
            ] {
                if buttons & (1 << bit) != 0 {
                    ops.push(Operation::MouseButtonPressed(button));
                } else {
                    ops.push(Operation::MouseButtonReleased(button));
                }
            }
        }
        DesktopInput::Wheel {
            vertical,
            delta,
            units,
            ..
        } => {
            // Pass a viewer's exact rotation through, so the target scrolls smoothly the
            // way it would with that wheel attached locally.
            let rotation_units =
                units.unwrap_or_else(|| delta.saturating_mul(WHEEL_UNITS_PER_NOTCH));
            if rotation_units != 0 {
                ops.push(Operation::WheelRotations(WheelRotations {
                    is_vertical: vertical,
                    rotation_units,
                }));
            }
        }
        DesktopInput::Key {
            keysym,
            scancode,
            down,
        } => {
            // Prefer the physical key position: it is what an RDP client natively sends, so
            // the target's own keyboard layout decides the character. Translating a keysym
            // instead would pin the session to the US layout the table below encodes.
            let position = scancode
                .map(|s| (s.extended, s.code))
                .or_else(|| keysym.and_then(keysym_to_scancode));
            if let Some((extended, code)) = position {
                let scancode = Scancode::from_u8(extended, code);
                ops.push(if down {
                    Operation::KeyPressed(scancode)
                } else {
                    Operation::KeyReleased(scancode)
                });
            } else if let Some(c) = keysym.and_then(char::from_u32) {
                // Printable key without a known scancode: use Unicode input.
                ops.push(if down {
                    Operation::UnicodeKeyPressed(c)
                } else {
                    Operation::UnicodeKeyReleased(c)
                });
            }
        }
        // Resize is not a fastpath input; it is sent over the Display Control DVC
        // directly from the active loop.
        DesktopInput::Clipboard(_) | DesktopInput::Refresh | DesktopInput::Resize { .. } => {}
    }
}

/// Maps an X11 keysym (as produced by the browser client) to a US-layout PC/AT
/// scancode (set 1 "make" code) so modifier combinations work. Returns
/// `(extended, code)`.
fn keysym_to_scancode(keysym: u32) -> Option<(bool, u8)> {
    // X11 function/control keysyms (0xff..)
    let special = match keysym {
        0xff08 => (false, 0x0E),                                    // Backspace
        0xff09 => (false, 0x0F),                                    // Tab
        0xff0d => (false, 0x1C),                                    // Enter
        0xff1b => (false, 0x01),                                    // Escape
        0xffff => (true, 0x53),                                     // Delete
        0xff50 => (true, 0x47),                                     // Home
        0xff51 => (true, 0x4B),                                     // Left
        0xff52 => (true, 0x48),                                     // Up
        0xff53 => (true, 0x4D),                                     // Right
        0xff54 => (true, 0x50),                                     // Down
        0xff55 => (true, 0x49),                                     // PageUp
        0xff56 => (true, 0x51),                                     // PageDown
        0xff57 => (true, 0x4F),                                     // End
        0xff63 => (true, 0x52),                                     // Insert
        0xffe1 => (false, 0x2A),                                    // Shift
        0xffe3 => (false, 0x1D),                                    // Control
        0xffe9 => (false, 0x38),                                    // Alt
        0xffe5 => (false, 0x3A),                                    // CapsLock
        0xffbe..=0xffc7 => (false, 0x3B + (keysym - 0xffbe) as u8), // F1..F10
        0xffc8 => (false, 0x57),                                    // F11
        0xffc9 => (false, 0x58),                                    // F12
        _ => (false, 0xFF),
    };
    if special.1 != 0xFF {
        return Some(special);
    }

    // Printable ASCII -> base-key scancode (shift is sent separately).
    let ch = char::from_u32(keysym)?.to_ascii_lowercase();
    let code = match ch {
        '1' | '!' => 0x02,
        '2' | '@' => 0x03,
        '3' | '#' => 0x04,
        '4' | '$' => 0x05,
        '5' | '%' => 0x06,
        '6' | '^' => 0x07,
        '7' | '&' => 0x08,
        '8' | '*' => 0x09,
        '9' | '(' => 0x0A,
        '0' | ')' => 0x0B,
        '-' | '_' => 0x0C,
        '=' | '+' => 0x0D,
        'q' => 0x10,
        'w' => 0x11,
        'e' => 0x12,
        'r' => 0x13,
        't' => 0x14,
        'y' => 0x15,
        'u' => 0x16,
        'i' => 0x17,
        'o' => 0x18,
        'p' => 0x19,
        '[' | '{' => 0x1A,
        ']' | '}' => 0x1B,
        'a' => 0x1E,
        's' => 0x1F,
        'd' => 0x20,
        'f' => 0x21,
        'g' => 0x22,
        'h' => 0x23,
        'j' => 0x24,
        'k' => 0x25,
        'l' => 0x26,
        ';' | ':' => 0x27,
        '\'' | '"' => 0x28,
        '`' | '~' => 0x29,
        '\\' | '|' => 0x2B,
        'z' => 0x2C,
        'x' => 0x2D,
        'c' => 0x2E,
        'v' => 0x2F,
        'b' => 0x30,
        'n' => 0x31,
        'm' => 0x32,
        ',' | '<' => 0x33,
        '.' | '>' => 0x34,
        '/' | '?' => 0x35,
        ' ' => 0x39,
        _ => return None,
    };
    Some((false, code))
}

#[cfg(test)]
mod tests {
    use warpgate_core::Scancode as KeyPosition;

    use super::*;

    fn translate_key(keysym: Option<u32>, scancode: Option<KeyPosition>) -> Vec<Operation> {
        let mut ops = vec![];
        translate(
            &DesktopInput::Key {
                keysym,
                scancode,
                down: true,
            },
            &mut ops,
        );
        ops
    }

    /// An AZERTY viewer typing `a` reports the keysym `a` but the physical `Q` key; the
    /// position must win, or the target's layout would turn it back into `q`.
    #[test]
    fn scancode_wins_over_keysym() {
        let ops = translate_key(
            Some(u32::from('a')),
            Some(KeyPosition {
                code: 0x10,
                extended: false,
            }),
        );
        assert!(
            matches!(*ops.as_slice(), [Operation::KeyPressed(s)] if s.as_u8() == (false, 0x10))
        );
    }

    #[test]
    fn keysym_only_falls_back_to_us_layout_then_unicode() {
        let ops = translate_key(Some(u32::from('a')), None);
        assert!(
            matches!(*ops.as_slice(), [Operation::KeyPressed(s)] if s.as_u8() == (false, 0x1E))
        );

        let ops = translate_key(Some(u32::from('é')), None);
        assert!(matches!(
            *ops.as_slice(),
            [Operation::UnicodeKeyPressed('é')]
        ));
    }

    #[test]
    fn key_without_either_representation_is_dropped() {
        assert!(translate_key(None, None).is_empty());
    }

    const TIMEOUT: Duration = Duration::from_secs(1);

    fn moves(xs: &[u16]) -> Vec<Operation> {
        xs.iter()
            .map(|&x| Operation::MouseMove(MousePosition { x, y: 0 }))
            .collect()
    }

    fn xs(ops: &[Operation]) -> Vec<u16> {
        ops.iter()
            .map(|op| match op {
                Operation::MouseMove(position) => position.x,
                other => panic!("unexpected {other:?}"),
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn input_passes_straight_through_with_nothing_to_acknowledge() {
        let mut hold = InputHold::new(OfferAcks::default(), TIMEOUT);
        assert_eq!(xs(&hold.admit(moves(&[1])).unwrap()), [1]);
        assert!(
            tokio::time::timeout(TIMEOUT * 2, hold.released())
                .await
                .is_err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn input_waits_for_the_acknowledgement_and_keeps_its_order() {
        let acks = OfferAcks::default();
        let mut hold = InputHold::new(acks.clone(), TIMEOUT);

        acks.announced();
        assert!(hold.admit(moves(&[1])).is_none());
        assert!(
            tokio::time::timeout(TIMEOUT / 2, hold.released())
                .await
                .is_err()
        );

        // Acknowledged, but what arrives now still goes behind what is waiting.
        acks.acknowledged();
        assert!(hold.admit(moves(&[2])).is_none());
        assert_eq!(xs(&hold.released().await), [1, 2]);
        assert_eq!(xs(&hold.admit(moves(&[3])).unwrap()), [3]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_target_only_holds_input_for_the_timeout() {
        let acks = OfferAcks::default();
        let mut hold = InputHold::new(acks.clone(), TIMEOUT);

        acks.announced();
        assert!(hold.admit(moves(&[1])).is_none());
        let started = Instant::now();
        assert_eq!(xs(&hold.released().await), [1]);
        assert_eq!(started.elapsed(), TIMEOUT);
        assert_eq!(xs(&hold.admit(moves(&[2])).unwrap()), [2]);
    }
}

#[cfg(test)]
mod wheel_translate_tests {
    use super::*;

    fn rotation(units: Option<i16>, delta: i16) -> Vec<i16> {
        let mut ops = Vec::new();
        translate(
            &DesktopInput::Wheel {
                x: 0,
                y: 0,
                vertical: true,
                delta,
                units,
            },
            &mut ops,
        );
        ops.into_iter()
            .filter_map(|op| match op {
                Operation::WheelRotations(w) => Some(w.rotation_units),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn exact_units_win_over_notches() {
        assert_eq!(rotation(Some(15), 0), vec![15]);
        assert_eq!(rotation(Some(-240), -2), vec![-240]);
    }

    #[test]
    fn notches_without_units_are_scaled() {
        assert_eq!(rotation(None, 1), vec![120]);
        assert!(rotation(None, 0).is_empty());
    }
}
