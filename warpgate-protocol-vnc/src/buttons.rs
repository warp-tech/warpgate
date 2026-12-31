//! Conversion between the RFB pointer button mask and Warpgate's pointer and wheel inputs.
//! RFC 6143 §7.5.5 defines the mask

use std::iter;

use warpgate_core::{DesktopInput, WHEEL_UNITS_PER_NOTCH};

/// Left, middle and right. They have the same bits in RFB and in `DesktopInput::Pointer`
pub const POINTER_BUTTONS: u8 = 0x07;

/// RFB has no wheel event. One notch is a press and release of a scroll button
struct ScrollButton {
    mask: u8,
    vertical: bool,
    /// Up or right
    positive: bool,
}

/// RFB buttons 4 to 7: up, down, left, right
const SCROLL_BUTTONS: [ScrollButton; 4] = [
    ScrollButton {
        mask: 0x08,
        vertical: true,
        positive: true,
    },
    ScrollButton {
        mask: 0x10,
        vertical: true,
        positive: false,
    },
    ScrollButton {
        mask: 0x20,
        vertical: false,
        positive: false,
    },
    ScrollButton {
        mask: 0x40,
        vertical: false,
        positive: true,
    },
];

/// Mask bit of the scroll button for one notch in a direction
pub fn scroll_button(vertical: bool, positive: bool) -> u8 {
    SCROLL_BUTTONS
        .iter()
        .find(|button| button.vertical == vertical && button.positive == positive)
        .map_or(0, |button| button.mask)
}

/// Converts a viewer's successive button masks to pointer and wheel inputs
#[derive(Default)]
pub struct ViewerButtons {
    held: u8,
}

impl ViewerButtons {
    /// Returns the pointer input for `mask`, then one notch for each scroll button that
    /// `mask` newly presses
    pub fn inputs(
        &mut self,
        x: u16,
        y: u16,
        mask: u8,
    ) -> impl Iterator<Item = DesktopInput> + use<> {
        let pressed = mask & !self.held;
        self.held = mask;
        let pointer = DesktopInput::Pointer {
            x,
            y,
            buttons: mask & POINTER_BUTTONS,
        };
        let wheel = SCROLL_BUTTONS
            .iter()
            .filter(move |button| pressed & button.mask != 0)
            .map(move |button| DesktopInput::Wheel {
                x,
                y,
                vertical: button.vertical,
                rotation: if button.positive {
                    WHEEL_UNITS_PER_NOTCH
                } else {
                    -WHEEL_UNITS_PER_NOTCH
                },
            });
        iter::once(pointer).chain(wheel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (vertical, rotation) of the wheel inputs for each mask in turn
    fn wheel(masks: &[u8]) -> Vec<Vec<(bool, i16)>> {
        let mut buttons = ViewerButtons::default();
        masks
            .iter()
            .map(|&mask| {
                buttons
                    .inputs(0, 0, mask)
                    .filter_map(|input| match input {
                        DesktopInput::Wheel {
                            vertical, rotation, ..
                        } => Some((vertical, rotation)),
                        _ => None,
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    fn a_scroll_button_press_is_one_notch_in_its_direction() {
        for (vertical, positive, rotation) in [
            (true, true, 120),
            (true, false, -120),
            (false, true, 120),
            (false, false, -120),
        ] {
            let mask = scroll_button(vertical, positive);
            assert_eq!(wheel(&[mask]), [[(vertical, rotation)]]);
        }
    }

    #[test]
    fn a_held_scroll_button_is_one_press() {
        // A move reports the same mask again while the button is down
        let notch = vec![(true, 120)];
        assert_eq!(
            wheel(&[0x08, 0x08, 0x00, 0x08]),
            [notch.clone(), vec![], vec![], notch]
        );
    }

    #[test]
    fn the_pointer_input_has_no_scroll_buttons() {
        let mut buttons = ViewerButtons::default();
        let inputs: Vec<_> = buttons.inputs(3, 4, 0x01 | 0x08 | 0x80).collect();
        assert!(matches!(
            inputs.as_slice(),
            [
                DesktopInput::Pointer {
                    x: 3,
                    y: 4,
                    buttons: 0x01
                },
                DesktopInput::Wheel { x: 3, y: 4, .. }
            ]
        ));
    }
}
