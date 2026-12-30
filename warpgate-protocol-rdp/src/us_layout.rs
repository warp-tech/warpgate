//! The main block of the US keyboard layout as PC/AT set-1 make codes. The hold screen maps
//! scancodes to characters with it, and the target client maps characters back to
//! scancodes. One table keeps both directions consistent

/// Per row: the first key's make code, then the plain and shifted characters of consecutive
/// keys
const ROWS: [(u8, &str, &str); 5] = [
    (0x02, "1234567890-=", "!@#$%^&*()_+"),
    (0x10, "qwertyuiop[]", "QWERTYUIOP{}"),
    (0x1e, "asdfghjkl;'`", "ASDFGHJKL:\"~"),
    (0x2b, "\\zxcvbnm,./", "|ZXCVBNM<>?"),
    (0x39, " ", " "),
];

/// The (plain, shifted) characters of the key with make code `code`
pub fn chars(code: u8) -> Option<(char, char)> {
    ROWS.iter().find_map(|(first, plain, shifted)| {
        let i = usize::from(code.checked_sub(*first)?);
        Some((
            char::from(*plain.as_bytes().get(i)?),
            char::from(*shifted.as_bytes().get(i)?),
        ))
    })
}

/// The make code of the key that produces `c`, plain or shifted
pub fn scancode(c: char) -> Option<u8> {
    ROWS.iter().find_map(|(first, plain, shifted)| {
        // The rows are ASCII. A byte offset equals a key offset
        let i = plain.find(c).or_else(|| shifted.find(c))?;
        first.checked_add(u8::try_from(i).ok()?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_directions_agree() {
        for (first, plain, shifted) in ROWS {
            for (i, (p, s)) in plain.chars().zip(shifted.chars()).enumerate() {
                let code = first + u8::try_from(i).unwrap();
                assert_eq!(chars(code), Some((p, s)), "code {code:#x}");
                assert_eq!(scancode(p), Some(code), "char {p:?}");
                assert_eq!(scancode(s), Some(code), "char {s:?}");
            }
        }
        assert_eq!(scancode('é'), None);
        assert_eq!(chars(0x3b), None); // F1
    }
}
