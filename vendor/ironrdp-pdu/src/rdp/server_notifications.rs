//! Server notifications sent during the session as Share Data PDUs: keyboard indicators, IME
//! status, beeps and connection status ([MS-RDPBCGR] 2.2.5.2, 2.2.8.2 and 2.2.9.1.1.5).
//!
//! [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr

use bitflags::bitflags;
use ironrdp_core::{Decode, DecodeResult, Encode, EncodeResult, ReadCursor, WriteCursor, ensure_fixed_part_size};

bitflags! {
    /// `ledFlags` of the Set Keyboard Indicators PDU.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
    pub struct KeyboardIndicators: u16 {
        const SCROLL_LOCK = 0x0001;
        const NUM_LOCK = 0x0002;
        const CAPS_LOCK = 0x0004;
        const KANA_LOCK = 0x0008;

        const _ = !0;
    }
}

/// [2.2.8.2.1.1] Set Keyboard Indicators PDU Data (TS_SET_KEYBOARD_INDICATORS_PDU)
///
/// Tells the client which toggle keys are on in the session.
///
/// [2.2.8.2.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/0d335d85-0bb7-4694-a58d-8ddefb447dab
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct SetKeyboardIndicatorsPdu {
    pub unit_id: u16,
    pub led_flags: KeyboardIndicators,
}

impl SetKeyboardIndicatorsPdu {
    const NAME: &'static str = "SetKeyboardIndicatorsPdu";

    const FIXED_PART_SIZE: usize = 2 /* unitId */ + 2 /* ledFlags */;
}

impl Encode for SetKeyboardIndicatorsPdu {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_fixed_part_size!(in: dst);
        dst.write_u16(self.unit_id);
        dst.write_u16(self.led_flags.bits());
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE
    }
}

impl<'de> Decode<'de> for SetKeyboardIndicatorsPdu {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);
        Ok(Self {
            unit_id: src.read_u16(),
            led_flags: KeyboardIndicators::from_bits_retain(src.read_u16()),
        })
    }
}

/// [2.2.8.2.2.1] Set Keyboard IME Status PDU Data (TS_SET_KEYBOARD_IME_STATUS_PDU)
///
/// Tells the client whether the session's Input Method Editor is open and in which conversion
/// mode, so a client IME can follow it.
///
/// [2.2.8.2.2.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/969d80fd-7ae0-4123-89a5-b5e53204d0df
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct SetKeyboardImeStatusPdu {
    pub unit_id: u16,
    /// `IME_STATE_CLOSED` (0) when the IME is closed, `IME_STATE_OPEN` (1) when it is open.
    pub ime_state: u32,
    /// IME conversion mode flags (`IME_CMODE_*`).
    pub ime_conv_mode: u32,
}

impl SetKeyboardImeStatusPdu {
    const NAME: &'static str = "SetKeyboardImeStatusPdu";

    const FIXED_PART_SIZE: usize = 2 /* unitId */ + 4 /* imeState */ + 4 /* imeConvMode */;
}

impl Encode for SetKeyboardImeStatusPdu {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_fixed_part_size!(in: dst);
        dst.write_u16(self.unit_id);
        dst.write_u32(self.ime_state);
        dst.write_u32(self.ime_conv_mode);
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE
    }
}

impl<'de> Decode<'de> for SetKeyboardImeStatusPdu {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);
        Ok(Self {
            unit_id: src.read_u16(),
            ime_state: src.read_u32(),
            ime_conv_mode: src.read_u32(),
        })
    }
}

/// [2.2.9.1.1.5.1] Play Sound PDU Data (TS_PLAY_SOUND_PDU_DATA)
///
/// Asks the client to beep.
///
/// [2.2.9.1.1.5.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/4c1683b2-3a92-4319-8f7e-2318b3546c02
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct PlaySoundPdu {
    /// Duration of the beep in milliseconds.
    pub duration: u32,
    /// Frequency of the beep in hertz.
    pub frequency: u32,
}

impl PlaySoundPdu {
    const NAME: &'static str = "PlaySoundPdu";

    const FIXED_PART_SIZE: usize = 4 /* duration */ + 4 /* frequency */;
}

impl Encode for PlaySoundPdu {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_fixed_part_size!(in: dst);
        dst.write_u32(self.duration);
        dst.write_u32(self.frequency);
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE
    }
}

impl<'de> Decode<'de> for PlaySoundPdu {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);
        Ok(Self {
            duration: src.read_u32(),
            frequency: src.read_u32(),
        })
    }
}

/// `statusCode` of the Status Info PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct StatusCode(pub u32);

impl StatusCode {
    pub const FINDING_DESTINATION: Self = Self(0x0000_0401);
    pub const LOADING_DESTINATION: Self = Self(0x0000_0402);
    pub const BRINGING_SESSION_ONLINE: Self = Self(0x0000_0403);
    pub const REDIRECTING: Self = Self(0x0000_0404);
    pub const VM_LOADING: Self = Self(0x0000_0501);
    pub const VM_WAKING: Self = Self(0x0000_0502);
    pub const VM_STARTING: Self = Self(0x0000_0503);
    pub const VM_STARTING_MONITORING: Self = Self(0x0000_0504);
    pub const VM_RETRYING_MONITORING: Self = Self(0x0000_0505);

    /// A short description of a known status, for display while the session is not ready.
    pub fn description(self) -> Option<&'static str> {
        match self {
            Self::FINDING_DESTINATION => Some("finding the destination server"),
            Self::LOADING_DESTINATION => Some("loading the destination server"),
            Self::BRINGING_SESSION_ONLINE => Some("bringing the session online"),
            Self::REDIRECTING => Some("redirecting to another server"),
            Self::VM_LOADING => Some("loading the virtual machine"),
            Self::VM_WAKING => Some("waking the virtual machine"),
            Self::VM_STARTING => Some("starting the virtual machine"),
            Self::VM_STARTING_MONITORING => Some("starting to monitor the virtual machine"),
            Self::VM_RETRYING_MONITORING => Some("retrying to monitor the virtual machine"),
            _ => None,
        }
    }
}

/// [2.2.5.2] Status Info PDU Data (TS_STATUS_INFO_PDU)
///
/// Reports progress while a Remote Desktop broker prepares the session.
///
/// [2.2.5.2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/21cda270-0923-4302-898a-1b89f4c4904d
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct StatusInfoPdu {
    pub status_code: StatusCode,
}

impl StatusInfoPdu {
    const NAME: &'static str = "StatusInfoPdu";

    const FIXED_PART_SIZE: usize = 4 /* statusCode */;
}

impl Encode for StatusInfoPdu {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_fixed_part_size!(in: dst);
        dst.write_u32(self.status_code.0);
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE
    }
}

impl<'de> Decode<'de> for StatusInfoPdu {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);
        Ok(Self {
            status_code: StatusCode(src.read_u32()),
        })
    }
}
