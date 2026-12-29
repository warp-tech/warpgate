use ironrdp_core::{
    Decode, DecodeResult, Encode, EncodeResult, ReadCursor, WriteCursor, cast_length, ensure_fixed_part_size,
    ensure_size, invalid_field_err, read_padding, write_padding,
};
use ironrdp_str::unframed::UnframedString;

const TERMINATOR_SIZE: usize = 2;
const DOMAIN_NAME_SIZE_FIELD_SIZE: usize = 4;
const DOMAIN_NAME_SIZE_V1: usize = 52;
const USER_NAME_SIZE_FIELD_SIZE: usize = 4;
const USER_NAME_SIZE_V1: usize = 512;
const ID_SESSION_SIZE: usize = 4;

const SAVE_SESSION_PDU_VERSION_ONE: u16 = 0x0001;
const LOGON_INFO_V2_SIZE: usize = 18;
const LOGON_INFO_V2_PADDING_SIZE: usize = 558;
const DOMAIN_NAME_SIZE_V2: usize = 52;
const USER_NAME_SIZE_V2: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct LogonInfoVersion1 {
    pub logon_info: LogonInfo,
}

impl LogonInfoVersion1 {
    const NAME: &'static str = "LogonInfoVersion1";

    const FIXED_PART_SIZE: usize = DOMAIN_NAME_SIZE_FIELD_SIZE
        + DOMAIN_NAME_SIZE_V1
        + USER_NAME_SIZE_FIELD_SIZE
        + USER_NAME_SIZE_V1
        + ID_SESSION_SIZE;
}

impl Encode for LogonInfoVersion1 {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_size!(in: dst, size: self.size());

        let (domain_name_size, user_name_size) = self.logon_info.encoded_name_sizes();
        if DOMAIN_NAME_SIZE_V1 < domain_name_size {
            return Err(invalid_field_err!("domainNameSize", "domain name is too long", in: dst));
        }
        if USER_NAME_SIZE_V1 < user_name_size {
            return Err(invalid_field_err!("userNameSize", "user name is too long", in: dst));
        }

        dst.write_u32(cast_length!("domainNameSize", domain_name_size, in: dst)?);
        self.logon_info.domain_name.encode_into(dst)?;
        write_padding!(dst, DOMAIN_NAME_SIZE_V1 - domain_name_size + TERMINATOR_SIZE); // Domain terminator and padding
        dst.write_u32(cast_length!("userNameSize", user_name_size, in: dst)?);
        self.logon_info.user_name.encode_into(dst)?;
        write_padding!(dst, USER_NAME_SIZE_V1 - user_name_size + TERMINATOR_SIZE); // UserName terminator and padding
        dst.write_u32(self.logon_info.session_id);

        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE
    }
}

impl<'de> Decode<'de> for LogonInfoVersion1 {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);

        let domain_name_size: usize = cast_length!("domainNameSize", src.read_u32(), in: src)?;
        if domain_name_size > DOMAIN_NAME_SIZE_V1 {
            return Err(invalid_field_err!("domainNameSize", "invalid domain name size", in: src));
        }

        let domain_name = UnframedString::decode(
            &mut ReadCursor::new(src.read_slice(DOMAIN_NAME_SIZE_V1)),
            domain_name_size / 2,
        )?;

        let user_name_size: usize = cast_length!("userNameSize", src.read_u32(), in: src)?;
        if user_name_size > USER_NAME_SIZE_V1 {
            return Err(invalid_field_err!("userNameSize", "invalid user name size", in: src));
        }

        let user_name = UnframedString::decode(
            &mut ReadCursor::new(src.read_slice(USER_NAME_SIZE_V1)),
            user_name_size / 2,
        )?;

        let session_id = src.read_u32();

        Ok(Self {
            logon_info: LogonInfo {
                session_id,
                domain_name,
                user_name,
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct LogonInfoVersion2 {
    pub logon_info: LogonInfo,
}

impl LogonInfoVersion2 {
    const NAME: &'static str = "LogonInfoVersion2";

    const FIXED_PART_SIZE: usize = LOGON_INFO_V2_SIZE + LOGON_INFO_V2_PADDING_SIZE;
}

impl Encode for LogonInfoVersion2 {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_size!(in: dst, size: self.size());

        // MS-RDPBCGR 2.2.10.1.1.2 sets no limit, but this crate's decoder and FreeRDP's both use the Version 1 sizes.
        let (domain_name_size, user_name_size) = self.logon_info.encoded_name_sizes();
        if DOMAIN_NAME_SIZE_V2 < domain_name_size {
            return Err(invalid_field_err!("domainNameSize", "domain name is too long", in: dst));
        }
        if USER_NAME_SIZE_V2 < user_name_size {
            return Err(invalid_field_err!("userNameSize", "user name is too long", in: dst));
        }

        dst.write_u16(SAVE_SESSION_PDU_VERSION_ONE);
        dst.write_u32(u32::try_from(LOGON_INFO_V2_SIZE).expect("LOGON_INFO_V2_SIZE fits into u32"));
        dst.write_u32(self.logon_info.session_id);
        dst.write_u32(cast_length!("domainNameSize", domain_name_size, in: dst)?);
        dst.write_u32(cast_length!("userNameSize", user_name_size, in: dst)?);
        write_padding!(dst, LOGON_INFO_V2_PADDING_SIZE);

        self.logon_info.domain_name.encode_into(dst)?;
        dst.write_u16(0); // UTF-16 null terminator
        self.logon_info.user_name.encode_into(dst)?;
        dst.write_u16(0); // UTF-16 null terminator
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        let (domain_name_size, user_name_size) = self.logon_info.encoded_name_sizes();

        Self::FIXED_PART_SIZE + domain_name_size + user_name_size
    }
}

impl<'de> Decode<'de> for LogonInfoVersion2 {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);

        let version = src.read_u16();
        if version != SAVE_SESSION_PDU_VERSION_ONE {
            return Err(invalid_field_err!("version", "invalid logon version 2", in: src));
        }

        let size: usize = cast_length!("LogonInfoSize", src.read_u32(), in: src)?;
        if size != LOGON_INFO_V2_SIZE {
            return Err(invalid_field_err!("domainNameSize", "invalid logon info size", in: src));
        }

        let session_id = src.read_u32();
        let domain_name_size: usize = cast_length!("domainNameSize", src.read_u32(), in: src)?;
        if domain_name_size > DOMAIN_NAME_SIZE_V2 {
            return Err(invalid_field_err!("domainNameSize", "invalid domain name size", in: src));
        }

        let user_name_size: usize = cast_length!("userNameSize", src.read_u32(), in: src)?;
        if user_name_size > USER_NAME_SIZE_V2 {
            return Err(invalid_field_err!("userNameSize", "invalid user name size", in: src));
        }

        read_padding!(src, LOGON_INFO_V2_PADDING_SIZE);

        // Count the full field when advancing, even if a peer sends a partial final WCHAR.
        // Otherwise an odd cbDomain would shift the first byte of the username.
        let mut read_name = |len: usize| {
            ensure_size!(in: src, size: len);
            // Consume the whole field, including any trailing partial WCHAR.
            let wchar_count = len / 2;
            UnframedString::decode(&mut ReadCursor::new(src.read_slice(len)), wchar_count)
        };
        let domain_name = read_name(domain_name_size)?;
        let user_name = read_name(user_name_size)?;

        Ok(Self {
            logon_info: LogonInfo {
                session_id,
                domain_name,
                user_name,
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct LogonInfo {
    pub session_id: u32,
    pub user_name: UnframedString,
    pub domain_name: UnframedString,
}

impl LogonInfo {
    /// Returns `cbDomain` and `cbUserName`, which count UTF-16 bytes and the null terminator.
    fn encoded_name_sizes(&self) -> (usize, usize) {
        (
            self.domain_name.wire_size() + TERMINATOR_SIZE, // cbDomain
            self.user_name.wire_size() + TERMINATOR_SIZE,   // cbUserName
        )
    }
}
