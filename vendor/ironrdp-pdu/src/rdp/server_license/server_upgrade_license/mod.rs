#[cfg(test)]
mod tests;

use core::fmt;

use ironrdp_core::{
    Decode, DecodeOwned as _, DecodeResult, Encode, EncodeResult, ReadCursor, WriteCursor, cast_length,
    ensure_fixed_part_size, ensure_size, invalid_field_err,
};
use ironrdp_str::prefixed::CbU32StringNullIncluded;

use super::{
    BLOB_LENGTH_SIZE, BLOB_TYPE_SIZE, BlobHeader, BlobType, LicenseEncryptionData, LicenseHeader, MAC_SIZE,
    PreambleType, ServerLicenseError, Withheld,
};
use crate::crypto::rc4::Rc4;
use crate::utils;
use crate::utils::CharacterSet;

/// [2.2.2.6] Server Upgrade License (SERVER_UPGRADE_LICENSE)
///
/// [2.2.2.6]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpele/e8339fbd-1fe3-42c2-a599-27c04407166d
#[derive(PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ServerUpgradeLicense {
    pub license_header: LicenseHeader,
    /// INVARIANT: `Debug` output withholds this field.
    pub encrypted_license_info: Vec<u8>,
    /// INVARIANT: `Debug` output withholds this field.
    pub mac_data: Vec<u8>,
}

impl ServerUpgradeLicense {
    const NAME: &'static str = "ServerUpgradeLicense";

    pub fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_size!(in: dst, size: self.size());

        self.license_header.encode(dst)?;
        BlobHeader::new(BlobType::ENCRYPTED_DATA, self.encrypted_license_info.len()).encode(dst)?;
        dst.write_slice(&self.encrypted_license_info);
        dst.write_slice(&self.mac_data);

        Ok(())
    }

    pub fn decode(license_header: LicenseHeader, src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        if license_header.preamble_message_type != PreambleType::UpgradeLicense
            && license_header.preamble_message_type != PreambleType::NewLicense
        {
            return Err(invalid_field_err!( "preambleType",
                "got unexpected message preamble type", in: src));
        }

        let encrypted_license_info_blob = BlobHeader::decode(src)?;
        if encrypted_license_info_blob.blob_type != BlobType::ENCRYPTED_DATA {
            return Err(invalid_field_err!("blobType", "unexpected blob type", in: src));
        }

        ensure_size!(in: src, size: encrypted_license_info_blob.length + MAC_SIZE);
        let encrypted_license_info = src.read_slice(encrypted_license_info_blob.length).into();
        let mac_data = src.read_slice(MAC_SIZE).into();

        Ok(Self {
            license_header,
            encrypted_license_info,
            mac_data,
        })
    }

    pub fn verify_server_license(&self, encryption_data: &LicenseEncryptionData) -> Result<(), ServerLicenseError> {
        let decrypted_license_info = self.decrypted_license_info(encryption_data);
        let mac_data =
            super::compute_mac_data(encryption_data.mac_salt_key.as_slice(), decrypted_license_info.as_ref())?;

        if mac_data != self.mac_data {
            return Err(ServerLicenseError::InvalidMacData);
        }

        Ok(())
    }

    pub fn new_license_info(&self, encryption_data: &LicenseEncryptionData) -> DecodeResult<LicenseInformation> {
        let data = self.decrypted_license_info(encryption_data);
        LicenseInformation::decode(&mut ReadCursor::new(&data))
    }

    fn decrypted_license_info(&self, encryption_data: &LicenseEncryptionData) -> Vec<u8> {
        let mut rc4 = Rc4::new(encryption_data.license_key.as_slice());
        rc4.process(self.encrypted_license_info.as_slice())
    }

    pub fn name(&self) -> &'static str {
        Self::NAME
    }

    pub fn size(&self) -> usize {
        self.license_header.size() + BLOB_LENGTH_SIZE + BLOB_TYPE_SIZE + self.encrypted_license_info.len() + MAC_SIZE
    }
}

#[derive(PartialEq, Eq, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct LicenseInformation {
    pub version: u32,
    pub scope: String,
    pub company_name: CbU32StringNullIncluded,
    pub product_id: CbU32StringNullIncluded,
    /// INVARIANT: `Debug` output withholds this field.
    pub license_info: Vec<u8>,
}

impl LicenseInformation {
    const NAME: &'static str = "LicenseInformation";

    const FIXED_PART_SIZE: usize = 4 /* dwVersion */ + 4 /* cbScope */ + 4 /* cbLicenseInfo */;
}

impl Encode for LicenseInformation {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_size!(in: dst, size: self.size());

        dst.write_u32(self.version);

        dst.write_u32(
            cast_length!("scopeLen", utils::encoded_str_len(&self.scope, CharacterSet::Ansi, true), in: dst)?,
        );
        utils::write_string_to_cursor(dst, &self.scope, CharacterSet::Ansi, true)?;

        self.company_name.encode(dst)?;
        self.product_id.encode(dst)?;

        dst.write_u32(cast_length!("licenseInfoLen", self.license_info.len(), in: dst)?);
        dst.write_slice(self.license_info.as_slice());

        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE
            + utils::encoded_str_len(&self.scope, CharacterSet::Ansi, true)
            + self.company_name.size()
            + self.product_id.size()
            + self.license_info.len()
    }
}

impl<'de> Decode<'de> for LicenseInformation {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);

        let version = src.read_u32();

        let scope_len: usize = cast_length!("scopeLen", src.read_u32(), in: src)?;
        ensure_size!(in: src, size: scope_len);
        let scope = utils::decode_string(src.read_slice(scope_len), CharacterSet::Ansi, true)?;

        let company_name = CbU32StringNullIncluded::decode_owned(src)?;

        let product_id = CbU32StringNullIncluded::decode_owned(src)?;

        ensure_size!(in: src, size: 4);
        let license_info_len = cast_length!("licenseInfoLen", src.read_u32(), in: src)?;
        ensure_size!(in: src, size: license_info_len);
        let license_info = src.read_slice(license_info_len).into();

        Ok(Self {
            version,
            scope,
            company_name,
            product_id,
            license_info,
        })
    }
}

impl fmt::Debug for ServerUpgradeLicense {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerUpgradeLicense")
            .field("license_header", &self.license_header)
            .field("encrypted_license_info", &Withheld(&self.encrypted_license_info))
            .field("mac_data", &Withheld(&self.mac_data))
            .finish()
    }
}

impl fmt::Debug for LicenseInformation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LicenseInformation")
            .field("version", &self.version)
            .field("scope", &self.scope)
            .field("company_name", &self.company_name)
            .field("product_id", &self.product_id)
            .field("license_info", &Withheld(&self.license_info))
            .finish()
    }
}
