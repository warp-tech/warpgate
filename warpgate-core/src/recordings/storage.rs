use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use sea_orm::DatabaseConnection;
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncSeekExt, AsyncWriteExt};
use tracing::error;
use warpgate_aws::{S3MultipartUpload, S3Storage};
use warpgate_azure::{AzureBlobStorage, AzureBlockUpload};
use warpgate_common::helpers::fs::secure_file;
use warpgate_common::{GlobalParams, PostQuantumService, TargetSessionId};
use warpgate_db_entities::Parameters::RecordingsStorageConfig;
use warpgate_db_entities::{Parameters, Recording};

use super::{RecordingFile, Result};

/// Local directory used to buffer in-progress recordings while the backend is remote.
const SCRATCH_SUBDIR: &str = "data/recordings-scratch";
/// How long a presigned recording URL handed to the browser stays valid.
const PRESIGNED_URL_TTL: Duration = Duration::from_secs(3600);

type Reader = Box<dyn AsyncRead + Send + Unpin>;

#[derive(Clone)]
pub enum RemoteStorage {
    S3(S3Storage),
    Azure(AzureBlobStorage),
}

impl RemoteStorage {
    const fn serves_through_warpgate(&self) -> bool {
        match self {
            Self::S3(s3) => s3.serves_through_warpgate(),
            Self::Azure(azure) => azure.serves_through_warpgate(),
        }
    }

    async fn start_upload(&self, key: &str) -> Result<RemoteUpload> {
        Ok(match self {
            // Boxed to keep the SDK's future out of the layout of every
            // session future that starts a recording.
            Self::S3(s3) => RemoteUpload::S3(Box::pin(s3.start_multipart(key)).await?),
            Self::Azure(azure) => RemoteUpload::Azure(azure.start_upload(key)),
        })
    }

    async fn delete(&self, key: &str) -> Result<()> {
        match self {
            Self::S3(s3) => s3.delete(key).await?,
            Self::Azure(azure) => azure.delete(key).await?,
        }
        Ok(())
    }

    async fn len(&self, key: &str) -> Result<u64> {
        Ok(match self {
            Self::S3(s3) => s3.len(key).await?,
            Self::Azure(azure) => azure.len(key).await?,
        })
    }

    async fn get_reader(&self, key: &str) -> Result<Reader> {
        Ok(match self {
            Self::S3(s3) => s3.get_reader(key).await?,
            Self::Azure(azure) => azure.get_reader(key).await?,
        })
    }

    async fn get_reader_from(&self, key: &str, offset: u64) -> Result<Reader> {
        Ok(match self {
            Self::S3(s3) => s3.get_reader_from(key, offset).await?,
            Self::Azure(azure) => azure.get_reader_from(key, offset).await?,
        })
    }

    async fn signed_url(&self, key: &str) -> Result<String> {
        Ok(match self {
            Self::S3(s3) => s3.presign_get(key, PRESIGNED_URL_TTL).await?,
            Self::Azure(azure) => azure.sas_url(key, PRESIGNED_URL_TTL).await?,
        })
    }
}

pub enum RemoteUpload {
    S3(S3MultipartUpload),
    Azure(AzureBlockUpload),
}

impl RemoteUpload {
    fn key(&self) -> &str {
        match self {
            Self::S3(upload) => upload.key(),
            Self::Azure(upload) => upload.key(),
        }
    }

    async fn push(&mut self, data: &[u8]) -> Result<()> {
        match self {
            Self::S3(upload) => upload.push(data).await?,
            Self::Azure(upload) => upload.push(data).await?,
        }
        Ok(())
    }

    async fn finish(self) -> Result<()> {
        match self {
            Self::S3(upload) => upload.finish().await?,
            Self::Azure(upload) => upload.finish().await?,
        }
        Ok(())
    }
}

enum Backend {
    Disk,
    Remote(RemoteStorage),
}

/// Where a recording file lives, resolved by [`Storage::access`].
pub enum FileAccess {
    Local(PathBuf),
    Remote { storage: RemoteStorage, key: String },
}

/// The destination for a RawRecordingWriter
/// On remote storage, the scratch file is removed once the recording is marked ended
#[allow(clippy::large_enum_variant)]
pub enum RecordingSink {
    Disk(File),
    Remote {
        scratch: File,
        scratch_path: PathBuf,
        upload: Option<RemoteUpload>,
    },
}

impl RecordingSink {
    const fn file(&mut self) -> &mut File {
        match self {
            Self::Disk(file) => file,
            Self::Remote { scratch, .. } => scratch,
        }
    }

    pub async fn write_all(&mut self, bytes: &Bytes) -> Result<()> {
        self.file().write_all(bytes).await?;

        if let Self::Remote { upload, .. } = self
            && let Some(upload) = upload
            && let Err(error) = upload.push(bytes).await
        {
            error!(%error, path=%upload.key(), "Failed to stream recording to remote storage");
        }

        Ok(())
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.file().flush().await?;
        Ok(())
    }

    /// Completes the upload and returns the scratch path, if any, for the caller to remove once the recording is marked complete
    pub async fn finalize(mut self) -> Result<Option<PathBuf>> {
        self.flush().await?;

        if let Self::Remote {
            upload,
            scratch_path,
            ..
        } = self
            && let Some(upload) = upload
        {
            upload.finish().await?;
            return Ok(Some(scratch_path));
        }

        Ok(None)
    }
}

impl FileAccess {
    pub async fn open_read(&self) -> Result<Reader> {
        match self {
            Self::Remote { storage, key } => storage.get_reader(key).await,
            Self::Local(path) => Ok(Box::new(File::open(path).await?)),
        }
    }

    /// Read from `offset`, which must be within the file, to the end.
    pub async fn open_read_from(&self, offset: u64) -> Result<Reader> {
        match self {
            Self::Remote { storage, key } => storage.get_reader_from(key, offset).await,
            Self::Local(path) => {
                let mut file = File::open(path).await?;
                file.seek(std::io::SeekFrom::Start(offset)).await?;
                Ok(Box::new(file))
            }
        }
    }

    /// Size of a file the caller has to serve itself: one on a remote backend
    /// that streams through Warpgate. `None` for disk, served by the
    /// static-file handler, and for a redirecting backend, served by its URL.
    pub async fn streamed_len(&self) -> Result<Option<u64>> {
        match self {
            Self::Remote { storage, key } if storage.serves_through_warpgate() => {
                Ok(Some(storage.len(key).await?))
            }
            _ => Ok(None),
        }
    }

    pub async fn external_access_url(&self) -> Result<Option<String>> {
        match self {
            Self::Remote { storage, key } if !storage.serves_through_warpgate() => {
                Ok(Some(storage.signed_url(key).await?))
            }
            _ => Ok(None),
        }
    }

    pub fn local_path(&self) -> Option<&Path> {
        match self {
            Self::Remote { .. } => None,
            Self::Local(path) => Some(path),
        }
    }
}

/// The effective recordings storage, loaded live from the parameters table so a
/// config change takes effect on the next recording / read. Owns the disk-vs-S3
/// decisions so callers never inspect the backend themselves.
pub struct Storage {
    /// Absolute local root — final location for disk storage, scratch for S3.
    local_root: PathBuf,
    backend: Backend,
}

impl Storage {
    pub(crate) async fn load(db: &DatabaseConnection, params: &GlobalParams) -> Result<Self> {
        let p = Parameters::Entity::get(db).await?;
        let mut local_root = params.paths_relative_to().clone();

        let policy = p.post_quantum_policy();
        let crypto_level = policy.service_level(PostQuantumService::RecordingStorage);
        let backend = match p.recordings_storage_config()?.for_connection(&policy) {
            RecordingsStorageConfig::Disk(disk) => {
                local_root.push(&disk.path);
                Backend::Disk
            }
            RecordingsStorageConfig::S3(s3) => {
                local_root.push(s3.scratch_path.as_deref().unwrap_or(SCRATCH_SUBDIR));
                Backend::Remote(RemoteStorage::S3(S3Storage::new(&s3, crypto_level).await?))
            }
            RecordingsStorageConfig::Azure(azure) => {
                local_root.push(azure.scratch_path.as_deref().unwrap_or(SCRATCH_SUBDIR));
                Backend::Remote(RemoteStorage::Azure(AzureBlobStorage::new(
                    &azure,
                    crypto_level,
                )?))
            }
        };

        Ok(Self {
            local_root,
            backend,
        })
    }

    /// Local folder holding a recording's files (final on disk, scratch on S3).
    pub(crate) fn recording_folder(&self, session_id: &TargetSessionId, name: &str) -> PathBuf {
        self.local_root.join(session_id.to_string()).join(name)
    }

    /// Open the write destination for one recording file. On S3 this also starts
    /// the multipart upload that the local scratch file streams to.
    pub(crate) async fn open_sink(
        &self,
        recording: &Recording::Model,
        file: RecordingFile,
        params: &GlobalParams,
    ) -> Result<RecordingSink> {
        let local_path = local_path_in(&self.local_root, recording, file);

        let local_file = File::options()
            .append(true)
            .create(true)
            .open(&local_path)
            .await?;

        if params.should_secure_files() {
            secure_file(&local_path)?;
        }

        Ok(match &self.backend {
            Backend::Remote(storage) => RecordingSink::Remote {
                scratch: local_file,
                scratch_path: local_path,
                upload: Some(
                    storage
                        .start_upload(&relative_path(recording, file))
                        .await?,
                ),
            },
            Backend::Disk => RecordingSink::Disk(local_file),
        })
    }

    /// Where a recording file should be read from: local for in-progress
    /// recordings and the disk backend, S3 for completed recordings on S3.
    pub(crate) fn access(&self, recording: &Recording::Model, file: RecordingFile) -> FileAccess {
        match &self.backend {
            Backend::Remote(storage) if recording.ended.is_some() => FileAccess::Remote {
                storage: storage.clone(),
                key: relative_path(recording, file),
            },
            _ => FileAccess::Local(local_path_in(&self.local_root, recording, file)),
        }
    }

    /// Delete a recording's files from this storage — its remote objects (if
    /// any) and the local folder (best-effort; on object storage the scratch is
    /// already gone).
    pub(crate) async fn remove(&self, session_id: &TargetSessionId, name: &str) -> Result<()> {
        let keys = [
            format!(
                "{session_id}/{name}/{}",
                RecordingFile::NDJsonData.filename()
            ),
            format!("{session_id}/{name}/{}", RecordingFile::Index.filename()),
            format!(
                "{session_id}/{name}/{}",
                RecordingFile::TcpDumpData.filename()
            ),
            // Gen-1 recordings are a single object named after the recording.
            format!("{session_id}/{name}"),
        ];

        if let Backend::Remote(storage) = &self.backend {
            for key in &keys {
                storage.delete(key).await?;
            }
        }

        let path = self.recording_folder(session_id, name);
        match tokio::fs::metadata(&path).await {
            Ok(meta) if meta.is_dir() => tokio::fs::remove_dir_all(&path).await?,
            Ok(_) => tokio::fs::remove_file(&path).await?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        if let Some(parent) = path.parent()
            && tokio::fs::read_dir(parent)
                .await?
                .next_entry()
                .await?
                .is_none()
        {
            tokio::fs::remove_dir(parent).await?;
        }
        Ok(())
    }
}

/// Path of a recording file relative to a storage root, shared by the local
/// filesystem and S3 so the two layouts stay identical: gen 1 is a single file,
/// gen 2 is multiple files inside the recording folder.
fn relative_path(recording: &Recording::Model, file: RecordingFile) -> String {
    let base = format!("{}/{}", recording.session_id, recording.name);
    if recording.generation >= 2 {
        format!("{base}/{}", file.filename())
    } else {
        base
    }
}

fn local_path_in(root: &Path, recording: &Recording::Model, file: RecordingFile) -> PathBuf {
    root.join(relative_path(recording, file))
}

#[cfg(test)]
mod tests {
    use uuid::uuid;
    use warpgate_db_entities::Recording::RecordingKind;

    use super::*;

    fn recording(generation: i32) -> Recording::Model {
        Recording::Model {
            id: uuid!("00000000-0000-0000-0000-0000000000ff"),
            name: "0.ndjson".into(),
            started: time::OffsetDateTime::UNIX_EPOCH,
            ended: None,
            session_id: TargetSessionId(uuid!("00000000-0000-0000-0000-00000000000a")),
            kind: RecordingKind::Terminal,
            metadata: "{}".into(),
            generation,
            node_id: None,
        }
    }

    /// Gen-1 recordings copied verbatim from a filesystem backend into a bucket
    /// must resolve to the same key S3 as they did paths on disk.
    #[test]
    fn relative_path_is_generation_aware() {
        assert_eq!(
            relative_path(&recording(1), RecordingFile::NDJsonData),
            "00000000-0000-0000-0000-00000000000a/0.ndjson"
        );
        assert_eq!(
            relative_path(&recording(2), RecordingFile::NDJsonData),
            "00000000-0000-0000-0000-00000000000a/0.ndjson/data.ndjson"
        );
        assert_eq!(
            local_path_in(Path::new("/data"), &recording(1), RecordingFile::NDJsonData),
            PathBuf::from("/data/00000000-0000-0000-0000-00000000000a/0.ndjson")
        );
    }
}
