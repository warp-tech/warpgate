//! Each failure test first asserts that the failure it injects actually fired,
//! so a pass is not vacuous.

use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use poem::http::{Method, StatusCode};
use poem::listener::{Acceptor, Listener, TcpListener};
use poem::{Request, Response};
use sea_orm::ActiveValue::Set;
use sea_orm::{ConnectionTrait, Database, EntityTrait, IntoActiveModel};
use tokio::io::AsyncReadExt;
use warpgate_aws::{S3Credentials, S3Storage, S3StorageConfig, StaticCredentials};
use warpgate_common::{NodeId, TargetId};
use warpgate_db_entities::Parameters::{
    self, ConfigMigrationValues, RecordingsStorageConfig, set_config_migration_values,
};
use warpgate_db_migrations::migrate_database;
use warpgate_tls::TlsCryptoLevel;

use super::storage::{RecordingSink, RemoteUpload};
use super::*;
use crate::protocols::framebuffer::{Framebuffer, encode_png_rgba};
use crate::{DesktopEvent, DesktopInput, DesktopRect};

/// A recording made of two files, like a terminal recording's data + index.
struct TwoFiles {
    data: RawRecordingWriter,
    index: RawRecordingWriter,
}

impl Recorder for TwoFiles {
    fn kind() -> RecordingKind {
        RecordingKind::Terminal
    }

    async fn new(opener: &RecordingWriterOpener) -> Result<Self> {
        Ok(Self {
            data: opener.open(RecordingFile::NDJsonData).await?,
            index: opener.open(RecordingFile::Index).await?,
        })
    }
}

/// Just enough of the S3 multipart API, with a failure knob per call.
#[derive(Default)]
struct FakeS3 {
    fail_create: Option<&'static str>,
    fail_part: Option<(&'static str, u32)>,
    fail_complete: Option<&'static str>,
    created: Vec<String>,
    failed_creates: Vec<String>,
    failed_parts: Vec<String>,
    /// (key, part number, body length) of every accepted part.
    parts: Vec<(String, u32, usize)>,
    failed_completes: Vec<String>,
    completed: Vec<String>,
    aborted: Vec<String>,
    /// (key suffix, body) of objects that HEAD and GET can read.
    objects: Vec<(String, Vec<u8>)>,
}

impl FakeS3 {
    fn handle(
        &mut self,
        method: &Method,
        path: &str,
        query: &str,
        range: Option<&str>,
        len: usize,
    ) -> Response {
        let part = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("partNumber="))
            .and_then(|n| n.parse::<u32>().ok());
        let ok = |body: &str| Response::builder().body(body.to_string());
        let fail = || {
            Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body("<Error><Code>InvalidRequest</Code><Message>injected</Message></Error>")
        };
        match (method, part) {
            (&Method::POST, _) if query.split('&').any(|q| q.starts_with("uploads")) => {
                if self.fail_create.is_some_and(|f| path.ends_with(f)) {
                    self.failed_creates.push(path.into());
                    return fail();
                }
                self.created.push(path.into());
                ok(
                    "<InitiateMultipartUploadResult><UploadId>u</UploadId></InitiateMultipartUploadResult>",
                )
            }
            (&Method::PUT, Some(n)) => {
                if self
                    .fail_part
                    .is_some_and(|(f, fail_n)| path.ends_with(f) && n == fail_n)
                {
                    self.failed_parts.push(path.into());
                    return fail();
                }
                self.parts.push((path.into(), n, len));
                Response::builder()
                    .header("ETag", format!("\"{n}\""))
                    .body("")
            }
            (&Method::POST, _) => {
                if self.fail_complete.is_some_and(|f| path.ends_with(f)) {
                    self.failed_completes.push(path.into());
                    return fail();
                }
                self.completed.push(path.into());
                ok(
                    "<CompleteMultipartUploadResult><ETag>\"e\"</ETag></CompleteMultipartUploadResult>",
                )
            }
            (&Method::HEAD | &Method::GET, None) => {
                let Some((_, body)) = self.objects.iter().find(|(key, _)| path.ends_with(key))
                else {
                    return Response::builder().status(StatusCode::NOT_FOUND).body("");
                };
                if method == Method::HEAD {
                    return Response::builder()
                        .header("Content-Length", body.len())
                        .body(());
                }
                let start = range
                    .and_then(|r| r.strip_prefix("bytes="))
                    .and_then(|r| r.strip_suffix('-'))
                    .and_then(|r| r.parse::<usize>().ok())
                    .unwrap_or(0);
                Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(
                        "Content-Range",
                        format!("bytes {start}-{}/{}", body.len() - 1, body.len()),
                    )
                    .body(body[start..].to_vec())
            }
            (&Method::DELETE, _) => {
                self.aborted.push(path.into());
                Response::builder().status(StatusCode::NO_CONTENT).body("")
            }
            _ => fail(),
        }
    }

    fn completed(&self, file: &str) -> bool {
        self.completed.iter().any(|key| key.ends_with(file))
    }
}

const NODE_ID: NodeId = NodeId(Uuid::from_u128(1));

struct Harness {
    db: DatabaseConnection,
    recordings: SessionRecordings,
    root: PathBuf,
    session_id: TargetSessionId,
    s3: Arc<std::sync::Mutex<FakeS3>>,
    s3_config: Option<S3StorageConfig>,
}

impl Harness {
    async fn new(s3: Option<FakeS3>) -> Self {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let root = std::env::temp_dir().join(format!("wg-recordings-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();

        let use_s3 = s3.is_some();
        let s3 = Arc::new(std::sync::Mutex::new(s3.unwrap_or_default()));
        let s3_config = if use_s3 {
            Some(S3StorageConfig {
                bucket: "recordings".into(),
                region: "us-east-1".into(),
                endpoint: Some(format!("http://{}", serve(s3.clone()).await)),
                path_style: true,
                prefix: String::new(),
                credentials: S3Credentials::Static(StaticCredentials {
                    access_key_id: "test".into(),
                    secret_access_key: Some(String::from("test").into()),
                }),
                scratch_path: Some(root.join("scratch").to_string_lossy().into_owned()),
                serve_through_warpgate: false,
            })
        } else {
            None
        };

        let mut parameters = Parameters::Entity::get(&db)
            .await
            .unwrap()
            .into_active_model();
        parameters.recordings_enable = Set(true);
        if let Some(config) = &s3_config {
            parameters.recordings_storage =
                Set(serde_json::to_string(&RecordingsStorageConfig::S3(config.clone())).unwrap());
        }
        parameters.update(&db).await.unwrap();

        let params = GlobalParams::new(root.join("warpgate.yaml"), false).unwrap();
        let recordings = SessionRecordings::new(db.clone(), &params, NODE_ID);

        let session_id = TargetSessionId(Uuid::new_v4());
        warpgate_db_entities::TargetSession::ActiveModel {
            id: Set(session_id),
            user_session_id: Set(warpgate_common::UserSessionId(Uuid::new_v4())),
            target_snapshot: Set("{}".into()),
            target_id: Set(TargetId(Uuid::new_v4())),
            started: Set(OffsetDateTime::now_utc()),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();

        Self {
            db,
            recordings,
            root,
            session_id,
            s3,
            s3_config,
        }
    }

    async fn wait_for_writers(&self, remaining: usize) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.recordings.shutdown_tracker.len() != remaining {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    async fn recording(&self) -> Recording::Model {
        Recording::Entity::find()
            .one(&self.db)
            .await
            .unwrap()
            .unwrap()
    }

    async fn ended(&self) -> Option<OffsetDateTime> {
        self.recording().await.ended
    }

    async fn scratch(&self, file: RecordingFile) -> PathBuf {
        let recording = self.recording().await;
        self.root
            .join("scratch")
            .join(recording.session_id.to_string())
            .join(recording.name)
            .join(file.filename())
    }

    fn s3(&self) -> std::sync::MutexGuard<'_, FakeS3> {
        self.s3.lock().unwrap()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

async fn serve(s3: Arc<std::sync::Mutex<FakeS3>>) -> std::net::SocketAddr {
    let acceptor = TcpListener::bind("127.0.0.1:0")
        .into_acceptor()
        .await
        .unwrap();
    let address = acceptor
        .local_addr()
        .into_iter()
        .find_map(|address| address.0.as_socket_addr().copied())
        .unwrap();
    let app = poem::endpoint::make(move |mut request: Request| {
        let s3 = s3.clone();
        async move {
            let len = request
                .take_body()
                .into_vec()
                .await
                .map(|b| b.len())
                .unwrap_or_default();
            let uri = request.uri();
            let range = request.headers().get("range").and_then(|v| v.to_str().ok());
            s3.lock().unwrap().handle(
                request.method(),
                uri.path(),
                uri.query().unwrap_or_default(),
                range,
                len,
            )
        }
    });
    tokio::spawn(poem::Server::new_with_acceptor(acceptor).run(app));
    address
}

fn exists(path: &Path) -> bool {
    path.try_exists().unwrap()
}

/// Readers switch a recording to S3 as soon as it is ended, so a file that
/// finishes first must not end it while another is still uploading.
#[tokio::test]
async fn a_recording_ends_only_after_its_last_file_is_finalized() {
    let h = Harness::new(None).await;

    let recording: TwoFiles = h
        .recordings
        .start(&h.session_id, ())
        .await
        .unwrap()
        .unwrap();
    h.wait_for_writers(2).await;

    drop(recording.index);
    h.wait_for_writers(1).await;
    assert_eq!(h.ended().await, None, "ended while data.ndjson was open");

    drop(recording.data);
    h.wait_for_writers(0).await;
    assert!(h.ended().await.is_some(), "never ended");
}

/// A storage config that fails to load must not fail `start` while recording
/// is off
#[tokio::test]
async fn a_disabled_recording_does_not_load_its_storage() {
    let h = Harness::new(None).await;
    let mut parameters = Parameters::Entity::get(&h.db)
        .await
        .unwrap()
        .into_active_model();
    parameters.recordings_enable = Set(false);
    parameters.recordings_storage = Set("not a storage config".into());
    parameters.update(&h.db).await.unwrap();

    assert!(!h.recordings.enabled().await.unwrap());
    let recording: Option<TwoFiles> = h.recordings.start(&h.session_id, ()).await.unwrap();
    assert!(recording.is_none());
}

/// index.ndjson fails to complete on S3. The recording is rightly not ended,
/// so readers are sent to the local scratch; data.ndjson's scratch must
/// therefore still be there.
#[tokio::test]
async fn a_failed_finalize_keeps_the_other_files_scratch() {
    let h = Harness::new(Some(FakeS3 {
        fail_complete: Some("index.ndjson"),
        ..Default::default()
    }))
    .await;

    let recording: TwoFiles = h
        .recordings
        .start(&h.session_id, ())
        .await
        .unwrap()
        .unwrap();
    recording
        .data
        .write(Bytes::from_static(b"data\n"))
        .await
        .unwrap();
    recording
        .index
        .write(Bytes::from_static(b"index\n"))
        .await
        .unwrap();
    drop(recording);
    h.wait_for_writers(0).await;

    assert!(
        h.s3().completed("data.ndjson"),
        "data.ndjson was never finalized"
    );
    assert_eq!(
        h.s3().failed_completes.len(),
        1,
        "the index completion failure never fired"
    );
    let recording = h.recording().await;
    assert_eq!(
        recording.ended, None,
        "ended with index.ndjson missing on S3"
    );

    let access = h
        .recordings
        .access(&recording, RecordingFile::NDJsonData)
        .await
        .unwrap();
    assert!(
        access.open_read().await.is_ok(),
        "the reader for a not-ended recording is pointed at a scratch file that no longer exists",
    );
}

/// data.ndjson is already uploaded when index.ndjson fails to open; ending the
/// recording then would point readers at an index that does not exist.
#[tokio::test]
async fn a_recorder_that_fails_to_open_all_files_does_not_end() {
    let h = Harness::new(Some(FakeS3 {
        fail_create: Some("index.ndjson"),
        ..Default::default()
    }))
    .await;

    let started = h.recordings.start::<TwoFiles, _>(&h.session_id, ()).await;
    assert!(
        started.is_err(),
        "index.ndjson opened despite the injected failure"
    );
    let failed_creates = h.s3().failed_creates.clone();
    assert!(
        matches!(failed_creates.as_slice(), [key] if key.ends_with("index.ndjson")),
        "start failed, but not on the injected index.ndjson create"
    );
    h.wait_for_writers(0).await;

    assert!(
        h.s3().completed("data.ndjson"),
        "data.ndjson was never finalized"
    );
    let index_on_s3 = h.s3().completed("index.ndjson");
    let ended = h.ended().await;
    assert!(
        ended.is_none(),
        "ended={ended:?} while index.ndjson on S3={index_on_s3}; data scratch exists={}",
        exists(&h.scratch(RecordingFile::NDJsonData).await),
    );
}

/// The scratch write fails, so the upload is missing what was written.
#[tokio::test]
async fn a_failed_local_write_does_not_end() {
    let h = Harness::new(Some(FakeS3::default())).await;
    let model = Recording::ActiveModel {
        id: Set(Uuid::new_v4()),
        started: Set(OffsetDateTime::now_utc()),
        session_id: Set(h.session_id),
        name: Set("broken".into()),
        kind: Set(RecordingKind::Terminal),
        metadata: Set("{}".into()),
        generation: Set(RECORDING_GENERATION),
        ..Default::default()
    }
    .insert(&h.db)
    .await
    .unwrap();

    let scratch = h.scratch(RecordingFile::NDJsonData).await;
    std::fs::create_dir_all(scratch.parent().unwrap()).unwrap();
    std::fs::write(&scratch, b"").unwrap();
    let s3 = S3Storage::new(h.s3_config.as_ref().unwrap(), TlsCryptoLevel::Normal)
        .await
        .unwrap();
    let sink = RecordingSink::Remote {
        // Read-only, so writing to it fails.
        scratch: tokio::fs::File::open(&scratch).await.unwrap(),
        scratch_path: scratch.clone(),
        upload: Some(RemoteUpload::S3(
            s3.start_multipart("broken/data.ndjson").await.unwrap(),
        )),
    };
    let writer = RawRecordingWriter::new(
        sink,
        None,
        WriterShutdown {
            token: h.recordings.shutdown.clone(),
            tracker: h.recordings.shutdown_tracker.clone(),
        },
        RecordingCompletion::new(h.db.clone(), model.id)
            .register_writer()
            .await,
    )
    .await
    .unwrap();
    let written = b"first\n".len() + b"second\n".len();
    writer.write(Bytes::from_static(b"first\n")).await.unwrap();
    writer.write(Bytes::from_static(b"second\n")).await.unwrap();
    drop(writer);
    h.wait_for_writers(0).await;

    assert!(
        h.s3().completed("data.ndjson"),
        "data.ndjson was never finalized"
    );
    let uploaded: usize = h.s3().parts.iter().map(|(_, _, len)| len).sum();
    assert!(uploaded < written, "the local write never failed");
    let ended = h.ended().await;
    assert!(
        ended.is_none(),
        "ended={ended:?} with {uploaded} of {written} written bytes on S3"
    );
    assert!(
        exists(&scratch),
        "the scratch of a not-ended recording is gone"
    );
}

/// S3 accepts a multipart upload with a gap in its part numbers, so a lost
/// part would otherwise complete into a silently truncated object.
#[tokio::test]
async fn a_failed_s3_part_does_not_end() {
    let h = Harness::new(Some(FakeS3 {
        fail_part: Some(("data.ndjson", 1)),
        ..Default::default()
    }))
    .await;

    let recording: TwoFiles = h
        .recordings
        .start(&h.session_id, ())
        .await
        .unwrap()
        .unwrap();
    let data = vec![b'x'; 6 * 1024 * 1024];
    recording.data.write(data.clone().into()).await.unwrap();
    drop(recording);
    h.wait_for_writers(0).await;

    assert_eq!(h.s3().failed_parts.len(), 1, "no part failed");
    let completed = h.s3().completed("data.ndjson");
    let uploaded: usize = h
        .s3()
        .parts
        .iter()
        .filter(|(key, _, _)| key.ends_with("data.ndjson"))
        .map(|(_, _, len)| len)
        .sum();
    let ended = h.ended().await;
    assert!(
        !completed && ended.is_none(),
        "data.ndjson completed={completed} with {uploaded} of {} bytes, ended={ended:?}",
        data.len(),
    );
    let aborted = h.s3().aborted.clone();
    assert!(
        matches!(aborted.as_slice(), [key] if key.ends_with("data.ndjson")),
        "expected exactly one abort, of data.ndjson"
    );

    let mut scratch = Vec::new();
    h.recordings
        .access(&h.recording().await, RecordingFile::NDJsonData)
        .await
        .unwrap()
        .open_read()
        .await
        .unwrap()
        .read_to_end(&mut scratch)
        .await
        .unwrap();
    assert_eq!(scratch.len(), data.len(), "the scratch is not complete");
}

/// Both files are uploaded but storing `ended` fails, so the recording is
/// still read from its scratch, which must therefore still be there.
#[tokio::test]
async fn a_failed_ended_update_keeps_the_scratch() {
    let h = Harness::new(Some(FakeS3::default())).await;

    let recording: TwoFiles = h
        .recordings
        .start(&h.session_id, ())
        .await
        .unwrap()
        .unwrap();
    recording
        .data
        .write(Bytes::from_static(b"data\n"))
        .await
        .unwrap();
    recording
        .index
        .write(Bytes::from_static(b"index\n"))
        .await
        .unwrap();
    drop(recording.index);
    h.wait_for_writers(1).await;

    h.db.execute_unprepared("ALTER TABLE recordings RENAME TO recordings_hidden")
        .await
        .unwrap();
    assert!(
        Recording::Entity::find().one(&h.db).await.is_err(),
        "the recordings table is still reachable"
    );
    drop(recording.data);
    h.wait_for_writers(0).await;
    h.db.execute_unprepared("ALTER TABLE recordings_hidden RENAME TO recordings")
        .await
        .unwrap();

    assert!(
        h.s3().completed("data.ndjson") && h.s3().completed("index.ndjson"),
        "a file was never finalized"
    );
    assert_eq!(h.ended().await, None);
    for file in [RecordingFile::NDJsonData, RecordingFile::Index] {
        let path = h.scratch(file).await;
        assert!(
            exists(&path),
            "a scratch file of the unended recording is gone"
        );
    }
}

/// Opens its data file, then never finishes opening the rest.
struct Stalls;

impl Recorder for Stalls {
    fn kind() -> RecordingKind {
        RecordingKind::Terminal
    }

    async fn new(opener: &RecordingWriterOpener) -> Result<Self> {
        let _data = opener.open(RecordingFile::NDJsonData).await?;
        std::future::pending().await
    }
}

/// A start abandoned half-way (e.g. its session went away) is as incomplete
/// as one that failed.
#[tokio::test]
async fn a_recorder_cancelled_while_opening_its_files_does_not_end() {
    let h = Harness::new(Some(FakeS3::default())).await;

    let constructed = tokio::select! {
        _ = h.recordings.start::<Stalls, _>(&h.session_id, ()) => true,
        () = h.wait_for_writers(1) => false,
    };
    assert!(!constructed, "construction finished");
    h.wait_for_writers(0).await;

    assert!(
        h.s3().completed("data.ndjson"),
        "data.ndjson was never finalized"
    );
    assert_eq!(h.ended().await, None);
    assert!(exists(&h.scratch(RecordingFile::NDJsonData).await));
}

#[tokio::test]
async fn s3_reads_from_an_offset_and_reports_the_size() {
    let h = Harness::new(Some(FakeS3::default())).await;
    h.s3.lock()
        .unwrap()
        .objects
        .push(("rec.bin".into(), b"0123456789".to_vec()));
    let s3 = S3Storage::new(h.s3_config.as_ref().unwrap(), TlsCryptoLevel::Normal)
        .await
        .unwrap();

    assert_eq!(s3.len("rec.bin").await.unwrap(), 10);
    let mut body = Vec::new();
    s3.get_reader_from("rec.bin", 4)
        .await
        .unwrap()
        .read_to_end(&mut body)
        .await
        .unwrap();
    assert_eq!(body, b"456789");
}

#[tokio::test]
async fn connections_that_share_a_capture_keep_it_readable() {
    let h = Harness::new(None).await;
    let recorder: TrafficRecorder = h
        .recordings
        .start(&h.session_id, ())
        .await
        .unwrap()
        .unwrap();
    let recorder = Arc::new(recorder);

    // `ssh -W` reports the same source port for every connection
    let mut first = recorder.connection(TrafficConnectionParams::tcp(65535, 80));
    first.write_connection_setup().await.unwrap();
    let mut second = recorder.connection(TrafficConnectionParams::tcp(65535, 80));
    second.write_connection_setup().await.unwrap();
    first.write_tx(b"ping").await.unwrap();
    // More than one IPv4 packet can hold
    let large = vec![7; 100_000];
    second.write_rx(&large).await.unwrap();
    first.write_rx(b"pong").await.unwrap();

    let folder = h
        .recordings
        .storage()
        .await
        .unwrap()
        .recording_folder(&h.session_id, &h.recording().await.name);
    drop((first, second, recorder));
    h.wait_for_writers(0).await;

    let capture = std::fs::read(folder.join(RecordingFile::TcpDumpData.filename())).unwrap();
    let (file_header, records) = capture.split_at(24);
    assert_eq!(&file_header[..4], [0xd4, 0xc3, 0xb2, 0xa1]);
    assert_eq!(file_header[20..], 101u32.to_le_bytes(), "raw IP link type");
    let packets = traffic::tests::packets(records);

    let endpoint = |address: &str| address.parse::<SocketAddrV4>().unwrap();
    let first_client = endpoint("10.0.0.1:65535");
    let second_client = endpoint("10.0.0.2:65535");
    let target = endpoint("192.168.0.1:80");

    let [syn, syn_ack, ack, ..] = packets.as_slice() else {
        panic!("no handshake");
    };
    let first_seq = syn.seq.wrapping_add(1);
    assert_eq!((syn_ack.ack, ack.seq), (first_seq, first_seq));
    assert_eq!(ack.ack, syn_ack.seq.wrapping_add(1));
    let first_data = packets.iter().find(|p| !p.payload.is_empty()).unwrap();
    assert_eq!((first_data.from, first_data.seq), (first_client, first_seq));

    // The bytes that one endpoint sent to another, checked for sequence gaps
    let stream = |from: SocketAddrV4, to: SocketAddrV4| {
        let mut data = vec![];
        let mut next_seq = None;
        for packet in packets
            .iter()
            .filter(|p| p.from == from && p.to == to && !p.payload.is_empty())
        {
            assert_eq!(next_seq.unwrap_or(packet.seq), packet.seq);
            next_seq = Some(packet.seq.wrapping_add(packet.payload.len() as u32));
            data.extend_from_slice(&packet.payload);
        }
        data
    };
    assert_eq!(stream(first_client, target), b"ping");
    assert_eq!(stream(target, first_client), b"pong");
    assert_eq!(stream(target, second_client), large);

    // Each data packet is followed by an acknowledgement of all of it
    for pair in packets.windows(2) {
        if let [data, ack] = pair
            && !data.payload.is_empty()
        {
            assert_eq!((ack.from, ack.to), (data.to, data.from));
            assert_eq!(ack.ack, data.seq.wrapping_add(data.payload.len() as u32));
        }
    }
}

const fn rect(x: u16, y: u16, width: u16, height: u16) -> DesktopRect {
    DesktopRect {
        x,
        y,
        width,
        height,
    }
}

fn raw_image(rect: DesktopRect, shade: u8) -> DesktopEvent {
    let pixels = usize::from(rect.width) * usize::from(rect.height);
    DesktopEvent::RawImage {
        rect,
        data: [shade, 0, 0, 255].repeat(pixels).into(),
    }
}

fn png_image(rect: DesktopRect, shade: u8) -> DesktopEvent {
    let pixels = usize::from(rect.width) * usize::from(rect.height);
    let mut data = Vec::new();
    encode_png_rgba(
        rect.width.into(),
        rect.height.into(),
        &[0, shade, 0, 255].repeat(pixels),
        &mut data,
    )
    .unwrap();
    DesktopEvent::PngImage {
        rect,
        data: data.into(),
    }
}

impl Harness {
    async fn desktop_recorder(&self, frame_rate: i16) -> DesktopRecorder {
        let mut parameters = Parameters::Entity::get(&self.db)
            .await
            .unwrap()
            .into_active_model();
        parameters.desktop_recording_frame_rate = Set(frame_rate);
        parameters.update(&self.db).await.unwrap();
        self.recordings
            .start(&self.session_id, DesktopRecordingMetadata::Desktop)
            .await
            .unwrap()
            .unwrap()
    }

    async fn items(&self) -> Vec<DesktopRecordingItem> {
        self.wait_for_writers(0).await;
        let storage = self.recordings.storage().await.unwrap();
        let path = storage
            .recording_folder(&self.session_id, &self.recording().await.name)
            .join(RecordingFile::NDJsonData.filename());
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

/// (time, rect width) of every image
fn frames(items: &[DesktopRecordingItem]) -> Vec<(f32, u16)> {
    items
        .iter()
        .filter_map(|item| match item {
            DesktopRecordingItem::PngImage { time, rect, .. } => Some((*time, rect.width)),
            _ => None,
        })
        .collect()
}

fn replay(items: Vec<DesktopRecordingItem>) -> Framebuffer {
    let mut fb = Framebuffer::default();
    let desktop_rect = |r: RecordingRect| rect(r.x, r.y, r.width, r.height);
    for item in items {
        fb.apply(&match item {
            DesktopRecordingItem::Resize { width, height, .. } => {
                DesktopEvent::Resize { width, height }
            }
            DesktopRecordingItem::PngImage { rect, data, .. } => DesktopEvent::PngImage {
                rect: desktop_rect(rect),
                data,
            },
            DesktopRecordingItem::CopyRect {
                dst, src_x, src_y, ..
            } => DesktopEvent::CopyRect {
                dst: desktop_rect(dst),
                src_x,
                src_y,
            },
            item => panic!("unexpected {item:?}"),
        });
    }
    fb
}

#[tokio::test]
async fn a_burst_is_recorded_as_one_frame_without_a_later_event() {
    let h = Harness::new(None).await;
    let recorder = h.desktop_recorder(5).await;
    let resize = DesktopEvent::Resize {
        width: 64,
        height: 64,
    };
    recorder.write_event(&resize).await.unwrap();
    for size in [8, 16] {
        for shade in 1..5 {
            let event = raw_image(rect(0, 0, size, size), shade);
            recorder.write_event(&event).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
    }
    drop(recorder);

    let frames = frames(&h.items().await);
    let [(first, 8), (second, 16)] = frames[..] else {
        panic!("{frames:?}");
    };
    // A frame written by `Drop` would carry the time of the last event
    assert!(first >= 0.19 && second >= 0.79, "{frames:?}");
}

#[tokio::test]
async fn a_wheel_is_recorded_once_per_completed_notch() {
    let h = Harness::new(None).await;
    let recorder = h.desktop_recorder(5).await;
    for rotation in [15, 60, 60, -240] {
        let input = DesktopInput::Wheel {
            x: 1,
            y: 2,
            vertical: true,
            rotation,
        };
        recorder.write_input(&input).await.unwrap();
    }
    drop(recorder);

    let deltas: Vec<i16> = h
        .items()
        .await
        .iter()
        .filter_map(|item| match item {
            DesktopRecordingItem::WheelInput { delta, .. } => Some(*delta),
            _ => None,
        })
        .collect();
    assert_eq!(deltas, [1, -2]);
}

/// Dropping and merging held updates must not change the replayed image
#[tokio::test]
async fn a_replayed_recording_matches_the_screen() {
    let h = Harness::new(None).await;
    let recorder = h.desktop_recorder(1).await;
    let mut screen = Framebuffer::default();
    for event in [
        DesktopEvent::Resize {
            width: 400,
            height: 400,
        },
        png_image(rect(0, 0, 40, 40), 10),
        raw_image(rect(20, 20, 40, 40), 20),
        png_image(rect(30, 30, 40, 40), 30),
        DesktopEvent::CopyRect {
            dst: rect(200, 200, 50, 50),
            src_x: 25,
            src_y: 25,
        },
        raw_image(rect(100, 0, 40, 40), 40),
        raw_image(rect(140, 0, 40, 40), 45),
        raw_image(rect(300, 0, 40, 40), 50),
        png_image(rect(130, 30, 40, 40), 60),
        // Covered by the next one
        png_image(rect(300, 300, 10, 10), 70),
        png_image(rect(290, 290, 40, 40), 80),
        raw_image(rect(310, 310, 40, 40), 90),
    ] {
        screen.apply(&event);
        recorder.write_event(&event).await.unwrap();
    }
    drop(recorder);

    let items = h.items().await;
    let widths: Vec<_> = frames(&items).iter().map(|(_, width)| *width).collect();
    assert_eq!(widths, [40, 40, 40, 80, 40, 40, 40, 40]);
    assert!(replay(items).rgba() == screen.rgba());
}
