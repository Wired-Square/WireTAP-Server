//! The binary ingest listener: frames pushed *to* this server.
//!
//! The other half of what [`crate::forward`] speaks. A microcontroller too
//! small to hold a bus open to the gateway sends its batches here instead, and
//! they join the same queue the CAN readers feed — so a pushed frame is cached
//! through an outage and drained in order exactly like a captured one.
//!
//! Every batch is acknowledged only after it has been accepted into that queue,
//! and the acknowledgement carries how full the queue is. A client that ignores
//! that signal is refused outright rather than having its frames dropped
//! silently: at-least-once delivery is the device's to complete, and it can only
//! do that if a refusal is visible.
//!
//! The session itself, shared with the gateway, is
//! `wslib_wiretap_protocol::ingest::ServerSession`; this file is the socket, the
//! token and the archive around it.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};
use wiretap_model::Sample;
use wslib_auth_session::Attempts;
use wslib_secret::Secret;
use wslib_wiretap_protocol::ingest::{
    self as proto, Action, CloseReason, IncomingBatch, ServerConfig, ServerSession, ShortBatch,
};

use crate::archive::Archive;
use crate::settings::Ingest;
use crate::source::system_time_to_us;
use crate::status::Connected;
use crate::wire;

/// One read from a client. The Python's `recv(65536)`, and large on purpose: a
/// full batch is up to 64 kB and arrives as one burst.
const READ_BUF: usize = 65536;

/// Queue occupancy at which a batch is refused rather than accepted.
///
/// Refusing at *almost* full rather than full is the point: the client retries
/// the same sequence number later, so the frames wait on the device — which has
/// its own buffer — instead of being dropped here.
const REFUSE_ABOVE_PCT: u8 = 99;

/// How long a silent client is kept. The Python's `keepalive_secs * 3`, and the
/// gateway's too, so a device tuned for one is not dropped by the other.
const IDLE_MULTIPLIER: u32 = 3;

/// What every session needs, shared across all of them.
struct Config {
    /// Empty disables authentication, which is the Python's behaviour and what
    /// a closed private network deployment relies on.
    token: Secret,
    wrong_tokens: Attempts<IpAddr>,
    session: ServerConfig,
    relays_raw_serial: bool,
}

pub struct Server {
    listener: TcpListener,
    config: Arc<Config>,
    archive: Archive,
    clients: Arc<AtomicUsize>,
}

impl Server {
    /// `relays_raw_serial`: whether the archive's database is forwarded with a
    /// protocol that carries raw serial.
    pub async fn bind(
        ingest: &Ingest,
        archive: Archive,
        relays_raw_serial: bool,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind((ingest.host.as_str(), ingest.port)).await?;
        info!(
            "Ingest listening on {}:{} (auth {})",
            ingest.host,
            ingest.port,
            if ingest.token.is_empty() {
                "disabled"
            } else {
                "required"
            }
        );
        Ok(Self {
            listener,
            config: Arc::new(Config {
                token: ingest.token.clone(),
                wrong_tokens: Attempts::default(),
                session: ServerConfig {
                    versions: 2..=3,
                    max_records: ingest.max_batch_frames,
                    // Too short to even carry a sequence number, so there is
                    // nothing to address a refusal to.
                    short_batch: ShortBatch::Close,
                    idle_limit: Some(Duration::from_secs_f64(
                        ingest.keepalive_secs.max(0.0) * f64::from(IDLE_MULTIPLIER),
                    )),
                },
                relays_raw_serial,
            }),
            archive,
            clients: Arc::default(),
        })
    }

    /// How many devices are connected, as it changes.
    pub fn clients(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.clients)
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accept forever, one task per device.
    pub async fn run(self) {
        loop {
            let (stream, peer) = match self.listener.accept().await {
                Ok(accepted) => accepted,
                // As in the GVRET listener: a transient accept failure must not
                // take the capture down with it.
                Err(e) => {
                    warn!("Ingest accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            info!("Ingest client {peer} connected");
            let session = Session {
                peer,
                config: self.config.clone(),
                archive: self.archive.clone(),
            };
            let connected = Connected::new(&self.clients);
            tokio::spawn(async move {
                session.serve(stream).await;
                drop(connected);
                info!("Ingest client {peer} disconnected");
            });
        }
    }
}

/// One connected device.
struct Session {
    peer: SocketAddr,
    config: Arc<Config>,
    archive: Archive,
}

impl Session {
    async fn serve(self, mut stream: TcpStream) {
        let mut machine = ServerSession::new(self.config.session.clone());
        let idle_limit = machine.idle_limit().unwrap_or(Duration::MAX);
        let mut read_buf = [0u8; READ_BUF];

        loop {
            // Any traffic counts as a keepalive, which is what lets a device on
            // a quiet bus hold the connection open with `PING` alone.
            let read = tokio::time::timeout(idle_limit, stream.read(&mut read_buf));
            let n = match read.await {
                Ok(Ok(0)) | Ok(Err(_)) => return,
                Ok(Ok(n)) => n,
                Err(_) => {
                    warn!("Ingest client {} timed out", self.peer);
                    return;
                }
            };
            machine.receive(&read_buf[..n]);

            while let Some(action) = machine.poll() {
                let reply = match action {
                    Action::Reply(bytes) => bytes,
                    Action::Hello(hello) => {
                        let status = self.hello(&hello);
                        machine
                            .answer_hello(status, now_us(), &[])
                            .expect("no assignments to overflow")
                    }
                    Action::HelloRefused(status) => machine
                        .answer_hello(status, now_us(), &[])
                        .expect("no assignments to overflow"),
                    Action::Batch(incoming) => {
                        let seq = incoming.batch.seq;
                        let status = self.batch(incoming);
                        machine.ack(seq, status, self.archive.occupancy_pct())
                    }
                    Action::Nack { seq, status } => {
                        machine.ack(seq, status, self.archive.occupancy_pct())
                    }
                    Action::CatalogueGet(_) => {
                        machine.answer_catalogue(Err(proto::CATALOGUE_UNKNOWN))
                    }
                    Action::CatalogueStatus(_) => continue,
                    Action::Close(CloseReason::Framing) => {
                        warn!("Ingest client {} sent bogus length, dropping", self.peer);
                        return;
                    }
                    Action::Close(_) => return,
                };
                if stream.write_all(&reply).await.is_err() {
                    return;
                }
            }
        }
    }

    fn hello(&self, hello: &proto::Hello) -> u8 {
        if !self.config.token.is_empty() {
            let attempt = match self.config.wrong_tokens.admit(self.peer.ip()) {
                Ok(attempt) => attempt,
                Err(refusal) => {
                    warn!("Ingest client {} refused: {refusal}", self.peer);
                    return proto::HELLO_BAD_AUTH;
                }
            };
            let presented = String::from_utf8(hello.token.clone()).map(Secret::from);
            if !presented.is_ok_and(|token| token.matches(&self.config.token)) {
                warn!("Ingest client {} failed auth", self.peer);
                return proto::HELLO_BAD_AUTH;
            }
            attempt.succeeded();
        }

        if !hello.database.is_empty() {
            // Recorded, not honoured: this server forwards to one gateway, and
            // the gateway is what routes a database. Saying so beats a device
            // silently writing somewhere else than it asked for.
            info!(
                "Ingest client {} requested database '{}' (this server forwards to its \
                 configured gateway, which decides)",
                self.peer, hello.database
            );
        }
        proto::HELLO_OK
    }

    fn batch(&self, incoming: IncomingBatch) -> u8 {
        let seq = incoming.batch.seq;
        let samples: Vec<Sample> = incoming
            .batch
            .stamped(incoming.time_relative, now_us())
            .map(|(ts_us, record)| wire::decode(ts_us as i64, record))
            .collect();
        // Refused here rather than quarantined at the gateway, which a v2
        // forward session cannot carry raw serial to.
        if !self.config.relays_raw_serial && samples.iter().any(|s| matches!(s, Sample::Serial(_)))
        {
            warn!(
                "Ingest client {} sent batch seq={seq} with raw serial, refused: no device here \
                 sends raw serial to the default database, so it is not forwarded with a \
                 protocol that carries it",
                self.peer
            );
            return proto::ACK_MALFORMED;
        }

        // Refused before anything is enqueued: accepting a batch this server
        // will only drop would tell the device its frames are safe.
        if self.archive.is_closed() || self.archive.occupancy_pct() >= REFUSE_ABOVE_PCT {
            return proto::ACK_OVERLOADED;
        }

        for sample in samples {
            self.archive.enqueue(Arc::new(sample));
        }
        proto::ACK_OK
    }
}

fn now_us() -> u64 {
    system_time_to_us(SystemTime::now()) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{BatchSink, SinkResult, WriteError};
    use crate::cache::{Cached, FrameCache};
    use crate::settings::Batching;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use tokio::sync::watch;
    use wiretap_model::CanSample;

    /// What a test reads back: every frame the archive handed to the sink.
    type Seen = Arc<Mutex<Vec<Arc<Sample>>>>;

    /// The CAN frame a test expects at this position.
    fn can(s: &Sample) -> &CanSample {
        match s {
            Sample::Can(c) => c,
            other => panic!("expected a CAN frame, got {other:?}"),
        }
    }

    /// Stands in for the gateway, keeping what it was given so a test can see
    /// what the listener put into the archive.
    struct RecordingSink(Seen);

    impl BatchSink for RecordingSink {
        async fn connect(&mut self) -> SinkResult {
            Ok(())
        }
        async fn write_batch(&mut self, batch: &[Arc<Sample>]) -> Result<(), WriteError> {
            self.0.lock().unwrap().extend(batch.iter().cloned());
            Ok(())
        }
        async fn keep_alive(&mut self) -> SinkResult {
            Ok(())
        }
        async fn close(&mut self) {}
    }

    #[derive(Default)]
    struct NullCache;

    impl FrameCache for NullCache {
        fn append(&mut self, frames: &[Arc<Sample>]) -> crate::cache::Result<usize> {
            Ok(frames.len())
        }
        fn oldest(&mut self, _: usize) -> crate::cache::Result<Vec<Cached>> {
            Ok(Vec::new())
        }
        fn remove(&mut self, _: &[Cached]) -> crate::cache::Result<()> {
            Ok(())
        }
        fn count(&mut self) -> crate::cache::Result<u64> {
            Ok(0)
        }
        fn size_bytes(&self) -> u64 {
            0
        }
        fn is_full(&self) -> bool {
            false
        }
        fn reset(&mut self) -> crate::cache::Result<()> {
            Ok(())
        }
    }

    /// A real archive with a recording sink, so what a test observes is what
    /// came out of the queue rather than a shortcut around it.
    fn batching(queue_size: usize) -> Batching {
        Batching {
            // One frame per batch, sent almost immediately: a test wants each
            // enqueue visible, not the throughput the defaults are tuned for.
            size: 1,
            flush_interval: 0.01,
            queue_size,
            cache_path: PathBuf::from("unused"),
            cache_max_mb: 1,
            queue_flush_pct: 100,
            cache_origin: None,
            legacy_cache_path: None,
        }
    }

    fn archive_capturing(queue_size: usize) -> (Archive, Seen, watch::Sender<bool>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (archive, batcher, stop) = crate::archive::channel(
            RecordingSink(seen.clone()),
            NullCache,
            &batching(queue_size),
            0.0,
            None,
        );
        tokio::spawn(batcher.run());
        // The stop signal is handed back rather than dropped here: dropping it
        // would close the queue immediately and these tests would observe an
        // archive that takes nothing.
        (archive, seen, stop)
    }

    /// Wait for the archive to have `n` frames, rather than assuming the
    /// batcher has run by the time the acknowledgement arrived.
    async fn wait_for(seen: &Mutex<Vec<Arc<Sample>>>, n: usize) -> Vec<Arc<Sample>> {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let frames = seen.lock().unwrap().clone();
            if frames.len() >= n {
                return frames;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "waited for {n} frames, saw {}",
                frames.len()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn ingest_settings(token: &str) -> Ingest {
        Ingest {
            host: "127.0.0.1".into(),
            port: 0,
            token: Secret::new(token),
            keepalive_secs: 30.0,
            max_batch_frames: 256,
        }
    }

    async fn listener(token: &str, queue_size: usize) -> (SocketAddr, Seen, watch::Sender<bool>) {
        listener_relaying(token, queue_size, false).await
    }

    async fn listener_relaying(
        token: &str,
        queue_size: usize,
        relays_raw_serial: bool,
    ) -> (SocketAddr, Seen, watch::Sender<bool>) {
        let (archive, seen, stop) = archive_capturing(queue_size);
        let server = Server::bind(&ingest_settings(token), archive, relays_raw_serial)
            .await
            .expect("bind");
        let addr = server.local_addr().expect("bound");
        tokio::spawn(server.run());
        (addr, seen, stop)
    }

    /// Read one framed reply.
    async fn reply(stream: &mut TcpStream) -> proto::WireFrame {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            if let Ok(Some(frame)) = proto::take_frame(&mut buf) {
                return frame;
            }
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
                .await
                .expect("a reply in time")
                .expect("a readable stream");
            assert!(n > 0, "the server closed without replying");
            buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn hello(token: &[u8], time_relative: bool) -> Vec<u8> {
        hello_v(proto::PROTO_VERSION, token, time_relative)
    }

    fn hello_v(version: u8, token: &[u8], time_relative: bool) -> Vec<u8> {
        proto::encode_hello(&proto::Hello {
            version,
            ..proto::Hello::v2(token, "", time_relative)
        })
        .unwrap()
    }

    fn one_record(delta_us: u32, arb_id: u32) -> Vec<u8> {
        let mut records = Vec::new();
        proto::encode_record_into(
            &mut records,
            0,
            u64::from(delta_us),
            proto::RecordKind::Can,
            0,
            0,
            proto::record_id_flags(arb_id, false, false, false),
            &[1, 2, 3],
        );
        records
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_device_hands_over_frames() {
        let (addr, seen, _stop) = listener("sekrit", 100).await;
        let mut c = TcpStream::connect(addr).await.unwrap();

        c.write_all(&hello(b"sekrit", false)).await.unwrap();
        let ack = proto::parse_hello_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!(ack.status, proto::HELLO_OK);
        assert_eq!(ack.accepted_version, proto::PROTO_VERSION);

        const BASE: u64 = 1_700_000_000_000_000;
        c.write_all(&proto::encode_batch(7, BASE, 1, &one_record(250, 0x123)))
            .await
            .unwrap();
        let ack = proto::parse_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!((ack.seq, ack.status), (7, proto::ACK_OK));

        let frames = wait_for(&seen, 1).await;
        assert_eq!(can(&frames[0]).arb_id, 0x123);
        assert_eq!(
            frames[0].ts_us(),
            BASE as i64 + 250,
            "the record's delta, on the batch's base"
        );
        assert_eq!(can(&frames[0]).data, [1, 2, 3]);
    }

    /// A pushed Modbus message is relayed as one, not flattened into a CAN
    /// frame on the way through.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_modbus_record_is_relayed_intact() {
        let (addr, seen, _stop) = listener("", 100).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello(b"", false)).await.unwrap();
        reply(&mut c).await;

        let raw = [0x02, 0x65, 0x00, 0x02, 0xD2, 0x38];
        let mut records = Vec::new();
        proto::encode_record_into(
            &mut records,
            0,
            5,
            proto::RecordKind::Modbus,
            proto::FLAG_CRC_VALID,
            3,
            proto::modbus_id(2, 0x65),
            &raw,
        );
        c.write_all(&proto::encode_batch(2, 1_000, 1, &records))
            .await
            .unwrap();
        let ack = proto::parse_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!((ack.seq, ack.status), (2, proto::ACK_OK));

        let frames = wait_for(&seen, 1).await;
        let Sample::Modbus(m) = &*frames[0] else {
            panic!("relayed as {:?}", frames[0]);
        };
        assert_eq!(
            (m.ts_us, m.bus.0, m.unit, m.func, m.crc_valid),
            (1_005, 3, 2, 0x65, true)
        );
        assert_eq!(m.raw, raw);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_bad_token_is_refused_and_the_connection_closed() {
        let (addr, _, _stop) = listener("sekrit", 100).await;
        let mut c = TcpStream::connect(addr).await.unwrap();

        c.write_all(&hello(b"wrong", false)).await.unwrap();
        let ack = proto::parse_hello_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!(ack.status, proto::HELLO_BAD_AUTH);

        // And the connection goes, so a guessing client pays a reconnect per
        // attempt.
        let mut buf = [0u8; 8];
        assert_eq!(c.read(&mut buf).await.unwrap(), 0, "closed after bad auth");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn after_five_wrong_tokens_an_address_is_refused_even_the_right_one() {
        let (archive, _, _stop) = archive_capturing(100);
        let server = Server::bind(&ingest_settings("sekrit"), archive.clone(), false)
            .await
            .expect("bind");
        let hello_from = |peer: &str, token: &[u8]| {
            let session = Session {
                peer: peer.parse().unwrap(),
                config: server.config.clone(),
                archive: archive.clone(),
            };
            session.hello(&proto::Hello::v2(token, "", false))
        };

        for _ in 0..4 {
            assert_eq!(hello_from("192.0.2.1:1", b"wrong"), proto::HELLO_BAD_AUTH);
        }
        assert_eq!(hello_from("192.0.2.1:1", b"sekrit"), proto::HELLO_OK);
        for _ in 0..5 {
            assert_eq!(hello_from("192.0.2.1:1", b"wrong"), proto::HELLO_BAD_AUTH);
        }
        assert_eq!(hello_from("192.0.2.1:2", b"sekrit"), proto::HELLO_BAD_AUTH);
        assert_eq!(hello_from("192.0.2.2:1", b"sekrit"), proto::HELLO_OK);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_token_that_is_not_utf8_is_refused() {
        let (addr, _, _stop) = listener("sekrit", 100).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello(b"sekrit\xff", false)).await.unwrap();
        let ack = proto::parse_hello_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!(ack.status, proto::HELLO_BAD_AUTH);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_empty_token_disables_authentication() {
        let (addr, _, _stop) = listener("", 100).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello(b"anything at all", false))
            .await
            .unwrap();
        let ack = proto::parse_hello_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!(ack.status, proto::HELLO_OK);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_batch_before_hello_drops_the_connection() {
        let (addr, seen, _stop) = listener("sekrit", 100).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&proto::encode_batch(1, 0, 1, &one_record(0, 0x1)))
            .await
            .unwrap();

        let mut buf = [0u8; 8];
        assert_eq!(c.read(&mut buf).await.unwrap(), 0, "closed, unacknowledged");
        assert!(seen.lock().unwrap().is_empty(), "and nothing was archived");
        let _ = seen;
    }

    /// A corrupt batch is nacked *by sequence number*, which is what lets the
    /// device resend it rather than wait for an acknowledgement forever.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_corrupt_batch_is_nacked_then_resent() {
        let (addr, seen, _stop) = listener("sekrit", 100).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello(b"sekrit", false)).await.unwrap();
        reply(&mut c).await;

        let good = proto::encode_batch(9, 0, 1, &one_record(0, 0x321));
        let mut corrupt = good.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xFF;
        c.write_all(&corrupt).await.unwrap();
        let ack = proto::parse_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!((ack.seq, ack.status), (9, proto::ACK_CRC));
        assert!(seen.lock().unwrap().is_empty(), "nothing was archived");

        c.write_all(&good).await.unwrap();
        let ack = proto::parse_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!((ack.seq, ack.status), (9, proto::ACK_OK));
        assert_eq!(wait_for(&seen, 1).await.len(), 1, "the resend landed");
    }

    /// A batch that arrives once shutdown has closed the archive is refused,
    /// so the device keeps it for the next run rather than being told it is
    /// safe.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_batch_during_shutdown_is_refused() {
        let (archive, seen, stop) = archive_capturing(100);
        let server = Server::bind(&ingest_settings(""), archive.clone(), false)
            .await
            .expect("bind");
        let addr = server.local_addr().expect("bound");
        tokio::spawn(server.run());
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello(b"", false)).await.unwrap();
        reply(&mut c).await;

        let _ = stop.send(true);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !archive.is_closed() {
            assert!(std::time::Instant::now() < deadline, "the archive closed");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        c.write_all(&proto::encode_batch(4, 0, 1, &one_record(0, 0x7)))
            .await
            .unwrap();
        let ack = proto::parse_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!((ack.seq, ack.status), (4, proto::ACK_OVERLOADED));
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_ack_carries_the_queue_occupancy_refusals_too() {
        // Never run, so the queue only fills.
        let (archive, _batcher, _stop) = crate::archive::channel(
            RecordingSink(Seen::default()),
            NullCache,
            &batching(10),
            0.0,
            None,
        );
        let server = Server::bind(&ingest_settings(""), archive, false)
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.run());
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello(b"", false)).await.unwrap();
        reply(&mut c).await;

        let records = [one_record(0, 1), one_record(1, 2), one_record(2, 3)].concat();
        let good = proto::encode_batch(1, 0, 3, &records);
        let mut corrupt = proto::encode_batch(2, 0, 1, &one_record(0, 1));
        *corrupt.last_mut().unwrap() ^= 0xFF;
        let mut over = 3u32.to_le_bytes().to_vec();
        over.extend_from_slice(&0u64.to_le_bytes());
        over.extend_from_slice(&5_000u16.to_le_bytes());
        let over = proto::encode_message(proto::MSG_BATCH, &over);

        for (msg, seq, status) in [
            (good, 1, proto::ACK_OK),
            (corrupt, 2, proto::ACK_CRC),
            (over, 3, proto::ACK_MALFORMED),
        ] {
            c.write_all(&msg).await.unwrap();
            let ack = proto::parse_ack(&reply(&mut c).await.body).unwrap();
            assert_eq!((ack.seq, ack.status, ack.queue_pct), (seq, status, 30));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_batch_claiming_more_than_the_limit_is_nacked() {
        let (addr, _, _stop) = listener("sekrit", 100).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello(b"sekrit", false)).await.unwrap();
        reply(&mut c).await;

        // One record, but a count claiming five thousand.
        let mut body = 11u32.to_le_bytes().to_vec();
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&5_000u16.to_le_bytes());
        body.extend_from_slice(&one_record(0, 0x1));
        c.write_all(&proto::encode_message(proto::MSG_BATCH, &body))
            .await
            .unwrap();

        let ack = proto::parse_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!((ack.seq, ack.status), (11, proto::ACK_MALFORMED));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_older_protocol_is_refused_by_version() {
        let (addr, _, _stop) = listener("", 100).await;
        let mut c = TcpStream::connect(addr).await.unwrap();

        // A HELLO announcing version 99, built by hand: the codec only ever
        // writes the version it was compiled with.
        let mut body = proto::MAGIC.to_vec();
        body.extend_from_slice(&[99, 0, 0, 0]);
        c.write_all(&proto::encode_message(proto::MSG_HELLO, &body))
            .await
            .unwrap();

        let ack = proto::parse_hello_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!(ack.status, proto::HELLO_BAD_VERSION);
        assert_eq!(
            ack.accepted_version,
            proto::PROTO_VERSION,
            "and says what it does speak, so a client can decide"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_v1_hello_is_refused_and_a_v2_one_is_taken_as_v2() {
        let (addr, _, _stop) = listener("", 100).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello_v(1, b"", false)).await.unwrap();
        let ack = proto::parse_hello_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!(
            (ack.status, ack.accepted_version),
            (proto::HELLO_BAD_VERSION, 3)
        );

        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello_v(2, b"", false)).await.unwrap();
        let ack = proto::parse_hello_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!((ack.status, ack.accepted_version), (proto::HELLO_OK, 2));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_v3_hello_is_answered_with_no_catalogue_assignments() {
        let (addr, _, _stop) = listener("", 100).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        let hello = proto::Hello {
            version: 3,
            time_relative: false,
            token: Vec::new(),
            database: String::new(),
            daemon_id: "bench".into(),
            devices: vec![proto::Device {
                bus: 0,
                name: "can0".into(),
            }],
        };
        c.write_all(&proto::encode_hello(&hello).unwrap())
            .await
            .unwrap();
        let ack = proto::parse_hello_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!(
            (ack.status, ack.accepted_version, ack.assignments),
            (proto::HELLO_OK, 3, Vec::new())
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_catalogue_request_is_answered_unknown() {
        let (addr, _, _stop) = listener("", 100).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello(b"", false)).await.unwrap();
        reply(&mut c).await;

        let get = proto::CatalogueGet {
            blob_sha: [0x11; 20],
            offset: 0,
        };
        c.write_all(&proto::encode_catalogue_get(&get))
            .await
            .unwrap();
        let frame = reply(&mut c).await;
        assert_eq!(frame.mtype, proto::MSG_CATALOGUE);
        let catalog = proto::parse_catalogue(&frame.body).unwrap();
        assert_eq!(
            (catalog.status, catalog.blob_sha, catalog.data.len()),
            (proto::CATALOGUE_UNKNOWN, get.blob_sha, 0)
        );
    }

    /// Where the default database is forwarded with v2, the pusher is told;
    /// nothing of the batch is archived.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_raw_serial_batch_is_nacked_where_nothing_forwards_raw_serial() {
        let (addr, seen, _stop) = listener("", 100).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello(b"", false)).await.unwrap();
        reply(&mut c).await;

        let mut records = one_record(0, 0x1);
        proto::encode_record_into(
            &mut records,
            0,
            0,
            proto::RecordKind::RawSerial,
            0,
            0,
            proto::raw_serial_id(1),
            b"x",
        );
        c.write_all(&proto::encode_batch(5, 0, 2, &records))
            .await
            .unwrap();
        let ack = proto::parse_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!((ack.seq, ack.status), (5, proto::ACK_MALFORMED));

        c.write_all(&proto::encode_batch(6, 0, 1, &one_record(0, 0x2)))
            .await
            .unwrap();
        let ack = proto::parse_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!((ack.seq, ack.status), (6, proto::ACK_OK));
        let frames = wait_for(&seen, 1).await;
        assert_eq!(frames.len(), 1, "nothing of the refused batch was archived");
        assert_eq!(can(&frames[0]).arb_id, 0x2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_raw_serial_batch_is_relayed_intact() {
        let (addr, seen, _stop) = listener_relaying("", 100, true).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello(b"", false)).await.unwrap();
        reply(&mut c).await;

        let chunks: [&[u8]; 2] = [&[0xAA; 256], b"tail"];
        let mut records = one_record(0, 0x1);
        for (delta_us, chunk) in [(4, chunks[0]), (9, chunks[1])] {
            proto::encode_record_into(
                &mut records,
                0,
                delta_us,
                proto::RecordKind::RawSerial,
                0,
                4,
                proto::raw_serial_id(17),
                chunk,
            );
        }
        c.write_all(&proto::encode_batch(5, 1_000, 3, &records))
            .await
            .unwrap();
        let ack = proto::parse_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!((ack.seq, ack.status), (5, proto::ACK_OK));

        let frames = wait_for(&seen, 3).await;
        assert_eq!(can(&frames[0]).arb_id, 0x1);
        for (frame, (ts_us, chunk)) in frames[1..]
            .iter()
            .zip([(1_004, chunks[0]), (1_009, chunks[1])])
        {
            let Sample::Serial(r) = &**frame else {
                panic!("relayed as {frame:?}");
            };
            assert_eq!((r.ts_us, r.bus.0, r.seq), (ts_us, 4, 17));
            assert_eq!(r.data, chunk);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_quiet_device_holds_the_connection_with_pings() {
        let (addr, _, _stop) = listener("", 100).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&proto::encode_message(proto::MSG_PING, b""))
            .await
            .unwrap();
        assert_eq!(reply(&mut c).await.mtype, proto::MSG_PONG);
    }

    /// `TIME_RELATIVE` deltas are from the device's own epoch, so the newest
    /// record is stamped with its arrival and the rest are back-dated.
    #[tokio::test(flavor = "multi_thread")]
    async fn relative_timestamps_are_back_dated_from_arrival() {
        let (addr, seen, _stop) = listener("", 100).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&hello(b"", true)).await.unwrap();
        reply(&mut c).await;

        let mut records = Vec::new();
        for delta in [1_000_000u64, 3_000_000, 2_000_000] {
            proto::encode_record_into(
                &mut records,
                0,
                delta,
                proto::RecordKind::Can,
                0,
                0,
                0x100,
                &[7],
            );
        }
        let before = system_time_to_us(SystemTime::now());
        c.write_all(&proto::encode_batch(1, 42, 3, &records))
            .await
            .unwrap();
        let ack = proto::parse_ack(&reply(&mut c).await.body).unwrap();
        assert_eq!(ack.status, proto::ACK_OK);
        let after = system_time_to_us(SystemTime::now());

        let ts: Vec<i64> = wait_for(&seen, 3).await.iter().map(|f| f.ts_us()).collect();
        assert!(
            (before..=after).contains(&ts[1]),
            "the newest record is the largest delta, and is stamped on its \
             arrival: {} not in {before}..={after}",
            ts[1]
        );
        assert_eq!(ts[1] - ts[0], 2_000_000, "the others keep their distance");
        assert_eq!(ts[1] - ts[2], 1_000_000);
        assert!(ts[1] > 42, "the client's own base is discarded");
    }
}
