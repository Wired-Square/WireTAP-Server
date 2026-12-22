//! The FrameLink TCP server: the daemon as a FrameLink device, whose
//! interfaces are the CAN buses it captures. The wire and the session are
//! `wslib-framelink-protocol`'s; what a bus carries, and what may be sent on
//! it, are decided here.
//!
//! An interface's index is its position among the CAN devices: `bus_offset`
//! numbers GVRET's buses and the archive's, not these.
//!
//! Each client owns a task and a broadcast subscription, as GVRET's do, so one
//! that stops reading loses frames of its own and holds up nobody else.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc};
use tokio::time::Instant;
use tracing::{debug, info, warn};
use wiretap_model::{CanSample, Sample};
use wslib_can::{payload_dlc, CanFrame, ARB_MASK_EXT, ARB_MASK_STD};
use wslib_framelink_protocol::device::{
    self, CanInterface, DeviceEvent, DeviceProfile, DeviceSession, EncodedCapabilities,
};
use wslib_framelink_protocol::frame::PROTOCOL_VERSION;
use wslib_framelink_protocol::frame_def::{
    CAN_FLAG_BRS, CAN_FLAG_EXTENDED, CAN_FLAG_FD, CAN_FLAG_RTR,
};
use wslib_framelink_protocol::stream::{
    BatchFrameEntry, CanFilter, FrameMetadata, StreamConfig, StreamFrame,
};
use wslib_framelink_protocol::types::{ERR_INVALID_PAYLOAD, ERR_READ_ONLY, ERR_RESOURCE_FULL};

use crate::cidr::Cidr;
use crate::listener::Listener;
use crate::settings::{Device, Mode};
use crate::source::Transmit;

const BOARD_NAME: &str = "WireTAP Server";

const READ_BUF: usize = 4096;

/// How long a frame waits for others to share its message.
const FLUSH_INTERVAL: Duration = Duration::from_millis(5);

/// The frames that leave without waiting out [`FLUSH_INTERVAL`].
const FLUSH_FRAMES: usize = 128;

pub struct Server {
    listener: Listener,
    capabilities: EncodedCapabilities,
    buses: Arc<[Device]>,
    frames: broadcast::Sender<Arc<Sample>>,
    transmits: mpsc::Sender<Transmit>,
}

impl Server {
    /// `buses` are the CAN devices, in bus order.
    pub async fn bind(
        host: &str,
        port: u16,
        allowed: Vec<Cidr>,
        buses: Vec<Device>,
        device_id: Option<String>,
        frames: broadcast::Sender<Arc<Sample>>,
        transmits: mpsc::Sender<Transmit>,
    ) -> io::Result<Self> {
        let mut profile = DeviceProfile::new(BOARD_NAME, crate::VERSION);
        profile.device_id = device_id;
        profile.tx_queue_depth = u16::try_from(transmits.max_capacity()).ok();
        profile.interfaces = (0..=u8::MAX)
            .zip(&buses)
            .map(|(index, d)| match d.fd() {
                true => CanInterface::can_fd(index),
                false => CanInterface::can(index),
            })
            .collect();
        let capabilities =
            EncodedCapabilities::new(&profile.capabilities()).map_err(io::Error::other)?;
        Ok(Self {
            listener: Listener::bind("FrameLink client", host, port, allowed).await?,
            capabilities,
            buses: buses.into(),
            frames,
            transmits,
        })
    }

    pub fn clients(&self) -> Arc<AtomicUsize> {
        self.listener.clients()
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accept forever, one task per allowed client.
    pub async fn run(mut self) {
        loop {
            let (stream, peer, connected) = self.listener.accept().await;
            let client = Client {
                peer,
                session: DeviceSession::new(self.capabilities.clone()),
                filters: vec![Vec::new(); self.buses.len()],
                buses: self.buses.clone(),
                transmits: self.transmits.clone(),
            };
            let frames = self.frames.subscribe();
            tokio::spawn(async move {
                client.serve(stream, frames).await;
                drop(connected);
            });
        }
    }
}

struct Client {
    peer: SocketAddr,
    session: DeviceSession,
    /// By interface index. No filters pass everything.
    filters: Vec<Vec<CanFilter>>,
    buses: Arc<[Device]>,
    transmits: mpsc::Sender<Transmit>,
}

impl Client {
    async fn serve(mut self, mut stream: TcpStream, mut frames: broadcast::Receiver<Arc<Sample>>) {
        use broadcast::error::RecvError;

        // Batching is done here, and Nagle's on top would hold replies back.
        let _ = stream.set_nodelay(true);
        let mut rx_buf = [0u8; READ_BUF];
        let mut flush_at = Instant::now();
        loop {
            let waiting = self.session.pending_frames() > 0;
            tokio::select! {
                read = stream.read(&mut rx_buf) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => self.receive(&rx_buf[..n]),
                },
                frame = frames.recv() => match frame {
                    Ok(sample) => self.stream(&sample),
                    Err(RecvError::Lagged(n)) => {
                        warn!("FrameLink client {} is not keeping up, dropped {n} frames", self.peer);
                    }
                    Err(RecvError::Closed) => break,
                },
                () = tokio::time::sleep_until(flush_at), if waiting => self.session.flush_frames(),
            }
            if !waiting {
                flush_at = Instant::now() + FLUSH_INTERVAL;
            }
            if self.session.pending_frames() >= FLUSH_FRAMES {
                self.session.flush_frames();
            }
            let out = self.session.take_output();
            if !out.is_empty() && stream.write_all(&out).await.is_err() {
                break;
            }
        }
        info!("FrameLink client {} disconnected", self.peer);
    }

    fn receive(&mut self, bytes: &[u8]) {
        self.session.receive(bytes);
        while let Some(event) = self.session.poll() {
            match event {
                DeviceEvent::StreamStarted {
                    iface_index,
                    config,
                } => {
                    self.filters[usize::from(iface_index)] = match config {
                        Some(StreamConfig::Can { filters }) => filters,
                        _ => Vec::new(),
                    };
                }
                DeviceEvent::Transmit(transmit) => self.transmit(transmit),
                DeviceEvent::VersionRefused(version) => warn!(
                    "FrameLink client {} speaks protocol {version}, and this server only \
                     {PROTOCOL_VERSION}",
                    self.peer
                ),
                DeviceEvent::Unreadable(e) => debug!("FrameLink client {}: {e}", self.peer),
                _ => {}
            }
        }
    }

    /// Queue a captured frame for the client, if it streams that bus and its
    /// filters pass it.
    fn stream(&mut self, sample: &Sample) {
        let Sample::Can(c) = sample else { return };
        let Some(index) = self.buses.iter().position(|d| d.bus == c.bus) else {
            return;
        };
        let iface_index = index as u8;
        if self.session.is_streaming(iface_index) && passes(&self.filters[index], c) {
            self.session.queue_frame(stream_frame(iface_index, c));
        }
    }

    fn transmit(&mut self, transmit: device::Transmit) {
        let refused = transmit
            .frames
            .iter()
            .enumerate()
            .find_map(|(accepted, f)| Some((self.queue(f).err()?, accepted)));
        match refused {
            None => self.session.accept(transmit),
            Some((code, accepted)) => self.session.refuse(transmit, code, accepted),
        }
    }

    /// The host is told a frame is accepted once it is queued: what becomes of
    /// it on the bus is only logged, as for GVRET.
    fn queue(&self, entry: &BatchFrameEntry) -> Result<(), u8> {
        let device = &self.buses[usize::from(entry.iface_index)];
        if device.mode == Mode::Passive {
            return Err(ERR_READ_ONLY);
        }
        let frame = requested(entry, device.fd()).ok_or(ERR_INVALID_PAYLOAD)?;
        self.transmits
            .try_send(Transmit {
                bus: device.bus,
                frame,
            })
            .map_err(|_| ERR_RESOURCE_FULL)
    }
}

fn passes(filters: &[CanFilter], c: &CanSample) -> bool {
    filters.is_empty()
        || filters.iter().any(|f| {
            (f.flags & CAN_FLAG_EXTENDED != 0) == c.extended
                && (c.arb_id ^ f.can_id) & f.can_mask == 0
        })
}

/// `c` as the host reads it. FrameLink has no flag for ESI or for direction,
/// and only what the bus carried is broadcast, never an own transmit.
fn stream_frame(iface_index: u8, c: &CanSample) -> StreamFrame {
    let flags = [
        (c.extended, CAN_FLAG_EXTENDED),
        (c.is_fd, CAN_FLAG_FD),
        (c.brs, CAN_FLAG_BRS),
        (c.rtr.is_some(), CAN_FLAG_RTR),
    ];
    StreamFrame {
        timestamp_us: c.ts_us.max(0) as u64,
        iface_index,
        metadata: FrameMetadata::Can {
            can_id: c.arb_id,
            dlc: c.rtr.unwrap_or_else(|| payload_dlc(c.data.len(), c.is_fd)),
            flags: flags.iter().filter(|(on, _)| *on).map(|(_, f)| f).sum(),
        },
        data: c.data.clone(),
    }
}

/// The frame a host asked for, or `None` where the bus would carry another or
/// none: an id too wide, FD on a classic interface, a remote frame with data.
/// The session has already held `dlc` to the code for the data's length.
fn requested(entry: &BatchFrameEntry, fd_interface: bool) -> Option<CanFrame> {
    let FrameMetadata::Can { can_id, dlc, flags } = entry.metadata else {
        return None;
    };
    let has = |flag| flags & flag != 0;
    let (extended, fd) = (has(CAN_FLAG_EXTENDED), has(CAN_FLAG_FD));
    let id_mask = if extended { ARB_MASK_EXT } else { ARB_MASK_STD };
    if can_id & !id_mask != 0 || (fd && !fd_interface) {
        return None;
    }
    if has(CAN_FLAG_RTR) {
        return (!fd && entry.data.is_empty()).then(|| CanFrame::remote(0, can_id, extended, dlc));
    }
    Some(CanFrame::data(
        0,
        can_id,
        extended,
        fd,
        has(CAN_FLAG_BRS),
        entry.data.clone(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;
    use wiretap_model::{Direction, SourceId};
    use wslib_framelink::{Error, FrameLinkSession, SessionConfig};
    use wslib_framelink_protocol::frame::build_frame;
    use wslib_framelink_protocol::stream::{build_frame_tx, build_stream_start};
    use wslib_framelink_protocol::types::{
        ERR_INVALID_INTERFACE, FLAG_ACK_REQ, IFACE_CAN, IFACE_CANFD, MSG_ACK, MSG_FRAME_TX,
        MSG_FRAME_TX_BATCH, MSG_STREAM_START,
    };

    const PROMPTLY: Duration = Duration::from_secs(5);
    const BACKLOG: usize = 1024;
    const QUEUE: usize = 4;

    /// The interfaces of [`buses`], by index.
    const CLASSIC: u8 = 0;
    const FD: u8 = 1;
    const PASSIVE: u8 = 2;
    const BUS_OFFSET: u8 = 10;

    fn buses() -> Vec<Device> {
        let mut buses: Vec<Device> = [("can0", false), ("can1", true), ("can2", false)]
            .iter()
            .zip(BUS_OFFSET..)
            .map(|(&(name, fd), bus)| Device {
                bus: SourceId(bus),
                ..Device::can(name, fd, "")
            })
            .collect();
        buses[usize::from(PASSIVE)].mode = Mode::Passive;
        buses
    }

    struct Harness {
        addr: SocketAddr,
        clients: Arc<AtomicUsize>,
        frames: broadcast::Sender<Arc<Sample>>,
        transmits: mpsc::Receiver<Transmit>,
    }

    async fn harness() -> Harness {
        harness_allowing(Cidr::LOOPBACK.to_vec()).await
    }

    async fn harness_allowing(allowed: Vec<Cidr>) -> Harness {
        let (frames, _) = broadcast::channel(BACKLOG);
        let (tx, transmits) = mpsc::channel(QUEUE);
        let id = Some("bench".to_owned());
        let server = Server::bind("127.0.0.1", 0, allowed, buses(), id, frames.clone(), tx)
            .await
            .expect("bind an ephemeral port");
        let (addr, clients) = (server.local_addr().expect("bound"), server.clients());
        tokio::spawn(server.run());
        Harness {
            addr,
            clients,
            frames,
            transmits,
        }
    }

    impl Harness {
        async fn host(&self) -> Arc<FrameLinkSession> {
            let config = SessionConfig {
                command_timeout: PROMPTLY,
                ..SessionConfig::default()
            };
            promptly(FrameLinkSession::connect_with_config(self.addr, config))
                .await
                .expect("connect")
        }

        async fn streaming(&self, iface_index: u8) -> Arc<FrameLinkSession> {
            let host = self.host().await;
            start(&host, iface_index).await;
            host
        }

        fn publish(&self, frame: CanSample) {
            self.frames.send(Arc::new(Sample::Can(frame))).unwrap();
        }
    }

    async fn promptly<T>(work: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(PROMPTLY, work).await.expect("in time")
    }

    async fn start(host: &FrameLinkSession, iface_index: u8) {
        let answer = promptly(host.start_stream(iface_index)).await.unwrap();
        assert_eq!(answer.msg_type, MSG_ACK);
    }

    fn sample(iface_index: u8, arb_id: u32) -> CanSample {
        CanSample {
            ts_us: 1_700_000_000_000_000 + i64::from(arb_id),
            arb_id,
            extended: false,
            is_fd: false,
            rtr: None,
            brs: false,
            esi: false,
            data: vec![0xAA, 0xBB],
            bus: SourceId(BUS_OFFSET + iface_index),
            dir: Direction::Rx,
        }
    }

    async fn next_id(host: &FrameLinkSession) -> u32 {
        let frame = promptly(host.recv_stream_frame()).await.expect("a frame");
        match frame.metadata {
            FrameMetadata::Can { can_id, .. } => can_id,
            other => panic!("{other:?}"),
        }
    }

    fn entry(iface_index: u8, can_id: u32, flags: u8, data: &[u8]) -> BatchFrameEntry {
        BatchFrameEntry {
            iface_index,
            metadata: FrameMetadata::Can {
                can_id,
                dlc: payload_dlc(data.len(), flags & CAN_FLAG_FD != 0),
                flags,
            },
            data: data.to_vec(),
        }
    }

    async fn transmit(host: &FrameLinkSession, e: &BatchFrameEntry) -> Result<(), Error> {
        promptly(host.transmit(&build_frame_tx(e.iface_index, &e.metadata, &e.data))).await
    }

    fn nack(result: Result<(), Error>) -> (u8, u8) {
        match result {
            Err(Error::Nack { request, code }) => (request, code),
            other => panic!("{other:?}"),
        }
    }

    /// How many frames of the one batch were accepted, and why no more.
    async fn batch_stopped(host: &FrameLinkSession, batch: Vec<BatchFrameEntry>) -> (usize, u8) {
        let depth = batch.len();
        match promptly(host.transmit_stream(batch, depth)).await {
            Err(Error::TransmitStopped(stopped)) => match stopped.cause() {
                Error::Nack {
                    request: MSG_FRAME_TX_BATCH,
                    code,
                } => (stopped.accepted(), *code),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_host_is_told_who_the_daemon_is_and_its_buses_from_index_0() {
        let h = harness().await;
        let identity = promptly(h.host().await.identify()).await.unwrap();

        assert_eq!(identity.board_name, "WireTAP Server");
        assert_eq!(identity.board_revision, crate::VERSION);
        assert_eq!(identity.device_id.as_deref(), Some("bench"));
        assert_eq!(usize::from(identity.tx_queue_depth), QUEUE);
        let interfaces: Vec<_> = identity
            .capabilities
            .interfaces
            .iter()
            .map(|i| (i.index, i.iface_type))
            .collect();
        assert_eq!(
            interfaces,
            [
                (CLASSIC, IFACE_CAN),
                (FD, IFACE_CANFD),
                (PASSIVE, IFACE_CAN)
            ]
        );
    }

    #[tokio::test]
    async fn a_captured_frame_keeps_its_id_flags_and_capture_time() {
        let h = harness().await;
        let host = h.streaming(FD).await;
        let base = sample(FD, 0x123);
        let long = CanSample {
            is_fd: true,
            brs: true,
            data: vec![0x55; 12],
            ..base.clone()
        };
        let extended = CanSample {
            arb_id: 0x18AB_CDEF,
            extended: true,
            ..base.clone()
        };
        let remote = CanSample {
            rtr: Some(8),
            data: Vec::new(),
            ..base.clone()
        };
        for (sent, dlc, flags) in [
            (base, 2, 0),
            (long, 9, CAN_FLAG_FD | CAN_FLAG_BRS),
            (extended, 2, CAN_FLAG_EXTENDED),
            (remote, 8, CAN_FLAG_RTR),
        ] {
            h.publish(sent.clone());
            let got = promptly(host.recv_stream_frame()).await.unwrap();
            assert_eq!(
                got,
                StreamFrame {
                    timestamp_us: sent.ts_us as u64,
                    iface_index: FD,
                    metadata: FrameMetadata::Can {
                        can_id: sent.arb_id,
                        dlc,
                        flags
                    },
                    data: sent.data,
                }
            );
        }
    }

    #[tokio::test]
    async fn only_a_started_interfaces_frames_are_sent_until_it_is_stopped() {
        let h = harness().await;
        let host = h.streaming(CLASSIC).await;
        h.publish(sample(FD, 1));
        h.publish(sample(CLASSIC, 2));
        assert_eq!(next_id(&host).await, 2);

        promptly(host.stop_stream(CLASSIC)).await.unwrap();
        start(&host, PASSIVE).await;
        h.publish(sample(CLASSIC, 3));
        h.publish(sample(PASSIVE, 4));
        assert_eq!(next_id(&host).await, 4);
    }

    #[tokio::test]
    async fn a_streams_filters_pass_only_what_they_match_until_it_starts_again() {
        let h = harness().await;
        let host = h.host().await;
        let filter = |can_id, can_mask, flags| CanFilter {
            can_id,
            can_mask,
            flags,
        };
        let filters = vec![
            filter(0x100, 0x7F0, 0),
            filter(0x200, 0x1FFF_FFFF, CAN_FLAG_EXTENDED),
        ];
        let config = Some(StreamConfig::Can { filters });
        let request = build_stream_start(CLASSIC, config);
        let answer = promptly(host.request(MSG_STREAM_START, FLAG_ACK_REQ, &request)).await;
        assert_eq!(answer.unwrap().msg_type, MSG_ACK);

        let extended = |arb_id| CanSample {
            extended: true,
            ..sample(CLASSIC, arb_id)
        };
        h.publish(sample(CLASSIC, 0x110));
        h.publish(sample(CLASSIC, 0x200));
        h.publish(extended(0x101));
        h.publish(sample(CLASSIC, 0x10F));
        h.publish(extended(0x200));
        assert_eq!([next_id(&host).await, next_id(&host).await], [0x10F, 0x200]);

        start(&host, CLASSIC).await;
        h.publish(sample(CLASSIC, 0x110));
        assert_eq!(next_id(&host).await, 0x110);
    }

    #[tokio::test]
    async fn an_accepted_transmit_is_queued_for_the_bus_behind_its_interface() {
        let mut h = harness().await;
        let host = h.host().await;
        let long = [0x5A; 12];
        for (asked, frame) in [
            (
                entry(CLASSIC, 0x123, 0, &[1, 2]),
                CanFrame::data(0, 0x123, false, false, false, vec![1, 2]),
            ),
            (
                entry(FD, 0x18AB_CDEF, CAN_FLAG_EXTENDED, &[]),
                CanFrame::data(0, 0x18AB_CDEF, true, false, false, vec![]),
            ),
            (
                entry(FD, 0x7FF, CAN_FLAG_FD | CAN_FLAG_BRS, &long),
                CanFrame::data(0, 0x7FF, false, true, true, long.to_vec()),
            ),
            (
                entry(CLASSIC, 0x7DF, CAN_FLAG_RTR, &[]),
                CanFrame::remote(0, 0x7DF, false, 0),
            ),
        ] {
            transmit(&host, &asked).await.unwrap();
            let bus = SourceId(BUS_OFFSET + asked.iface_index);
            assert_eq!(h.transmits.try_recv(), Ok(Transmit { bus, frame }));
        }
    }

    #[tokio::test]
    async fn a_refused_transmit_says_why_and_queues_nothing() {
        let mut h = harness().await;
        let host = h.host().await;
        let mut cut = entry(CLASSIC, 1, 0, &[0; 4]);
        cut.metadata = FrameMetadata::Can {
            can_id: 1,
            dlc: 8,
            flags: 0,
        };
        for (asked, code) in [
            (entry(PASSIVE, 1, 0, &[1]), ERR_READ_ONLY),
            (entry(9, 1, 0, &[1]), ERR_INVALID_INTERFACE),
            (cut, ERR_INVALID_PAYLOAD),
            (entry(CLASSIC, 1, 0, &[0; 9]), ERR_INVALID_PAYLOAD),
            (entry(CLASSIC, 0x800, 0, &[]), ERR_INVALID_PAYLOAD),
            (entry(CLASSIC, 1, CAN_FLAG_FD, &[1]), ERR_INVALID_PAYLOAD),
            (entry(FD, 1, CAN_FLAG_FD, &[0; 9]), ERR_INVALID_PAYLOAD),
            (entry(CLASSIC, 1, CAN_FLAG_RTR, &[1]), ERR_INVALID_PAYLOAD),
        ] {
            assert_eq!(
                nack(transmit(&host, &asked).await),
                (MSG_FRAME_TX, code),
                "{asked:?}"
            );
        }
        assert!(h.transmits.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_batch_is_accepted_up_to_the_first_frame_refused() {
        let mut h = harness().await;
        let host = h.host().await;

        let mixed = [CLASSIC, FD, PASSIVE, CLASSIC].map(|i| entry(i, 1, 0, &[1]));
        assert_eq!(batch_stopped(&host, mixed.into()).await, (2, ERR_READ_ONLY));
        assert_eq!(h.transmits.len(), 2);
        while h.transmits.try_recv().is_ok() {}

        let long = (0..=QUEUE as u32).map(|id| entry(CLASSIC, id, 0, &[1]));
        assert_eq!(
            batch_stopped(&host, long.collect()).await,
            (QUEUE, ERR_RESOURCE_FULL),
            "one more than the queue has room for"
        );
    }

    #[tokio::test]
    async fn clients_at_once_each_get_their_own_streams() {
        let h = harness().await;
        let (one, other) = (h.streaming(CLASSIC).await, h.streaming(FD).await);
        assert_eq!(h.clients.load(Ordering::Relaxed), 2);

        h.publish(sample(CLASSIC, 1));
        h.publish(sample(FD, 2));
        assert_eq!((next_id(&one).await, next_id(&other).await), (1, 2));
    }

    #[tokio::test]
    async fn a_client_that_stops_reading_holds_up_no_other() {
        let h = harness().await;
        let mut stalled = TcpStream::connect(h.addr).await.unwrap();
        let request = build_stream_start(CLASSIC, None);
        stalled
            .write_all(&build_frame(MSG_STREAM_START, FLAG_ACK_REQ, 0, &request))
            .await
            .unwrap();
        promptly(stalled.readable()).await.unwrap();

        let reading = h.streaming(CLASSIC).await;
        let until_it_stalls = async {
            while h.frames.len() < BACKLOG {
                for id in 0..FLUSH_FRAMES as u32 {
                    h.publish(sample(CLASSIC, id));
                }
                for id in 0..FLUSH_FRAMES as u32 {
                    assert_eq!(next_id(&reading).await, id);
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(60), until_it_stalls)
            .await
            .expect("the backlog filled behind the stalled client");

        h.publish(sample(CLASSIC, 0x7FF));
        assert_eq!(next_id(&reading).await, 0x7FF);
    }

    #[tokio::test]
    async fn a_client_outside_allowed_clients_is_not_served() {
        let h = harness_allowing(vec!["10.0.0.0/8".parse().unwrap()]).await;
        let refused = promptly(h.host().await.capabilities()).await;
        assert!(
            matches!(refused, Err(Error::ConnectionClosed)),
            "{refused:?}"
        );
        assert_eq!(h.clients.load(Ordering::Relaxed), 0);
    }
}
