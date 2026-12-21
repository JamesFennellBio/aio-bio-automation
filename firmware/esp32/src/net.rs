//! ESP32-C6/C3 Wi-Fi + UDP transport for the Q-SLIMS sealed node link
//! (optional `wifi` feature; off by default).
//!
//! `wifi` is an **opt-in** feature: default and `--features qemu` builds do not
//! compile or link any of this module or its dependencies. The Wi-Fi stack is
//! deliberately kept out of the safety-critical control loop image unless a
//! physical bench build requests it.
//!
//! # What this module provides
//!
//! * [`WifiNetConfig`]: SSID, password, server IPv4 endpoint and local UDP port.
//!   Nothing is hardcoded here; the caller supplies network credentials from
//!   provisioning/configuration at build or boot time (never commit secrets).
//! * [`start`]: configures the ESP32 station, spawns the `embassy-net` runner,
//!   Wi-Fi connect/reconnect and UDP socket tasks, and returns a
//!   [`WifiTransport`] (`UdpTransport<WifiSocket>`) implementing
//!   [`qslims_node::link::LinkTransport`].
//! * [`start_scheduler`]: starts the `esp-rtos` preemptive scheduler needed by
//!   the Wi-Fi radio before [`start`] is called.
//! * [`delay_ms`]: async control-tick delay for an async `#[main]` loop so the
//!   spawned Wi-Fi/network tasks are polled between control ticks.
//!
//! Every send pushes one exact 512-byte sealed datagram onto the socket; every
//! receive drains at most one 513-byte buffer entry through
//! [`qslims_node::net::UdpTransport`], preserving the same wrong-length/
//! oversized marking semantics as the host-tested adapter.
//!
//! # Runtime requirements (wiring in `main.rs`)
//!
//! The radio needs a global allocator and the `esp-rtos` scheduler. The caller
//! must:
//!
//! 1. install an `esp-alloc` heap (e.g. `esp_alloc::heap_allocator!(size: 128 *
//!    1024);`). This upstream macro expands an allocator registration; our
//!    source has no `unsafe` blocks.
//! 2. use an async `#[main] async fn main(spawner: Spawner) -> !` entry point
//!    (from `esp-hal`'s unified `#[main]` macro with the `wifi` feature's
//!    `embassy` runtime), call [`start_scheduler`] with `TIMG1` +
//!    `FROM_CPU_INTR0` before [`start`], and await [`delay_ms`] each control
//!    tick instead of the blocking `Board::delay_ms` (so the executor polls
//!    the Wi-Fi, network-runner and socket tasks while the safety loop sleeps).
//! 3. call [`start`] once at boot with `peripherals.WIFI` and a
//!    [`WifiNetConfig`]; attach the returned [`WifiTransport`] to `NodeLink`
//!    once the PQ handshake yields the session id/keys.
//!
//! `esp-radio = 1.0.0-rc.0` requires Rust 1.100 / `esp-hal 1.3`; this build
//! pins `esp-hal 1.2.3` on Rust 1.99.1, so it uses the last compatible release,
//! `esp-radio 1.0.0-beta.1` (MSRV 1.95, `esp-hal ~1.2`). Optional deps only:
//! `esp-radio`, `esp-rtos`, `esp-alloc`, `esp-sync`, `embassy-net`,
//! `embassy-sync`, `embassy-futures`, `embassy-executor`, `embassy-time`,
//! `static_cell`.

pub use embassy_executor::Spawner;
use embassy_futures::select::{select, Either};
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{Config as NetConfig, IpAddress, IpEndpoint, Runner, StackResources};
use embassy_sync::channel::Channel;
use esp_radio::wifi::sta::StationConfig;
use esp_radio::wifi::{
    AuthenticationMethodConfig, Config as WifiConfig, Interface, Password, Ssid, WifiController,
};
use esp_sync::RawMutex;
use qslims_node::net::{DatagramSocket, UdpTransport, RECV_BUF_SIZE};
use qslims_node::udp::DATAGRAM_SIZE;
use static_cell::StaticCell;

/// Depth of the synchronous<->async datagram queues to the socket task.
/// Link traffic is one heartbeat per interval plus paced chaff, so 8 is ample;
/// overflow is reported as a socket send failure / dropped inbound datagram.
const CHAN_CAP: usize = 8;

static TX_CHAN: Channel<RawMutex, [u8; DATAGRAM_SIZE], CHAN_CAP> = Channel::new();
static RX_CHAN: Channel<RawMutex, ([u8; RECV_BUF_SIZE], usize), CHAN_CAP> = Channel::new();

static RESOURCES: StaticCell<StackResources<3>> = StaticCell::new();
static RX_META: StaticCell<[PacketMetadata; 4]> = StaticCell::new();
static RX_BUF: StaticCell<[u8; 2048]> = StaticCell::new();
static TX_META: StaticCell<[PacketMetadata; 4]> = StaticCell::new();
static TX_BUF: StaticCell<[u8; 1536]> = StaticCell::new();
static SOCKET: StaticCell<UdpSocket<'static>> = StaticCell::new();

/// Wi-Fi station + UDP link configuration supplied by the caller.
///
/// Contains no hardcoded credentials: keep real SSID/password out of source
/// control (load from provisioning data / build-time secret injection).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WifiNetConfig<'a> {
    /// Wi-Fi SSID bytes (1..=32 bytes; open/WPA2-Personal supported).
    pub ssid: &'a [u8],
    /// WPA2-Personal passphrase, or empty for an open network.
    pub password: &'a [u8],
    /// Q-SLIMS server UDP IPv4 address (`a.b.c.d`).
    pub server_addr: [u8; 4],
    /// Q-SLIMS server UDP port.
    pub server_port: u16,
    /// Local UDP port to bind (`0` lets the stack choose an ephemeral port).
    pub local_port: u16,
}

/// Errors from bringing up the optional Wi-Fi/UDP transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WifiNetError {
    /// SSID/password rejected by `esp-radio` validation.
    InvalidConfig,
    /// Radio driver initialization failed (scheduler/heap not ready, etc.).
    RadioInit,
    /// Station configuration/start failed.
    Config,
    /// UDP socket bind failed.
    SocketBind,
    /// One of the embassy tasks could not be spawned.
    SpawnFailed,
}

impl core::fmt::Display for WifiNetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidConfig => f.write_str("wifi config invalid"),
            Self::RadioInit => f.write_str("wifi radio init failed"),
            Self::Config => f.write_str("wifi station config failed"),
            Self::SocketBind => f.write_str("udp socket bind failed"),
            Self::SpawnFailed => f.write_str("wifi/network task spawn failed"),
        }
    }
}

impl core::error::Error for WifiNetError {}

/// Synchronous side of the ESP32 UDP socket: queue/drain via the static
/// channels serviced by the async socket task.
pub struct WifiSocket;

impl DatagramSocket for WifiSocket {
    fn send_datagram(&mut self, datagram: &[u8; DATAGRAM_SIZE]) -> bool {
        TX_CHAN.try_send(*datagram).is_ok()
    }

    fn recv_datagram(&mut self, out: &mut [u8; RECV_BUF_SIZE]) -> Option<usize> {
        let (buf, n) = RX_CHAN.try_receive().ok()?;
        let m = n.min(out.len());
        out[..m].copy_from_slice(&buf[..m]);
        Some(m)
    }
}

/// Sealed-UDP link transport over the ESP32 Wi-Fi socket.
pub type WifiTransport = UdpTransport<WifiSocket>;

/// Bring up the Wi-Fi station + `embassy-net` UDP stack and return the sealed
/// UDP [`LinkTransport`](qslims_node::link::LinkTransport).
///
/// Must be called once at boot after the heap allocator and [`start_scheduler`]
/// are set up, from an async `#[main]` task whose `spawner` drives the
/// network/socket/wifi tasks. Returns immediately after spawning tasks: Wi-Fi
/// association and DHCP happen in the background while the safety control loop
/// keeps running; datagrams sent before the link is up are dropped by the
/// socket task (the next heartbeat retries).
pub fn start<'a>(
    spawner: Spawner,
    wifi: esp_hal::peripherals::WIFI<'static>,
    config: WifiNetConfig<'a>,
) -> Result<WifiTransport, WifiNetError> {
    let ssid = Ssid::try_from(config.ssid).map_err(|_| WifiNetError::InvalidConfig)?;
    let auth = if config.password.is_empty() {
        AuthenticationMethodConfig::Open
    } else {
        let password =
            Password::try_from(config.password).map_err(|_| WifiNetError::InvalidConfig)?;
        AuthenticationMethodConfig::Wpa2Personal(password)
    };
    let station_cfg = WifiConfig::Station(
        StationConfig::default()
            .with_ssid(ssid)
            .with_authentication(auth),
    );
    let mut controller =
        WifiController::new(wifi, Default::default()).map_err(|_| WifiNetError::RadioInit)?;
    controller
        .set_config(&station_cfg)
        .map_err(|_| WifiNetError::Config)?;
    let interface = Interface::station();
    let (stack, runner) = embassy_net::new(
        interface,
        NetConfig::dhcpv4(Default::default()),
        RESOURCES.init(StackResources::new()),
        0x5151_4c49_4d53_0001,
    );
    spawner.spawn(net_runner(runner).map_err(|_| WifiNetError::SpawnFailed)?);
    spawner.spawn(wifi_task(controller).map_err(|_| WifiNetError::SpawnFailed)?);
    let rx_meta = RX_META.init([PacketMetadata::EMPTY; 4]);
    let rx_buf = RX_BUF.init([0u8; 2048]);
    let tx_meta = TX_META.init([PacketMetadata::EMPTY; 4]);
    let tx_buf = TX_BUF.init([0u8; 1536]);
    let mut socket = UdpSocket::new(
        stack,
        &mut rx_meta[..],
        &mut rx_buf[..],
        &mut tx_meta[..],
        &mut tx_buf[..],
    );
    socket
        .bind(config.local_port)
        .map_err(|_| WifiNetError::SocketBind)?;
    let server = IpEndpoint::new(
        IpAddress::v4(
            config.server_addr[0],
            config.server_addr[1],
            config.server_addr[2],
            config.server_addr[3],
        ),
        config.server_port,
    );
    let socket = SOCKET.init(socket);
    spawner.spawn(udp_task(socket, server).map_err(|_| WifiNetError::SpawnFailed)?);
    Ok(UdpTransport::new(WifiSocket))
}

/// Start the `esp-rtos` scheduler on the current core using `TIMG1` timer 0 and
/// `FROM_CPU_INTR0` (TIMG0 remains with the board watchdog).
///
/// Call before [`start`] (and before creating the radio).
pub fn start_scheduler(
    timg1: esp_hal::peripherals::TIMG1<'static>,
    intr0: esp_hal::peripherals::FROM_CPU_INTR0<'static>,
) {
    let timg1 = esp_hal::timer::timg::TimerGroup::new(timg1);
    esp_rtos::start(timg1.timer0, intr0);
}

/// Async control-tick delay so the executor polls the spawned Wi-Fi/network
/// tasks between ticks.
pub async fn delay_ms(ms: u64) {
    embassy_time::Timer::after_millis(ms).await;
}

#[embassy_executor::task]
async fn net_runner(mut runner: Runner<'static, Interface>) {
    runner.run().await;
}

#[embassy_executor::task]
async fn wifi_task(mut controller: WifiController<'static>) {
    loop {
        match controller.connect_async().await {
            Ok(_) => {
                // Connected: keep the controller alive and wait for loss.
                let _ = controller.wait_for_disconnect_async().await;
                embassy_time::Timer::after_millis(500).await;
            }
            Err(_) => {
                embassy_time::Timer::after_millis(1000).await;
            }
        }
    }
}

#[embassy_executor::task]
async fn udp_task(socket: &'static mut UdpSocket<'static>, server: IpEndpoint) {
    loop {
        // recv_from_with gives the full datagram slice; copy up to 513 bytes
        // and report 513 for oversized packets so the node adapter marks them
        // wrong-length (never a valid 512-byte sealed frame).
        let recv_fut = socket.recv_from_with(|data, _meta| {
            let n = data.len().min(RECV_BUF_SIZE);
            let mut out = [0u8; RECV_BUF_SIZE];
            out[..n].copy_from_slice(&data[..n]);
            (out, n)
        });
        match select(recv_fut, TX_CHAN.receive()).await {
            Either::First((out, n)) => {
                let _ = RX_CHAN.try_send((out, n));
            }
            Either::Second(dg) => {
                let _ = socket.send_to(&dg, server).await;
            }
        }
    }
}
