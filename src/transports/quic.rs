//! # Peer-to-Peer Networking for StoffelVM (Actor Model Compatible)
//!
//! ## QUIC Stream Model
//!
//! This implementation uses persistent bidirectional streams with improved
//! connection state management and graceful handling of stream/connection closures.

use crate::network_utils::{
    ClientId, ClientType, ConsensusError, ConsensusGate, Message, Network, NetworkError, Node,
    NodePublicKey, PartyId, VerifiedOrdering,
};
use crate::transports::ice::{CandidatePair, IceCandidate, LocalCandidates};
use crate::transports::ice_agent::IceAgent;
use crate::transports::net_envelope::NetEnvelope;
use crate::transports::stun::StunClient;
use ark_ff::Field;
use async_trait::async_trait;
use dashmap::{DashMap, DashSet};
use quinn::{ClientConfig, Connection, Endpoint, IdleTimeout, ServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};
use tracing::{debug, info, trace, warn};
use uuid::Uuid;
use x509_parser::prelude::*;

// ============================================================================
// ALPN PROTOCOL IDENTIFIERS
// ============================================================================

/// ALPN protocol identifier for CLIENT role connections
const ALPN_CLIENT_PROTOCOL: &[u8] = b"client-protocol";
/// ALPN protocol identifier for SERVER role connections
const ALPN_SERVER_PROTOCOL: &[u8] = b"server-protocol";

// ============================================================================
// CONNECTION STATE
// ============================================================================

/// Represents the current state of a connection.
///
/// The state transitions are: `Connected` → `Closing` → `Closed`,
/// or `Connected` → `Disconnected` (for unexpected disconnections).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConnectionState {
    /// Connection is active and healthy (default state)
    #[default]
    Connected,
    /// Connection is gracefully closing
    Closing,
    /// Connection has been closed
    Closed,
    /// Connection failed/disconnected unexpectedly
    Disconnected,
}

// ============================================================================
// CUSTOM ERROR TYPE
// ============================================================================

/// Error type for connection operations.
///
/// These errors are returned by [`PeerConnection`] methods when operations fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionError {
    /// Stream closed gracefully by peer
    StreamClosed,
    /// Connection lost unexpectedly
    ConnectionLost(String),
    /// Send operation failed
    SendFailed(String),
    /// Receive operation failed
    ReceiveFailed(String),
    /// Message framing error
    FramingError(String),
    /// Connection initialization failed
    InitializationFailed(String),
    /// Connection is in invalid state for operation
    InvalidState(ConnectionState),
}

impl std::fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StreamClosed => write!(f, "Stream closed gracefully by peer"),
            Self::ConnectionLost(msg) => write!(f, "Connection lost: {}", msg),
            Self::SendFailed(msg) => write!(f, "Send failed: {}", msg),
            Self::ReceiveFailed(msg) => write!(f, "Receive failed: {}", msg),
            Self::FramingError(msg) => write!(f, "Framing error: {}", msg),
            Self::InitializationFailed(msg) => write!(f, "Initialization failed: {}", msg),
            Self::InvalidState(state) => write!(f, "Invalid connection state: {:?}", state),
        }
    }
}

impl std::error::Error for ConnectionError {}

// For backward compatibility with String errors
impl From<ConnectionError> for String {
    fn from(err: ConnectionError) -> String {
        err.to_string()
    }
}

// ============================================================================
// PEER CONNECTION TRAIT
// ============================================================================

/// Represents a connection to a peer
///
/// IMPORTANT: Uses interior mutability (Arc<Mutex<...>>) internally,
/// so it can be safely shared via Arc between multiple tasks.
pub trait PeerConnection: Send + Sync {
    /// Sends data to the peer
    fn send<'a>(
        &'a self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    /// Receives data from the peer
    fn receive<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>>;

    /// Returns the address of the remote peer
    fn remote_address(&self) -> SocketAddr;

    /// Closes the connection gracefully
    fn close<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    /// Returns the current connection state
    fn state<'a>(&'a self) -> Pin<Box<dyn Future<Output = ConnectionState> + Send + 'a>>;

    /// Checks if the connection is still alive
    fn is_connected<'a>(&'a self) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

    /// Returns how the remote peer identified itself in the handshake
    fn get_connection_role(&self) -> ClientType;

    /// Returns the exact DER-encoded SubjectPublicKeyInfo authenticated by the
    /// TLS handshake. Non-TLS test transports return `None` by default.
    fn authenticated_peer_public_key(&self) -> Option<NodePublicKey> {
        None
    }

    /// Returns the party ID of the remote peer, if known.
    fn remote_party_id(&self) -> Option<PartyId>;

    /// Sets the party ID for this connection.
    /// Called by the network manager once all peers are connected.
    fn set_remote_party_id(&self, party_id: PartyId);
}

impl Debug for dyn PeerConnection {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PeerConnection {{ remote_address: {} }}",
            self.remote_address()
        )
    }
}

type SharedPeerConnectionFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Arc<dyn PeerConnection>, String>> + Send + 'a>>;

// ============================================================================
// NETWORK MANAGER TRAIT
// ============================================================================

pub trait NetworkManager: Send + Sync {
    fn connect<'a>(&'a mut self, address: SocketAddr) -> SharedPeerConnectionFuture<'a>;

    fn accept<'a>(&'a mut self) -> SharedPeerConnectionFuture<'a>;

    fn listen<'a>(
        &'a mut self,
        bind_address: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}

// ============================================================================
// MESSAGE FRAMING HELPERS
// ============================================================================

/// Maximum declared length of a single framed message.
///
/// This is a sanity bound on the 4-byte length prefix, NOT the primary DoS
/// control: `recv_framed_message` reads the payload in `RECV_CHUNK_SIZE`
/// increments and seeds the buffer with only `len.min(RECV_CHUNK_SIZE)` of
/// capacity, so a spoofed header cannot trigger a large up-front allocation —
/// memory grows only as real bytes arrive. The earlier 10 MB limit existed to
/// cap pre-allocation, which the chunked read has already eliminated.
///
/// 1 GiB is sized to clear any realistic framed payload — a fully-unrolled MPC
/// circuit (e.g. AES-128 at -O3 with raised budgets) is ~40 MB — while still
/// bounding the residual abuse vector of a peer that actually streams that much
/// data. Well under `u32::MAX`, so the length prefix never truncates.
const MAX_MESSAGE_SIZE: usize = 1 << 30; // 1 GiB

/// Initial chunk size for incremental payload reads (64 KiB).
/// Memory is only committed as data actually arrives from the network.
const RECV_CHUNK_SIZE: usize = 64 * 1024;

/// Sends a length-prefixed message with connection state checking
async fn send_framed_message(
    send: &mut quinn::SendStream,
    data: &[u8],
) -> Result<(), ConnectionError> {
    if data.len() > MAX_MESSAGE_SIZE {
        return Err(ConnectionError::FramingError(format!(
            "Message size {} exceeds maximum {}",
            data.len(),
            MAX_MESSAGE_SIZE
        )));
    }

    // Write 4-byte length prefix (big-endian)
    let len = data.len() as u32;
    send.write_all(&len.to_be_bytes()).await.map_err(|e| {
        // Check if this is a connection error
        if e.to_string().contains("closed") || e.to_string().contains("reset") {
            ConnectionError::ConnectionLost(format!("Connection lost while writing length: {}", e))
        } else {
            ConnectionError::SendFailed(format!("Failed to write length: {}", e))
        }
    })?;

    // Write message payload
    send.write_all(data).await.map_err(|e| {
        if e.to_string().contains("closed") || e.to_string().contains("reset") {
            ConnectionError::ConnectionLost(format!("Connection lost while writing payload: {}", e))
        } else {
            ConnectionError::SendFailed(format!("Failed to write payload: {}", e))
        }
    })?;

    Ok(())
}

/// Receives a length-prefixed message with better EOF handling
async fn recv_framed_message(recv: &mut quinn::RecvStream) -> Result<Vec<u8>, ConnectionError> {
    // Read 4-byte length prefix
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf).await.map_err(|e| match e {
        quinn::ReadExactError::FinishedEarly(_) => ConnectionError::StreamClosed,
        quinn::ReadExactError::ReadError(re) => {
            // Check if this is a connection lost scenario
            let err_str = re.to_string();
            if err_str.contains("closed")
                || err_str.contains("reset")
                || err_str.contains("connection lost")
            {
                ConnectionError::ConnectionLost(format!(
                    "Connection lost while reading length: {}",
                    re
                ))
            } else {
                ConnectionError::ReceiveFailed(format!("Failed to read length: {}", re))
            }
        }
    })?;

    let len = u32::from_be_bytes(len_buf) as usize;

    // Validate message size
    if len > MAX_MESSAGE_SIZE {
        return Err(ConnectionError::FramingError(format!(
            "Message size {} exceeds maximum {}",
            len, MAX_MESSAGE_SIZE
        )));
    }

    // Read message payload in chunks so that memory is only committed as data
    // actually arrives, preventing a 4-byte header from triggering a multi-MB
    // allocation that pins memory until the idle timeout.
    let mut msg = Vec::with_capacity(len.min(RECV_CHUNK_SIZE));
    let mut remaining = len;
    let mut chunk_buf = vec![0u8; RECV_CHUNK_SIZE];

    while remaining > 0 {
        let to_read = remaining.min(chunk_buf.len());
        recv.read_exact(&mut chunk_buf[..to_read])
            .await
            .map_err(|e| match e {
                quinn::ReadExactError::FinishedEarly(_) => ConnectionError::StreamClosed,
                quinn::ReadExactError::ReadError(re) => {
                    let err_str = re.to_string();
                    if err_str.contains("closed")
                        || err_str.contains("reset")
                        || err_str.contains("connection lost")
                    {
                        ConnectionError::ConnectionLost(format!(
                            "Connection lost while reading payload: {}",
                            re
                        ))
                    } else {
                        ConnectionError::ReceiveFailed(format!("Failed to read payload: {}", re))
                    }
                }
            })?;
        msg.extend_from_slice(&chunk_buf[..to_read]);
        remaining -= to_read;
    }

    Ok(msg)
}

// ============================================================================
// QUIC PEER CONNECTION
// ============================================================================

/// A QUIC-based peer connection with persistent bidirectional streams.
///
/// This type implements [`PeerConnection`] using QUIC as the underlying transport.
/// It uses interior mutability (`Arc<Mutex<>>`) for safe sharing across async tasks.
///
/// # Drop Behavior
///
/// Dropping a `QuicPeerConnection` will close the underlying QUIC connection
/// immediately without waiting for graceful shutdown. For graceful closure,
/// call [`close()`](PeerConnection::close) and await it before dropping.
#[derive(Clone)]
pub struct QuicPeerConnection {
    connection: Connection,
    remote_addr: SocketAddr,
    /// Persistent send stream - uses interior mutability for sharing
    send_stream: Arc<Mutex<quinn::SendStream>>,
    /// Persistent receive stream - uses interior mutability for sharing
    recv_stream: Arc<Mutex<quinn::RecvStream>>,
    /// Connection state
    state: Arc<Mutex<ConnectionState>>,
    connection_role: ClientType,
    /// Peer's public key extracted from TLS certificate
    peer_public_key: Option<NodePublicKey>,
    /// Remote peer's party ID (set by manager after connection)
    remote_party_id: Arc<std::sync::Mutex<Option<PartyId>>>,
}

impl std::fmt::Debug for QuicPeerConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicPeerConnection")
            .field("remote_addr", &self.remote_addr)
            .field("connection_role", &self.connection_role)
            .field("peer_public_key", &self.peer_public_key.is_some())
            .field("remote_party_id", &self.remote_party_id.lock().ok())
            .finish_non_exhaustive()
    }
}

impl QuicPeerConnection {
    /// Creates a new connection with an already-opened bidirectional stream
    pub fn new(
        connection: Connection,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        connection_role: ClientType,
        peer_public_key: Option<NodePublicKey>,
    ) -> Self {
        let remote_addr = connection.remote_address();
        Self {
            connection,
            remote_addr,
            send_stream: Arc::new(Mutex::new(send)),
            recv_stream: Arc::new(Mutex::new(recv)),
            state: Arc::new(Mutex::new(ConnectionState::Connected)),
            connection_role,
            peer_public_key,
            remote_party_id: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Creates a new connection and immediately opens a bidirectional stream
    pub async fn new_with_connection(
        connection: Connection,
        connection_role: ClientType,
        peer_public_key: Option<NodePublicKey>,
    ) -> Result<Self, ConnectionError> {
        let remote_addr = connection.remote_address();
        let (send, recv) = connection.open_bi().await.map_err(|e| {
            ConnectionError::InitializationFailed(format!("Failed to open stream: {}", e))
        })?;

        Ok(Self {
            connection,
            remote_addr,
            send_stream: Arc::new(Mutex::new(send)),
            recv_stream: Arc::new(Mutex::new(recv)),
            state: Arc::new(Mutex::new(ConnectionState::Connected)),
            connection_role,
            peer_public_key,
            remote_party_id: Arc::new(std::sync::Mutex::new(None)),
        })
    }

    /// Returns the peer's public key if available
    pub fn get_peer_public_key(&self) -> Option<&NodePublicKey> {
        self.peer_public_key.as_ref()
    }

    /// Sets the remote party ID (called by manager once all peers are connected)
    pub fn set_remote_party_id(&self, party_id: PartyId) {
        if let Ok(mut id) = self.remote_party_id.lock() {
            *id = Some(party_id);
        }
    }

    /// Gets the remote party ID if set
    pub fn get_remote_party_id(&self) -> Option<PartyId> {
        self.remote_party_id.lock().ok().and_then(|id| *id)
    }

    /// Updates connection state
    async fn update_state(&self, new_state: ConnectionState) {
        let mut state = self.state.lock().await;
        *state = new_state;
    }

    /// Checks the underlying QUIC connection health
    async fn check_connection_health(&self) -> bool {
        // Check if the connection is closed
        if let Some(_err) = self.connection.close_reason() {
            return false;
        }
        true
    }
}

impl PeerConnection for QuicPeerConnection {
    fn send<'a>(
        &'a self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            // Check state before sending
            {
                let state = self.state.lock().await;
                match *state {
                    ConnectionState::Closed | ConnectionState::Disconnected => {
                        return Err(format!("Cannot send: connection is {:?}", *state));
                    }
                    ConnectionState::Closing => {
                        return Err("Cannot send: connection is closing".to_string());
                    }
                    _ => {}
                }
            }

            let mut send_guard = self.send_stream.lock().await;
            match send_framed_message(&mut send_guard, data).await {
                Ok(()) => Ok(()),
                Err(ConnectionError::ConnectionLost(msg)) => {
                    self.update_state(ConnectionState::Disconnected).await;
                    Err(format!("Connection lost: {}", msg))
                }
                Err(ConnectionError::StreamClosed) => {
                    self.update_state(ConnectionState::Closed).await;
                    Err("Stream closed by peer".to_string())
                }
                Err(e) => Err(e.to_string()),
            }
        })
    }

    fn receive<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>> {
        Box::pin(async move {
            // Check state before receiving
            {
                let state = self.state.lock().await;
                match *state {
                    ConnectionState::Closed | ConnectionState::Disconnected => {
                        return Err(format!("Cannot receive: connection is {:?}", *state));
                    }
                    _ => {}
                }
            }

            let mut recv_guard = self.recv_stream.lock().await;
            match recv_framed_message(&mut recv_guard).await {
                Ok(data) => Ok(data),
                Err(ConnectionError::ConnectionLost(msg)) => {
                    self.update_state(ConnectionState::Disconnected).await;
                    Err(format!("Connection lost: {}", msg))
                }
                Err(ConnectionError::StreamClosed) => {
                    self.update_state(ConnectionState::Closed).await;
                    Err("Stream closed by peer".to_string())
                }
                Err(e) => Err(e.to_string()),
            }
        })
    }

    fn remote_address(&self) -> SocketAddr {
        self.remote_addr
    }

    fn close<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.update_state(ConnectionState::Closing).await;
            self.connection
                .close(0u32.into(), b"Connection closed gracefully");
            self.update_state(ConnectionState::Closed).await;
            Ok(())
        })
    }

    fn state<'a>(&'a self) -> Pin<Box<dyn Future<Output = ConnectionState> + Send + 'a>> {
        Box::pin(async move {
            let state = self.state.lock().await;
            *state
        })
    }

    fn is_connected<'a>(&'a self) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            let state = self.state.lock().await;
            match *state {
                ConnectionState::Connected => self.check_connection_health().await,
                _ => false,
            }
        })
    }

    fn get_connection_role(&self) -> ClientType {
        self.connection_role
    }

    fn authenticated_peer_public_key(&self) -> Option<NodePublicKey> {
        self.peer_public_key.clone()
    }

    fn remote_party_id(&self) -> Option<PartyId> {
        self.get_remote_party_id()
    }

    fn set_remote_party_id(&self, party_id: PartyId) {
        if let Ok(mut id) = self.remote_party_id.lock() {
            *id = Some(party_id);
        }
    }
}

// ============================================================================
// LOOPBACK PEER CONNECTION (for self-delivery)
// ============================================================================

/// A loopback peer connection for self-delivery.
///
/// This type implements [`PeerConnection`] using in-memory channels,
/// allowing a node to send messages to itself without network I/O.
/// Used for MPC protocols where a party may need to process its own messages.
pub struct LoopbackPeerConnection {
    remote_addr: SocketAddr,
    tx: mpsc::Sender<Vec<u8>>,
    rx: Arc<Mutex<mpsc::Receiver<Vec<u8>>>>,
    state: Arc<Mutex<ConnectionState>>,
    connection_role: ClientType,
    remote_party_id: Arc<std::sync::Mutex<Option<PartyId>>>,
}

impl std::fmt::Debug for LoopbackPeerConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopbackPeerConnection")
            .field("remote_addr", &self.remote_addr)
            .field("connection_role", &self.connection_role)
            .field("remote_party_id", &self.remote_party_id.lock().ok())
            .finish_non_exhaustive()
    }
}

impl LoopbackPeerConnection {
    pub fn new(remote_addr: SocketAddr, party_id: Option<PartyId>) -> Self {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(1024);
        Self {
            remote_addr,
            tx,
            rx: Arc::new(Mutex::new(rx)),
            state: Arc::new(Mutex::new(ConnectionState::Connected)),
            connection_role: ClientType::Server,
            remote_party_id: Arc::new(std::sync::Mutex::new(party_id)),
        }
    }

    /// Helper to create a framed message (for consistency with QUIC)
    fn frame_message(data: &[u8]) -> Vec<u8> {
        let len = data.len() as u32;
        let mut framed = Vec::with_capacity(4 + data.len());
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(data);
        framed
    }

    /// Helper to unframe a message (for consistency with QUIC)
    fn unframe_message(framed: Vec<u8>) -> Result<Vec<u8>, ConnectionError> {
        if framed.len() < 4 {
            return Err(ConnectionError::FramingError(
                "Message too short".to_string(),
            ));
        }

        let len_bytes: [u8; 4] = framed[0..4].try_into().unwrap();
        let len = u32::from_be_bytes(len_bytes) as usize;

        if framed.len() != 4 + len {
            return Err(ConnectionError::FramingError(format!(
                "Length mismatch: expected {}, got {}",
                len,
                framed.len() - 4
            )));
        }

        Ok(framed[4..].to_vec())
    }

    /// Updates connection state
    async fn update_state(&self, new_state: ConnectionState) {
        let mut state = self.state.lock().await;
        *state = new_state;
    }
}

impl PeerConnection for LoopbackPeerConnection {
    fn send<'a>(
        &'a self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            // Check state
            {
                let state = self.state.lock().await;
                if *state != ConnectionState::Connected {
                    return Err(format!("Cannot send: loopback connection is {:?}", *state));
                }
            }

            let framed = Self::frame_message(data);
            self.tx.send(framed).await.map_err(|e| {
                // Channel closed - update state
                tokio::spawn({
                    let state = self.state.clone();
                    async move {
                        let mut s = state.lock().await;
                        *s = ConnectionState::Closed;
                    }
                });
                format!("Loopback send failed: {}", e)
            })
        })
    }

    fn receive<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>> {
        Box::pin(async move {
            // Check state
            {
                let state = self.state.lock().await;
                if *state == ConnectionState::Closed || *state == ConnectionState::Disconnected {
                    return Err(format!(
                        "Cannot receive: loopback connection is {:?}",
                        *state
                    ));
                }
            }

            let mut rx = self.rx.lock().await;
            match rx.recv().await {
                Some(framed) => Self::unframe_message(framed).map_err(|e| e.to_string()),
                None => {
                    self.update_state(ConnectionState::Closed).await;
                    Err("Loopback connection closed".to_string())
                }
            }
        })
    }

    fn remote_address(&self) -> SocketAddr {
        self.remote_addr
    }

    fn close<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.update_state(ConnectionState::Closing).await;
            // For loopback, we just update state - channel will close when dropped
            self.update_state(ConnectionState::Closed).await;
            Ok(())
        })
    }

    fn state<'a>(&'a self) -> Pin<Box<dyn Future<Output = ConnectionState> + Send + 'a>> {
        Box::pin(async move {
            let state = self.state.lock().await;
            *state
        })
    }

    fn is_connected<'a>(&'a self) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            let state = self.state.lock().await;
            *state == ConnectionState::Connected
        })
    }

    fn get_connection_role(&self) -> ClientType {
        self.connection_role
    }

    fn remote_party_id(&self) -> Option<PartyId> {
        self.remote_party_id.lock().ok().and_then(|id| *id)
    }

    fn set_remote_party_id(&self, party_id: PartyId) {
        if let Ok(mut id) = self.remote_party_id.lock() {
            *id = Some(party_id);
        }
    }
}

// ============================================================================
// STREAM SYNCHRONIZATION
// ============================================================================

/// Sync byte sent by the initiator to establish the bidirectional stream
const STREAM_SYNC_BYTE: u8 = 0xFF;

/// Sends a sync byte to establish the stream (called by connection initiator)
async fn send_stream_sync(send: &mut quinn::SendStream) -> Result<(), ConnectionError> {
    send.write_all(&[STREAM_SYNC_BYTE])
        .await
        .map_err(|e| ConnectionError::SendFailed(format!("Failed to send sync: {}", e)))
}

/// Receives the sync byte to acknowledge stream establishment (called by connection acceptor)
async fn recv_stream_sync(recv: &mut quinn::RecvStream) -> Result<(), ConnectionError> {
    let mut buf = [0u8; 1];
    recv.read_exact(&mut buf).await.map_err(|e| match e {
        quinn::ReadExactError::FinishedEarly(_) => ConnectionError::StreamClosed,
        quinn::ReadExactError::ReadError(re) => {
            ConnectionError::ReceiveFailed(format!("Failed to receive sync: {}", re))
        }
    })?;

    if buf[0] != STREAM_SYNC_BYTE {
        return Err(ConnectionError::FramingError(format!(
            "Invalid sync byte: expected {:#x}, got {:#x}",
            STREAM_SYNC_BYTE, buf[0]
        )));
    }

    Ok(())
}

// ============================================================================
// ALPN HELPERS
// ============================================================================

/// Extracts the negotiated ALPN protocol from a QUIC connection and returns the ClientType
fn extract_alpn_role(connection: &Connection) -> Result<ClientType, String> {
    let handshake_data = connection
        .handshake_data()
        .ok_or_else(|| "No handshake data available".to_string())?;

    let handshake = handshake_data
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .map_err(|_| "Failed to downcast handshake data to rustls type".to_string())?;

    match handshake.protocol.as_deref() {
        Some(proto) if proto == ALPN_CLIENT_PROTOCOL => {
            trace!("ALPN negotiated: client-protocol");
            Ok(ClientType::Client)
        }
        Some(proto) if proto == ALPN_SERVER_PROTOCOL => {
            trace!("ALPN negotiated: server-protocol");
            Ok(ClientType::Server)
        }
        Some(proto) => {
            let proto_str = String::from_utf8_lossy(proto);
            warn!("Unknown ALPN protocol: {}", proto_str);
            Err(format!("Unknown ALPN protocol: {}", proto_str))
        }
        None => {
            warn!("No ALPN protocol negotiated");
            Err("No ALPN protocol negotiated".to_string())
        }
    }
}

// ============================================================================
// QUIC NODE
// ============================================================================

/// A network node identified by UUID and socket address.
///
/// `QuicNode` represents a participant in the MPC network. Each node has a
/// unique UUID and a network address where it can be reached.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct QuicNode {
    uuid: Uuid,
    address: SocketAddr,
}

impl QuicNode {
    pub fn new_with_random_id(address: SocketAddr) -> Self {
        Self {
            uuid: Uuid::new_v4(),
            address,
        }
    }

    pub fn new(uuid: Uuid, address: SocketAddr) -> Self {
        Self { uuid, address }
    }

    pub fn from_party_id(id: PartyId, address: SocketAddr) -> Self {
        let uuid = Uuid::from_u128(id as u128);
        Self { uuid, address }
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn uuid(&self) -> Uuid {
        self.uuid
    }
}

impl Node for QuicNode {
    fn id(&self) -> PartyId {
        self.uuid.as_u128() as PartyId
    }

    fn scalar_id<F: Field>(&self) -> F {
        F::from(self.uuid.as_u128())
    }
}

// ============================================================================
// NETWORK CONFIG AND MESSAGE
// ============================================================================

/// Controls whether QUIC peer certificates are authenticated.
///
/// QUIC transport encryption is always enabled. The insecure mode exists only
/// for local development and tests where peer keys cannot be provisioned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PeerAuthenticationMode {
    /// Require certificates to be authorized for their negotiated role.
    #[default]
    Required,
    /// Disable peer identity authentication. Never use this in production.
    DangerouslyDisabledForDevelopment,
}

impl PeerAuthenticationMode {
    fn is_required(self) -> bool {
        matches!(self, Self::Required)
    }
}

/// Configuration for the QUIC network manager.
///
/// Controls connection timeouts, peer authentication, and NAT traversal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuicNetworkConfig {
    /// Connection timeout in milliseconds
    pub timeout_ms: u64,
    /// QUIC idle timeout in milliseconds. Connections with no activity for this
    /// duration will be closed. Set higher for MPC use cases with long pauses
    /// between computations. Default: 300,000ms (5 minutes).
    pub idle_timeout_ms: u64,
    /// Maximum connection retry attempts
    pub max_retries: u32,
    /// Controls peer certificate authentication. QUIC encryption remains
    /// enabled in every mode.
    pub peer_authentication: PeerAuthenticationMode,

    // NAT Traversal Configuration
    /// Enable NAT traversal features
    pub enable_nat_traversal: bool,
    /// STUN servers for reflexive address discovery
    pub stun_servers: Vec<SocketAddr>,
    /// Enable hole punching for peer-to-peer connections
    pub enable_hole_punching: bool,
    /// Timeout for hole punching attempts (milliseconds)
    pub hole_punch_timeout_ms: u64,
    /// ICE agent configuration
    pub ice_config: crate::transports::ice_agent::IceAgentConfig,

    // Consensus Configuration
    /// Expected number of parties (nodes). None = don't gate on party count.
    pub expected_parties: Option<usize>,
    /// Expected number of clients. None = don't gate on client count.
    pub expected_clients: Option<usize>,
    /// Timeout for consensus protocol (ms). Default: 60_000.
    pub consensus_timeout_ms: u64,
}

impl Default for QuicNetworkConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 30000,
            idle_timeout_ms: 300_000,
            max_retries: 3,
            peer_authentication: PeerAuthenticationMode::Required,
            enable_nat_traversal: false,
            // Default to empty - STUN servers require DNS resolution which isn't supported
            // by SocketAddr. Users should configure STUN servers with resolved IP addresses.
            stun_servers: vec![],
            enable_hole_punching: true,
            hole_punch_timeout_ms: 10000,
            ice_config: crate::transports::ice_agent::IceAgentConfig::default(),
            expected_parties: None,
            expected_clients: None,
            consensus_timeout_ms: 60_000,
        }
    }
}

/// Configuration validation errors for [`QuicNetworkConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicConfigError {
    /// Timeout must be positive
    InvalidTimeout,
    /// Idle timeout must be positive
    InvalidIdleTimeout,
    /// ICE configuration is invalid
    InvalidIceConfig(crate::transports::ice_agent::ConfigError),
}

impl std::fmt::Display for QuicConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTimeout => write!(f, "Timeout must be positive"),
            Self::InvalidIdleTimeout => write!(f, "Idle timeout must be positive"),
            Self::InvalidIceConfig(err) => write!(f, "Invalid ICE configuration: {}", err),
        }
    }
}

impl std::error::Error for QuicConfigError {}

impl From<crate::transports::ice_agent::ConfigError> for QuicConfigError {
    fn from(err: crate::transports::ice_agent::ConfigError) -> Self {
        QuicConfigError::InvalidIceConfig(err)
    }
}

impl QuicNetworkConfig {
    /// Validates the configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `timeout_ms` is zero
    /// - The embedded `ice_config` fails validation
    ///
    /// # Note
    ///
    /// If `enable_nat_traversal` is true but `stun_servers` is empty, the configuration
    /// is still valid, but NAT traversal will not discover reflexive addresses.
    pub fn validate(&self) -> Result<(), QuicConfigError> {
        if self.timeout_ms == 0 {
            return Err(QuicConfigError::InvalidTimeout);
        }
        if self.idle_timeout_ms == 0 {
            return Err(QuicConfigError::InvalidIdleTimeout);
        }
        self.ice_config.validate()?;
        Ok(())
    }

    /// Creates a config with NAT traversal enabled
    pub fn with_nat_traversal() -> Self {
        Self {
            enable_nat_traversal: true,
            ..Default::default()
        }
    }

    /// Sets custom STUN servers
    pub fn stun_servers(mut self, servers: Vec<SocketAddr>) -> Self {
        self.stun_servers = servers;
        self
    }

    /// Enables or disables NAT traversal
    pub fn nat_traversal(mut self, enabled: bool) -> Self {
        self.enable_nat_traversal = enabled;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuicMessage {
    sender_id: PartyId,
    content: Vec<u8>,
}

impl QuicMessage {
    pub fn new(sender_id: PartyId, content: Vec<u8>) -> Self {
        Self { sender_id, content }
    }

    pub fn content(&self) -> &[u8] {
        &self.content
    }
}

impl Message for QuicMessage {
    fn sender_id(&self) -> PartyId {
        self.sender_id
    }

    fn bytes(&self) -> &[u8] {
        &self.content
    }
}

// ============================================================================
// QUIC NETWORK MANAGER (Actor-Compatible)
// ============================================================================

type OutboundMessage = (Arc<dyn PeerConnection>, Vec<u8>);
type OutboundSender = mpsc::Sender<OutboundMessage>;
type OutboundQueues = Arc<DashMap<PartyId, OutboundSender>>;

/// Callback invoked after an outbound MPC message has been queued.
///
/// The second argument is the number of recipients. Keeping the callback on
/// the manager lets callers collect protocol statistics without adding work to
/// the transport's write path.
pub type SendHook = Arc<dyn Fn(&[u8], usize) + Send + Sync + 'static>;

/// Maximum number of messages retained for a peer whose QUIC stream is not
/// writable. Producers use `try_send`, so saturation sheds the new message
/// instead of blocking a receive loop or growing memory without bound.
const OUTBOUND_QUEUE_CAPACITY: usize = 1024;

/// QUIC-based network manager for MPC peer-to-peer communication.
///
/// `QuicNetworkManager` is the primary entry point for establishing and managing
/// network connections in stoffelnet. It implements both [`NetworkManager`] and
/// [`Network`] traits, providing both low-level connection management and
/// high-level MPC-oriented messaging.
///
/// # Features
///
/// - Manages both peer-to-peer (server) and client connections
/// - Supports NAT traversal via ICE/STUN when configured
/// - Automatically generates and manages TLS certificates
/// - Thread-safe with `Arc<DashMap<>>` for concurrent access
///
/// # Example
///
/// ```no_run
/// use stoffelnet::transports::quic::{QuicNetworkManager, QuicNetworkConfig};
///
/// // Create with default configuration
/// let manager = QuicNetworkManager::new();
///
/// // Or with custom configuration
/// let config = QuicNetworkConfig {
///     timeout_ms: 5000,
///     max_retries: 5,
///     ..Default::default()
/// };
/// let manager = QuicNetworkManager::with_config(config);
/// ```
struct ExecutionScannerReceiveOwnerLeaseInner {
    claimed: Arc<AtomicBool>,
}

impl Drop for ExecutionScannerReceiveOwnerLeaseInner {
    fn drop(&mut self) {
        self.claimed.store(false, Ordering::Release);
    }
}

/// Exclusive ownership token shared by one execution scanner and its receive
/// loops. A new scanner can claim the manager after the final clone is dropped.
#[derive(Clone)]
#[must_use = "dropping the final token releases execution-scanner ownership"]
pub struct ExecutionScannerReceiveOwnerLease {
    _inner: Arc<ExecutionScannerReceiveOwnerLeaseInner>,
}

#[derive(Clone)]
pub struct QuicNetworkManager {
    endpoint: Option<Endpoint>,
    nodes: Vec<QuicNode>,
    node_id: PartyId,
    network_config: QuicNetworkConfig,
    /// Server-role connections (peer-to-peer MPC party connections)
    server_connections: Arc<DashMap<PartyId, Arc<dyn PeerConnection>>>,
    /// Client-role connections (external clients connected to this server)
    client_connections: Arc<DashMap<ClientId, Vec<Arc<dyn PeerConnection>>>>,
    /// Replaced `Mutex<HashSet>` with DashSet for client IDs
    client_ids: Arc<DashSet<ClientId>>,
    /// Persistent certificate for this node (generated once)
    /// Stored as DER-encoded certificate and private key
    local_cert_der: Option<Vec<u8>>,
    local_key_der: Option<Vec<u8>>,
    /// This node's public key (derived from local_certificate)
    local_public_key: Option<NodePublicKey>,
    /// Connected peers' public keys (for sender_id computation)
    peer_public_keys: Arc<DashMap<PartyId, NodePublicKey>>,
    /// Certificate public keys authorized for the privileged MPC server role.
    allowed_server_public_keys: Arc<DashSet<NodePublicKey>>,
    /// Certificate public keys authorized for the external client role.
    allowed_client_public_keys: Arc<DashSet<NodePublicKey>>,
    /// STUN client for NAT traversal
    stun_client: Option<Arc<StunClient>>,
    /// Cached local ICE candidates
    local_candidates: Arc<Mutex<Option<LocalCandidates>>>,
    /// Pending ICE agents for hole punching
    pending_ice_agents: Arc<DashMap<PartyId, IceAgent>>,
    /// Client public keys (populated during accept when ALPN = client-protocol)
    client_public_keys: Arc<DashMap<ClientId, NodePublicKey>>,
    /// Verified ordering after successful consensus.
    /// Uses std::sync::Mutex (not tokio) so `verified_ordering()` can reliably
    /// lock from a sync context without spurious None on contention.
    verified_ordering: Arc<std::sync::Mutex<Option<VerifiedOrdering>>>,
    /// Watch channel sender for transparent send/broadcast gating
    consensus_gate_tx: Arc<tokio::sync::watch::Sender<ConsensusGate>>,
    /// Watch channel receiver for transparent send/broadcast gating
    consensus_gate_rx: tokio::sync::watch::Receiver<ConsensusGate>,
    /// Flag: has consensus task been spawned already?
    consensus_started: Arc<std::sync::atomic::AtomicBool>,
    /// Broadcast channel: notifies when a new client connects
    client_connected_tx: tokio::sync::broadcast::Sender<ClientId>,
    /// Broadcast channel: notifies when a new peer connects
    peer_connected_tx: tokio::sync::broadcast::Sender<PartyId>,
    /// Per-peer bounded outbound queues. `send`/`broadcast` resolve the target
    /// connection and enqueue `(connection, bytes)` here without ever awaiting the
    /// QUIC write, so a caller driven from a single message-processing loop can
    /// never block the receive path on transport backpressure or retain messages
    /// without bound. One drainer task per peer performs the actual writes in FIFO
    /// order.
    outbound: OutboundQueues,
    send_hook: Arc<std::sync::RwLock<Option<SendHook>>>,
    execution_scanner_receive_owner_claimed: Arc<AtomicBool>,
}

impl std::fmt::Debug for QuicNetworkManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicNetworkManager")
            .field("node_id", &self.node_id)
            .field("endpoint_bound", &self.endpoint.is_some())
            .field("nodes_count", &self.nodes.len())
            .field("server_connections_count", &self.server_connections.len())
            .field("client_connections_count", &self.client_connections.len())
            .field("has_local_cert", &self.local_cert_der.is_some())
            .field(
                "nat_traversal_enabled",
                &self.network_config.enable_nat_traversal,
            )
            .finish_non_exhaustive()
    }
}

impl Default for QuicNetworkManager {
    fn default() -> Self {
        Self::new()
    }
}

impl QuicNetworkManager {
    pub fn new() -> Self {
        let node_id = Uuid::new_v4().as_u128() as PartyId;
        let (consensus_gate_tx, consensus_gate_rx) =
            tokio::sync::watch::channel(ConsensusGate::NotRequired);
        let (client_connected_tx, _) = tokio::sync::broadcast::channel(64);
        let (peer_connected_tx, _) = tokio::sync::broadcast::channel(64);
        Self {
            endpoint: None,
            nodes: Vec::new(),
            node_id,
            network_config: QuicNetworkConfig::default(),
            server_connections: Arc::new(DashMap::new()),
            client_connections: Arc::new(DashMap::new()),
            client_ids: Arc::new(DashSet::new()),
            local_cert_der: None,
            local_key_der: None,
            local_public_key: None,
            peer_public_keys: Arc::new(DashMap::new()),
            allowed_server_public_keys: Arc::new(DashSet::new()),
            allowed_client_public_keys: Arc::new(DashSet::new()),
            stun_client: None,
            local_candidates: Arc::new(Mutex::new(None)),
            pending_ice_agents: Arc::new(DashMap::new()),
            client_public_keys: Arc::new(DashMap::new()),
            verified_ordering: Arc::new(std::sync::Mutex::new(None)),
            consensus_gate_tx: Arc::new(consensus_gate_tx),
            consensus_gate_rx,
            consensus_started: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            client_connected_tx,
            peer_connected_tx,
            outbound: Arc::new(DashMap::new()),
            send_hook: Arc::new(std::sync::RwLock::new(None)),
            execution_scanner_receive_owner_claimed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Installs a callback for successfully queued outbound MPC messages.
    pub fn set_send_hook(&self, hook: SendHook) {
        *self
            .send_hook
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    fn record_outbound_send(&self, message: &[u8], recipients: usize) {
        if recipients == 0 {
            return;
        }

        let hook = self
            .send_hook
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook(message, recipients);
        }
    }

    pub fn with_node_id(node_id: PartyId) -> Self {
        let mut manager = Self::new();
        manager.node_id = node_id;
        manager
    }

    /// Returns the bounded outbound sender for `recipient`, lazily spawning a
    /// dedicated drainer task on first use. The drainer owns the receive half and
    /// performs the actual QUIC writes, so callers never block on transport
    /// backpressure — they enqueue with `try_send` and fail fast when the queue is
    /// full. Per-peer FIFO order is preserved because exactly one task drains each
    /// peer's queue. The connection to write to is carried with each message
    /// (resolved by the caller), so the drainer holds no back-reference to the
    /// manager and creates no reference cycle — when the manager drops, the
    /// senders drop, the receivers close, and the drainers exit.
    fn outbound_sender(&self, recipient: PartyId) -> OutboundSender {
        let node_id = self.node_id;
        self.outbound
            .entry(recipient)
            .or_insert_with(|| {
                let (tx, mut rx) = mpsc::channel::<OutboundMessage>(OUTBOUND_QUEUE_CAPACITY);
                tokio::spawn(async move {
                    while let Some((connection, msg)) = rx.recv().await {
                        if let Err(e) = connection.send(&msg).await {
                            debug!("[outbound {node_id}->{recipient}] send failed: {e}");
                        }
                    }
                    debug!("[outbound {node_id}->{recipient}] drainer stopped");
                });
                tx
            })
            .value()
            .clone()
    }

    /// Install stable local certificate material before listen/connect.
    ///
    /// By default the manager generates an ephemeral self-signed certificate on
    /// first use. MPC runtimes that persist program-side keys should call this
    /// so the authenticated transport identity remains stable across runs.
    pub fn set_local_certificate_der(
        &mut self,
        cert_der: Vec<u8>,
        key_der: Vec<u8>,
    ) -> Result<(), String> {
        if self.endpoint.is_some() {
            return Err(
                "cannot replace local certificate after endpoint initialization".to_string(),
            );
        }
        let public_key = Self::extract_public_key_from_cert(&cert_der)?;
        self.local_cert_der = Some(cert_der);
        self.local_key_der = Some(key_der);
        self.local_public_key = Some(public_key);
        Ok(())
    }

    /// Extract the exact DER-encoded SubjectPublicKeyInfo from a certificate.
    pub fn public_key_from_certificate_der(cert_der: &[u8]) -> Result<NodePublicKey, String> {
        Self::extract_public_key_from_cert(cert_der)
    }

    /// Install the immutable full-certificate roster used to admit MPC peers.
    pub fn install_expected_server_public_keys<I>(&mut self, public_keys: I) -> Result<(), String>
    where
        I: IntoIterator<Item = NodePublicKey>,
    {
        let mut keys = Vec::new();
        let mut compact_ids = std::collections::HashMap::new();
        for key in public_keys {
            let compact_id = key.derive_id();
            if let Some(existing) = compact_ids.insert(compact_id, key.clone()) {
                if existing != key {
                    return Err(format!(
                        "distinct server certificates collide at compact party ID {compact_id}"
                    ));
                }
                continue;
            }
            keys.push(key);
        }
        if keys.is_empty() {
            return Err("server certificate roster cannot be empty".to_string());
        }
        let local = self.local_public_key.as_ref().ok_or_else(|| {
            "local certificate must be installed before the server certificate roster".to_string()
        })?;
        if !keys.contains(local) {
            return Err(
                "local certificate is absent from the server certificate roster".to_string(),
            );
        }
        for peer in self.peer_public_keys.iter() {
            if !keys.contains(peer.value()) {
                return Err(format!(
                    "already connected server peer {} is absent from the certificate roster",
                    peer.key()
                ));
            }
        }
        let current = self
            .allowed_server_public_keys
            .iter()
            .map(|entry| entry.key().clone())
            .collect::<std::collections::HashSet<_>>();
        let requested = keys
            .iter()
            .cloned()
            .collect::<std::collections::HashSet<_>>();
        if !current.is_empty() && current != requested {
            return Err("server certificate roster is already frozen".to_string());
        }
        self.set_allowed_server_certificate_public_keys(keys);
        Ok(())
    }

    /// Creates a network manager with the given configuration.
    ///
    /// # Panics
    ///
    /// In debug builds, panics if the configuration is invalid (e.g., zero timeout,
    /// NAT traversal enabled without STUN servers). Use [`try_with_config`](Self::try_with_config)
    /// for fallible construction.
    pub fn with_config(config: QuicNetworkConfig) -> Self {
        debug_assert!(
            config.validate().is_ok(),
            "Invalid QuicNetworkConfig: {:?}",
            config.validate().unwrap_err()
        );

        Self::create_from_config(config)
    }

    /// Creates a network manager with the given configuration, validating it first.
    ///
    /// # Errors
    ///
    /// Returns an error if the configuration is invalid. See [`QuicNetworkConfig::validate`]
    /// for details on validation rules.
    pub fn try_with_config(config: QuicNetworkConfig) -> Result<Self, QuicConfigError> {
        config.validate()?;
        Ok(Self::create_from_config(config))
    }

    /// Internal constructor used by both `with_config` and `try_with_config`.
    fn create_from_config(config: QuicNetworkConfig) -> Self {
        let stun_client = if config.enable_nat_traversal {
            let stun_servers = config
                .stun_servers
                .iter()
                .map(|addr| crate::transports::stun::StunServerConfig::new(*addr))
                .collect();
            Some(Arc::new(crate::transports::stun::StunClient::new(
                stun_servers,
            )))
        } else {
            None
        };

        // Gate starts as Pending if consensus is required, NotRequired otherwise
        let initial_gate = if config.expected_parties.is_some() || config.expected_clients.is_some()
        {
            ConsensusGate::Pending
        } else {
            ConsensusGate::NotRequired
        };

        let (consensus_gate_tx, consensus_gate_rx) = tokio::sync::watch::channel(initial_gate);
        let (client_connected_tx, _) = tokio::sync::broadcast::channel(64);
        let (peer_connected_tx, _) = tokio::sync::broadcast::channel(64);

        Self {
            endpoint: None,
            nodes: Vec::new(),
            node_id: Uuid::new_v4().as_u128() as PartyId,
            network_config: config,
            server_connections: Arc::new(DashMap::new()),
            client_connections: Arc::new(DashMap::new()),
            client_ids: Arc::new(DashSet::new()),
            local_cert_der: None,
            local_key_der: None,
            local_public_key: None,
            peer_public_keys: Arc::new(DashMap::new()),
            allowed_server_public_keys: Arc::new(DashSet::new()),
            allowed_client_public_keys: Arc::new(DashSet::new()),
            stun_client,
            local_candidates: Arc::new(Mutex::new(None)),
            pending_ice_agents: Arc::new(DashMap::new()),
            client_public_keys: Arc::new(DashMap::new()),
            verified_ordering: Arc::new(std::sync::Mutex::new(None)),
            consensus_gate_tx: Arc::new(consensus_gate_tx),
            consensus_gate_rx,
            consensus_started: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            client_connected_tx,
            peer_connected_tx,
            outbound: Arc::new(DashMap::new()),
            send_hook: Arc::new(std::sync::RwLock::new(None)),
            execution_scanner_receive_owner_claimed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Creates a manager with NAT traversal enabled
    pub fn with_nat_traversal() -> Self {
        Self::with_config(QuicNetworkConfig::with_nat_traversal())
    }

    /// Sets the expected number of parties for consensus gating.
    pub fn set_expected_parties(&mut self, count: usize) {
        self.network_config.expected_parties = Some(count);
        // Only move gate to Pending if consensus hasn't already been attempted.
        // After consensus completes (or fails), the gate must not revert to Pending
        // because consensus_started prevents a second run, leaving sends blocked forever.
        if !self
            .consensus_started
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            let _ = self.consensus_gate_tx.send(ConsensusGate::Pending);
        }
    }

    /// Sets the expected number of clients for consensus gating.
    pub fn set_expected_clients(&mut self, count: usize) {
        self.network_config.expected_clients = Some(count);
        if !self
            .consensus_started
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            let _ = self.consensus_gate_tx.send(ConsensusGate::Pending);
        }
    }

    /// Replaces the MPC server certificate public key allowlist.
    pub fn set_allowed_server_certificate_public_keys(&mut self, keys: Vec<NodePublicKey>) {
        self.allowed_server_public_keys.clear();
        for key in keys {
            self.allowed_server_public_keys.insert(key);
        }
    }

    /// Replaces the external client certificate public key allowlist.
    pub fn set_allowed_client_certificate_public_keys(&mut self, keys: Vec<NodePublicKey>) {
        self.allowed_client_public_keys.clear();
        for key in keys {
            self.allowed_client_public_keys.insert(key);
        }
    }

    /// Adds a DER-encoded SubjectPublicKeyInfo key to the MPC server allowlist.
    pub fn add_allowed_server_certificate_public_key(&mut self, key: NodePublicKey) {
        self.allowed_server_public_keys.insert(key);
    }

    /// Adds a DER-encoded SubjectPublicKeyInfo key to the external client allowlist.
    pub fn add_allowed_client_certificate_public_key(&mut self, key: NodePublicKey) {
        self.allowed_client_public_keys.insert(key);
    }

    /// Clears the MPC server certificate public key allowlist.
    pub fn clear_allowed_server_certificate_public_keys(&mut self) {
        self.allowed_server_public_keys.clear();
    }

    /// Clears the external client certificate public key allowlist.
    pub fn clear_allowed_client_certificate_public_keys(&mut self) {
        self.allowed_client_public_keys.clear();
    }

    /// Returns true when at least one MPC server certificate key is trusted.
    pub fn has_server_certificate_public_key_allowlist(&self) -> bool {
        !self.allowed_server_public_keys.is_empty()
    }

    /// Returns true when at least one external client certificate key is trusted.
    pub fn has_client_certificate_public_key_allowlist(&self) -> bool {
        !self.allowed_client_public_keys.is_empty()
    }

    pub fn add_node(&mut self, node: QuicNode) {
        self.nodes.push(node);
    }

    pub fn add_node_with_party_id(&mut self, id: PartyId, address: SocketAddr) {
        self.nodes.push(QuicNode::from_party_id(id, address));
    }

    /// Ensures loopback connection exists for self-delivery
    pub async fn ensure_loopback_installed(&self) {
        self.server_connections
            .entry(self.node_id)
            .or_insert_with(|| {
                let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
                Arc::new(LoopbackPeerConnection::new(
                    addr,
                    Some(self.local_derived_id()),
                )) as Arc<dyn PeerConnection>
            });
    }

    /// Gets a server connection by party ID
    pub async fn get_connection(&self, party_id: PartyId) -> Option<Arc<dyn PeerConnection>> {
        self.server_connections
            .get(&party_id)
            .map(|entry| Arc::clone(entry.value()))
    }

    /// Claim this manager clone-set for one execution connection scanner.
    pub fn try_acquire_execution_scanner_receive_owner(
        &self,
    ) -> Option<ExecutionScannerReceiveOwnerLease> {
        self.execution_scanner_receive_owner_claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some(ExecutionScannerReceiveOwnerLease {
            _inner: Arc::new(ExecutionScannerReceiveOwnerLeaseInner {
                claimed: Arc::clone(&self.execution_scanner_receive_owner_claimed),
            }),
        })
    }

    /// Gets all server connections (peer-to-peer MPC party connections)
    pub fn get_all_server_connections(&self) -> Vec<(PartyId, Arc<dyn PeerConnection>)> {
        self.server_connections
            .iter()
            .map(|entry| (*entry.key(), Arc::clone(entry.value())))
            .collect()
    }

    /// Gets all client connections (external clients connected to this server)
    pub fn get_all_client_connections(&self) -> Vec<(ClientId, Arc<dyn PeerConnection>)> {
        let sorted = self.get_sorted_client_keys();
        if sorted.is_empty() && self.verified_ordering().is_none() {
            return self
                .client_connections
                .iter()
                .flat_map(|entry| {
                    entry
                        .value()
                        .iter()
                        .map(|connection| (*entry.key(), Arc::clone(connection)))
                        .collect::<Vec<_>>()
                })
                .collect();
        }

        sorted
            .iter()
            .enumerate()
            .filter_map(|(logical_id, key)| {
                let transport_id = key.derive_id();
                self.client_connections.get(&transport_id).map(|entry| {
                    entry
                        .value()
                        .iter()
                        .map(|connection| (logical_id, Arc::clone(connection)))
                        .collect::<Vec<_>>()
                })
            })
            .flatten()
            .collect()
    }

    /// Gets a specific client connection by ID
    pub fn get_client_connection(&self, client_id: ClientId) -> Option<Arc<dyn PeerConnection>> {
        self.resolve_client_transport_id(client_id)
            .and_then(|transport_id| self.client_connections.get(&transport_id))
            .and_then(|entry| entry.value().first().cloned())
    }

    /// Removes dead connections from both server and client connection maps
    pub async fn cleanup_dead_connections(&self) {
        let server_entries: Vec<(PartyId, Arc<dyn PeerConnection>)> = self
            .server_connections
            .iter()
            .map(|entry| (*entry.key(), Arc::clone(entry.value())))
            .collect();

        let mut to_remove = Vec::new();
        for (party_id, conn) in server_entries {
            if !conn.is_connected().await {
                to_remove.push(party_id);
            }
        }

        for party_id in to_remove {
            self.server_connections.remove(&party_id);
        }

        let client_ids: Vec<ClientId> = self.client_connections.iter().map(|e| *e.key()).collect();
        for client_id in client_ids {
            let connections = self
                .client_connections
                .get(&client_id)
                .map(|entry| entry.value().clone())
                .unwrap_or_default();
            let mut dead = Vec::new();
            for connection in connections {
                if !connection.is_connected().await {
                    dead.push(connection);
                }
            }
            if let Some(mut entry) = self.client_connections.get_mut(&client_id) {
                entry
                    .value_mut()
                    .retain(|connection| !dead.iter().any(|old| Arc::ptr_eq(old, connection)));
            }
            if self
                .client_connections
                .remove_if(&client_id, |_, connections| connections.is_empty())
                .is_some()
            {
                self.client_ids.remove(&client_id);
            }
        }
    }

    /// Checks connection health for a specific party
    pub async fn is_party_connected(&self, party_id: PartyId) -> bool {
        if let Some(connection) = self
            .server_connections
            .get(&party_id)
            .map(|entry| Arc::clone(entry.value()))
        {
            connection.is_connected().await
        } else {
            false
        }
    }

    /// Creates insecure client config (for development only)
    /// The role parameter determines which ALPN protocol to advertise:
    /// - ClientType::Client -> ALPN_CLIENT_PROTOCOL
    /// - ClientType::Server -> ALPN_SERVER_PROTOCOL
    ///
    /// If cert_der and key_der are provided, the client will present a certificate
    /// during TLS handshake (mutual TLS).
    #[cfg(test)]
    fn create_insecure_client_config(
        role: ClientType,
        cert_der: Option<&[u8]>,
        key_der: Option<&[u8]>,
        idle_timeout_ms: u64,
    ) -> Result<ClientConfig, String> {
        Self::create_client_config_with_verifier(
            role,
            cert_der,
            key_der,
            idle_timeout_ms,
            Arc::new(ServerCertificateVerifier::unauthenticated()),
        )
    }

    fn create_authenticated_client_config(
        role: ClientType,
        cert_der: Option<&[u8]>,
        key_der: Option<&[u8]>,
        idle_timeout_ms: u64,
        allowed_server_public_keys: Arc<DashSet<NodePublicKey>>,
        authenticate_peer: bool,
        expected_public_key: Option<NodePublicKey>,
    ) -> Result<ClientConfig, String> {
        Self::create_client_config_with_verifier(
            role,
            cert_der,
            key_der,
            idle_timeout_ms,
            Arc::new(ServerCertificateVerifier::new(
                allowed_server_public_keys,
                authenticate_peer,
                expected_public_key,
            )),
        )
    }

    fn create_client_config_with_verifier(
        role: ClientType,
        cert_der: Option<&[u8]>,
        key_der: Option<&[u8]>,
        idle_timeout_ms: u64,
        certificate_verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    ) -> Result<ClientConfig, String> {
        let mut crypto = match (cert_der, key_der) {
            (Some(cert), Some(key)) => {
                // Mutual TLS: client presents certificate
                let cert_chain = vec![CertificateDer::from(cert.to_vec())];
                let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec()));

                rustls::ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::clone(&certificate_verifier))
                    .with_client_auth_cert(cert_chain, private_key)
                    .map_err(|e| format!("Failed to configure client certificate: {}", e))?
            }
            _ => {
                // No client certificate
                rustls::ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(certificate_verifier)
                    .with_no_client_auth()
            }
        };

        // Set ALPN based on role
        crypto.alpn_protocols = match role {
            ClientType::Client => vec![ALPN_CLIENT_PROTOCOL.to_vec()],
            ClientType::Server => vec![ALPN_SERVER_PROTOCOL.to_vec()],
        };

        let mut config = ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
                .map_err(|e| format!("Failed to create QUIC client config: {}", e))?,
        ));

        config.transport_config(Arc::new({
            let mut transport = quinn::TransportConfig::default();
            transport.max_concurrent_uni_streams(0u32.into());
            let keep_alive = Duration::from_millis(idle_timeout_ms / 6).min(Duration::from_secs(5));
            transport.keep_alive_interval(Some(keep_alive));
            transport.max_idle_timeout(Some(IdleTimeout::from(quinn::VarInt::from_u32(
                idle_timeout_ms.min(u32::MAX as u64) as u32,
            ))));
            transport
        }));

        Ok(config)
    }

    /// Creates self-signed server config using provided DER-encoded certificate and key.
    /// Accepts both ALPN_SERVER_PROTOCOL and ALPN_CLIENT_PROTOCOL for incoming connections.
    ///
    /// When peer authentication is required, client certificates are mandatory
    /// and peers without one are rejected at the TLS layer.
    fn create_self_signed_server_config(
        cert_der_bytes: &[u8],
        key_der_bytes: &[u8],
        idle_timeout_ms: u64,
        require_peer_authentication: bool,
    ) -> Result<ServerConfig, String> {
        let cert_der = CertificateDer::from(cert_der_bytes.to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der_bytes.to_vec()));

        let mut server_crypto = rustls::ServerConfig::builder()
            .with_client_cert_verifier(SkipClientVerification::new(require_peer_authentication))
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|e| format!("Failed to create server crypto config: {}", e))?;

        // Accept both ALPN protocols for incoming connections
        server_crypto.alpn_protocols =
            vec![ALPN_SERVER_PROTOCOL.to_vec(), ALPN_CLIENT_PROTOCOL.to_vec()];

        let mut server_config = ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto)
                .map_err(|e| format!("Failed to create QUIC server config: {}", e))?,
        ));

        let transport_config = Arc::get_mut(&mut server_config.transport).unwrap();
        transport_config.max_concurrent_uni_streams(0u32.into());
        let keep_alive = Duration::from_millis(idle_timeout_ms / 6).min(Duration::from_secs(5));
        transport_config.keep_alive_interval(Some(keep_alive));
        transport_config.max_idle_timeout(Some(IdleTimeout::from(quinn::VarInt::from_u32(
            idle_timeout_ms.min(u32::MAX as u64) as u32,
        ))));

        Ok(server_config)
    }

    /// Ensures endpoint is initialized with client config for the specified role.
    /// Also ensures a local certificate exists for mutual TLS.
    async fn ensure_client_endpoint(&mut self, role: ClientType) -> Result<(), String> {
        // Ensure we have a local certificate for mTLS
        self.ensure_local_certificate()?;

        if self.endpoint.is_none() {
            let client_config = Self::create_authenticated_client_config(
                role,
                self.local_cert_der.as_deref(),
                self.local_key_der.as_deref(),
                self.network_config.idle_timeout_ms,
                Arc::clone(&self.allowed_server_public_keys),
                self.network_config.peer_authentication.is_required(),
                None,
            )?;
            let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap())
                .map_err(|e| format!("Failed to create client endpoint: {}", e))?;
            endpoint.set_default_client_config(client_config);
            self.endpoint = Some(endpoint);
        }
        Ok(())
    }

    /// Builds the client configuration for one outbound connection.
    ///
    /// Endpoint defaults are only initialization fallbacks: a manager can both
    /// listen and dial in different roles, so the advertised ALPN must be bound
    /// to the individual connection attempt.
    fn create_outbound_client_config(
        &self,
        role: ClientType,
        expected_public_key: Option<NodePublicKey>,
    ) -> Result<ClientConfig, String> {
        // A roster authenticates membership, but only an exact pin identifies
        // the intended destination. A singleton roster is unambiguous.
        let expected_public_key = if self.network_config.peer_authentication.is_required()
            && expected_public_key.is_none()
        {
            let mut keys = self.allowed_server_public_keys.iter();
            let key = keys
                .next()
                .ok_or("no trusted peer certificate public keys are configured")?
                .key()
                .clone();
            if keys.next().is_some() {
                return Err(
                    "multiple trusted servers: specify the expected certificate public key".into(),
                );
            }
            Some(key)
        } else {
            expected_public_key
        };
        Self::create_authenticated_client_config(
            role,
            self.local_cert_der.as_deref(),
            self.local_key_der.as_deref(),
            self.network_config.idle_timeout_ms,
            Arc::clone(&self.allowed_server_public_keys),
            self.network_config.peer_authentication.is_required(),
            expected_public_key,
        )
    }

    // ============================================================================
    // CERTIFICATE AND PUBLIC KEY MANAGEMENT
    // ============================================================================

    /// Ensures a local certificate is generated and stored as DER bytes.
    fn ensure_local_certificate(&mut self) -> Result<(), String> {
        if self.local_cert_der.is_none() {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
                .map_err(|e| format!("Failed to generate certificate: {}", e))?;

            // Store DER-encoded certificate and key
            let cert_der = cert.cert.der().to_vec();
            let key_der = cert.signing_key.serialize_der();

            // Extract and store public key
            let public_key = Self::extract_public_key_from_cert(&cert_der)?;
            self.local_public_key = Some(public_key);

            self.local_cert_der = Some(cert_der);
            self.local_key_der = Some(key_der);
            trace!("Generated and stored local certificate");
        }
        Ok(())
    }

    /// Extracts the SubjectPublicKeyInfo (SPKI) from a DER-encoded X.509 certificate
    fn extract_public_key_from_cert(cert_der: &[u8]) -> Result<NodePublicKey, String> {
        let (_, cert) = X509Certificate::from_der(cert_der)
            .map_err(|e| format!("Failed to parse X.509 certificate: {:?}", e))?;

        // Get the SubjectPublicKeyInfo in DER format
        let spki = cert.public_key();
        let spki_der = spki.raw.to_vec();

        Ok(NodePublicKey(spki_der))
    }

    /// Extracts the peer's public key from a QUIC connection's TLS certificate chain
    fn extract_peer_public_key(connection: &Connection) -> Result<NodePublicKey, String> {
        let peer_identity = connection
            .peer_identity()
            .ok_or_else(|| "No peer identity available".to_string())?;

        let certs = peer_identity
            .downcast::<Vec<CertificateDer<'static>>>()
            .map_err(|_| "Failed to downcast peer identity to certificate chain".to_string())?;

        if certs.is_empty() {
            return Err("Peer certificate chain is empty".to_string());
        }

        // Extract public key from the first (end-entity) certificate
        Self::extract_public_key_from_cert(&certs[0])
    }

    fn verify_peer_public_key_allowed(
        &self,
        peer_public_key: Option<&NodePublicKey>,
        role: ClientType,
        context: &str,
    ) -> Result<(), String> {
        // The explicitly dangerous development mode is the only escape hatch
        // for dynamic peer discovery. QUIC still encrypts the connection, but
        // the peer certificate is not authenticated in that mode.
        if !self.network_config.peer_authentication.is_required() {
            return Ok(());
        }

        let (allowed_public_keys, role_name) = match role {
            ClientType::Server => (&self.allowed_server_public_keys, "server"),
            ClientType::Client => (&self.allowed_client_public_keys, "client"),
        };

        if allowed_public_keys.is_empty() {
            return Err(format!(
                "{} rejected: no trusted {} certificate public keys are configured",
                context, role_name
            ));
        }

        let peer_public_key = peer_public_key.ok_or_else(|| {
            format!(
                "{} rejected: no peer certificate public key available while allowlist is enabled",
                context
            )
        })?;

        if !allowed_public_keys.contains(peer_public_key) {
            return Err(format!(
                "{} rejected: peer certificate public key is not authorized for the {} role",
                context, role_name
            ));
        }

        Ok(())
    }

    /// Verifies that a server-role peer presented the exact certificate key
    /// requested by the caller after role-specific authorization succeeds.
    ///
    /// Incoming clients have no caller-selected target identity, so they are
    /// authorized by the client-role allowlist rather than a separate exact-key
    /// helper.
    fn verify_expected_server_public_key(
        peer_public_key: Option<&NodePublicKey>,
        expected_public_key: &NodePublicKey,
        context: &str,
    ) -> Result<(), String> {
        let peer_public_key = peer_public_key.ok_or_else(|| {
            format!(
                "{} rejected: no peer certificate public key available for identity binding",
                context
            )
        })?;

        if peer_public_key != expected_public_key {
            return Err(format!(
                "{} rejected: identity mismatch; peer certificate public key does not match the expected key",
                context
            ));
        }

        Ok(())
    }

    fn extract_and_verify_peer_public_key(
        &self,
        connection: &Connection,
        role: ClientType,
        context: &str,
    ) -> Result<Option<NodePublicKey>, String> {
        let peer_public_key = Self::extract_peer_public_key(connection).ok();
        self.verify_peer_public_key_allowed(peer_public_key.as_ref(), role, context)?;
        Ok(peer_public_key)
    }

    /// Requires a specific ALPN role for an outbound connection.
    ///
    /// Missing, unknown, or mismatched ALPN is an authentication failure. In
    /// particular, it must never fall back to the privileged server role.
    fn verify_negotiated_role(
        connection: &Connection,
        expected_role: ClientType,
        context: &str,
    ) -> Result<ClientType, String> {
        let negotiated_role = extract_alpn_role(connection)
            .map_err(|err| format!("{} rejected: {}", context, err))?;

        if negotiated_role != expected_role {
            return Err(format!(
                "{} rejected: expected {:?} ALPN role, negotiated {:?}",
                context, expected_role, negotiated_role
            ));
        }

        Ok(negotiated_role)
    }

    /// Resolves a transport peer ID to exactly one trusted certificate key.
    ///
    /// Transport peer IDs are derived from certificate public keys. Requiring a
    /// unique match also handles the (unlikely) case of a derived-ID collision
    /// without silently choosing the wrong identity.
    fn trusted_public_key_for_peer_id(&self, peer_id: PartyId) -> Result<NodePublicKey, String> {
        let matching_keys: Vec<NodePublicKey> = self
            .allowed_server_public_keys
            .iter()
            .filter(|key| key.derive_id() == peer_id)
            .map(|key| key.clone())
            .collect();

        match matching_keys.as_slice() {
            [key] => Ok(key.clone()),
            [] => Err(format!(
                "No trusted certificate public key is configured for peer {}",
                peer_id
            )),
            _ => Err(format!(
                "Multiple trusted certificate public keys derive to peer ID {}",
                peer_id
            )),
        }
    }

    /// Verifies that the peer certificate-derived identity matches the expected party.
    ///
    /// P2P NAT traversal paths must bind the established QUIC connection to the
    /// expected peer identity from signaling, otherwise a third party can be
    /// misbound into another party's slot.
    fn verify_expected_p2p_identity(
        peer_public_key: Option<&NodePublicKey>,
        expected_party_id: PartyId,
    ) -> Result<(), String> {
        let derived_id = peer_public_key
            .map(|pk| pk.derive_id())
            .ok_or_else(|| "Failed to extract peer public key from TLS certificate".to_string())?;

        if derived_id != expected_party_id {
            return Err(format!(
                "P2P identity mismatch: expected {}, got {}",
                expected_party_id, derived_id
            ));
        }

        Ok(())
    }

    // ============================================================================
    // SENDER_ID COMPUTATION
    // ============================================================================

    /// Returns a sorted list of all public keys (local + peers).
    /// The position in this list corresponds to the sender_id (0..N-1).
    pub fn get_sorted_public_keys(&self) -> Vec<NodePublicKey> {
        let mut all_keys: Vec<NodePublicKey> = Vec::new();

        // Add local public key
        if let Some(ref local_pk) = self.local_public_key {
            all_keys.push(local_pk.clone());
        }

        // Add peer public keys
        for entry in self.peer_public_keys.iter() {
            all_keys.push(entry.value().clone());
        }

        // Sort lexicographically by DER bytes
        all_keys.sort_by(|a, b| a.0.cmp(&b.0));
        all_keys
    }

    /// Gets the public key for a given party_id (0..N-1).
    /// Returns None if party_id is out of range.
    pub fn get_public_key_for_party_id(&self, party_id: PartyId) -> Option<NodePublicKey> {
        let sorted_keys = self.get_sorted_public_keys();
        sorted_keys.get(party_id).cloned()
    }

    /// Gets the party_id (0..N-1) for a given public key.
    /// Returns None if the public key is not known.
    pub fn get_party_id_for_public_key(&self, pk: &NodePublicKey) -> Option<PartyId> {
        let sorted_keys = self.get_sorted_public_keys();
        sorted_keys
            .iter()
            .position(|k| k == pk)
            .map(|pos| pos as PartyId)
    }

    /// Gets the connection for a given party_id (0..N-1).
    /// For MPC protocols, use this instead of direct connection lookup.
    pub fn get_connection_by_party_id(&self, party_id: PartyId) -> Option<Arc<dyn PeerConnection>> {
        let pk = self.get_public_key_for_party_id(party_id)?;

        // Check if this is our own public key (loopback)
        if Some(&pk) == self.local_public_key.as_ref() {
            return self
                .server_connections
                .get(&self.node_id)
                .map(|r| r.value().clone());
        }

        // Find the connection for this peer's public key
        let derived_id = pk.derive_id();
        self.server_connections
            .get(&derived_id)
            .map(|r| r.value().clone())
    }

    /// Computes the local party ID by sorting all public keys (local + peers) lexicographically
    /// and returning this node's position in the sorted list.
    /// Returns None if local_public_key is not set.
    pub fn compute_local_party_id(&self) -> Option<PartyId> {
        let local_pk = self.local_public_key.as_ref()?;
        self.get_party_id_for_public_key(local_pk)
    }

    /// Assigns party IDs to all connections based on the sorted public key list.
    /// Call this once all peers are connected to finalize party IDs.
    /// Returns the number of connections that were assigned party IDs.
    pub fn assign_party_ids(&self) -> usize {
        let sorted_keys = self.get_sorted_public_keys();
        let mut assigned = 0;

        // Assign party IDs to server connections (except loopback)
        for entry in self.server_connections.iter() {
            let derived_id = *entry.key();
            let conn = entry.value();

            // Skip loopback - handle separately
            if derived_id == self.node_id {
                continue;
            }

            // Look up public key by derived_id
            if let Some(pk_entry) = self.peer_public_keys.get(&derived_id) {
                let peer_pk = pk_entry.value();
                if let Some(pos) = sorted_keys.iter().position(|k| k == peer_pk) {
                    conn.set_remote_party_id(pos);
                    assigned += 1;
                }
            }
        }

        // Assign party IDs to client connections
        for entry in self.client_connections.iter() {
            let derived_id = *entry.key();

            // Look up public key by derived_id
            if let Some(pk_entry) = self.peer_public_keys.get(&derived_id) {
                let peer_pk = pk_entry.value();
                if let Some(pos) = sorted_keys.iter().position(|k| k == peer_pk) {
                    for connection in entry.value() {
                        connection.set_remote_party_id(pos);
                        assigned += 1;
                    }
                }
            }
        }

        // Assign party ID to loopback connection
        if let Some(local_pk) = &self.local_public_key {
            if let Some(pos) = sorted_keys.iter().position(|k| k == local_pk) {
                if let Some(loopback) = self.server_connections.get(&self.node_id) {
                    loopback.set_remote_party_id(pos);
                    assigned += 1;
                }
            }
        }

        assigned
    }

    /// Checks if we have public keys from all expected parties.
    pub fn is_fully_connected(&self, expected_count: usize) -> bool {
        self.peer_public_keys.len() >= expected_count.saturating_sub(1)
            && self.local_public_key.is_some()
    }

    /// Returns a reference to this node's public key
    pub fn get_public_key(&self) -> Option<&NodePublicKey> {
        self.local_public_key.as_ref()
    }

    /// Returns this node's DER-encoded SubjectPublicKeyInfo bytes.
    pub fn local_public_key_bytes(&self) -> Option<Vec<u8>> {
        self.local_public_key.as_ref().map(|pk| pk.0.clone())
    }

    /// Returns a connected peer's DER-encoded SubjectPublicKeyInfo bytes.
    pub fn peer_public_key_bytes(&self, peer_id: PartyId) -> Option<Vec<u8>> {
        self.peer_public_keys
            .get(&peer_id)
            .map(|entry| entry.value().0.clone())
    }

    /// Returns a connected client's DER-encoded SubjectPublicKeyInfo bytes.
    pub fn client_public_key_bytes(&self, client_id: ClientId) -> Option<Vec<u8>> {
        self.resolve_client_transport_id(client_id)
            .and_then(|id| self.client_public_keys.get(&id))
            .map(|entry| entry.value().0.clone())
    }

    fn resolve_client_transport_id(&self, client_id: ClientId) -> Option<ClientId> {
        // Once consensus completes, a missing slot stays disconnected.
        // Never reinterpret it as a transport ID or shift another client into it.
        if let Some(ordering) = self.verified_ordering() {
            let key = ordering.client_key(client_id)?;
            let id = key.derive_id();
            return (self.client_public_keys.get(&id)?.value() == key
                && self.client_connections.contains_key(&id))
            .then_some(id);
        }
        let sorted = self.get_sorted_client_keys();
        if let Some(key) = sorted.get(client_id) {
            let derived_id = key.derive_id();
            if self.client_connections.contains_key(&derived_id) {
                return Some(derived_id);
            }
        }

        self.client_connections
            .contains_key(&client_id)
            .then_some(client_id)
    }

    /// Returns a connected client's DER-encoded SubjectPublicKeyInfo bytes by
    /// TLS-derived transport ID without applying logical client-id mapping.
    pub fn client_public_key_bytes_by_transport_id(&self, client_id: ClientId) -> Option<Vec<u8>> {
        self.client_public_keys
            .get(&client_id)
            .map(|entry| entry.value().0.clone())
    }

    /// Returns the node_id (legacy ID, used as fallback)
    pub fn get_node_id(&self) -> PartyId {
        self.node_id
    }

    /// Returns the ID derived from this node's public key.
    /// Falls back to node_id if no certificate has been generated yet.
    pub fn local_derived_id(&self) -> PartyId {
        self.local_public_key
            .as_ref()
            .map(|pk| pk.derive_id())
            .unwrap_or(self.node_id)
    }

    /// Connects as a CLIENT to a server (role identified via ALPN).
    /// The server's ID is derived from its public key.
    /// Returns `Arc<dyn PeerConnection>` for actor model compatibility.
    pub async fn connect_as_client(
        &mut self,
        address: SocketAddr,
    ) -> Result<Arc<dyn PeerConnection>, String> {
        self.connect_as_client_inner(address, None).await
    }

    /// Connect as a client to one specific member of a trusted server roster.
    pub async fn connect_as_client_with_expected_public_key(
        &mut self,
        address: SocketAddr,
        key: &NodePublicKey,
    ) -> Result<Arc<dyn PeerConnection>, String> {
        self.connect_as_client_inner(address, Some(key.clone()))
            .await
    }

    async fn connect_as_client_inner(
        &mut self,
        address: SocketAddr,
        expected: Option<NodePublicKey>,
    ) -> Result<Arc<dyn PeerConnection>, String> {
        self.ensure_client_endpoint(ClientType::Client).await?;
        self.ensure_loopback_installed().await;

        let client_config = self.create_outbound_client_config(ClientType::Client, expected)?;
        let endpoint = self.endpoint.as_ref().unwrap();
        let connection = endpoint
            .connect_with(client_config, address, "localhost")
            .map_err(|e| format!("Failed to initiate connection: {}", e))?
            .await
            .map_err(|e| format!("Failed to establish connection: {}", e))?;

        // Bind the outbound role to the negotiated protocol. This also protects
        // managers whose endpoint was previously initialized for another role.
        let connection_role = match Self::verify_negotiated_role(
            &connection,
            ClientType::Client,
            "client connection",
        ) {
            Ok(role) => role,
            Err(err) => {
                connection.close(0u32.into(), b"ALPN role mismatch");
                return Err(err);
            }
        };

        // Extract and authorize peer's public key from TLS certificate.
        let peer_public_key = match self.extract_and_verify_peer_public_key(
            &connection,
            ClientType::Server,
            "client connection",
        ) {
            Ok(peer_public_key) => peer_public_key,
            Err(err) => {
                connection.close(0u32.into(), b"certificate public key not allowed");
                return Err(err);
            }
        };

        // Open persistent stream and send sync byte to establish it
        let (mut send, recv) = connection
            .open_bi()
            .await
            .map_err(|e| format!("Failed to open stream: {}", e))?;

        send_stream_sync(&mut send)
            .await
            .map_err(|e| format!("Failed to sync stream: {}", e))?;

        // Derive server's ID from its public key
        let server_id = if let Some(ref pk) = peer_public_key {
            pk.derive_id()
        } else {
            warn!(
                "Could not extract server public key from {}, using address-based ID",
                address
            );
            self.fallback_node_lookup(address)
        };

        // Store peer's public key if available
        if let Some(ref pk) = peer_public_key {
            self.peer_public_keys.insert(server_id, pk.clone());
            trace!("Stored public key for server {}", server_id);
        }

        // Ensure node exists
        if !self.nodes.iter().any(|n| n.id() == server_id) {
            self.nodes.push(QuicNode::from_party_id(server_id, address));
        }

        // Create Arc-wrapped connection
        let conn = Arc::new(QuicPeerConnection::new(
            connection.clone(),
            send,
            recv,
            connection_role,
            peer_public_key,
        )) as Arc<dyn PeerConnection>;

        // Store connection with the server's derived ID
        self.server_connections.insert(server_id, Arc::clone(&conn));

        // Log our own derived client ID for debugging
        let client_id = self
            .local_public_key
            .as_ref()
            .map(|pk| pk.derive_id())
            .unwrap_or(self.node_id);
        info!(
            "Client {} connected to server {} at {}",
            client_id, server_id, address
        );

        Ok(conn)
    }

    /// Fallback method to find or create a node ID when handshake fails
    fn fallback_node_lookup(&mut self, address: SocketAddr) -> PartyId {
        self.nodes
            .iter()
            .find(|n| n.address() == address)
            .map(|n| n.id())
            .unwrap_or_else(|| {
                warn!(
                    "Creating random node ID for address {} - this may cause connection issues",
                    address
                );
                let node = QuicNode::new_with_random_id(address);
                let id = node.id();
                self.nodes.push(node);
                id
            })
    }

    /// Connects as a SERVER to another server (role identified via ALPN).
    /// The peer's ID is derived from its public key.
    /// Returns `Arc<dyn PeerConnection>` for actor model compatibility.
    pub async fn connect_as_server(
        &mut self,
        address: SocketAddr,
    ) -> Result<Arc<dyn PeerConnection>, String> {
        self.connect_as_server_inner(address, None).await
    }

    /// Connects as a server-role peer and binds the connection to an exact
    /// certificate public key.
    ///
    /// The expected key must also be present in the certificate public key
    /// allowlist when authenticated TLS mode is enabled.
    pub async fn connect_as_server_with_expected_public_key(
        &mut self,
        address: SocketAddr,
        expected_public_key: &NodePublicKey,
    ) -> Result<Arc<dyn PeerConnection>, String> {
        self.connect_as_server_inner(address, Some(expected_public_key))
            .await
    }

    /// Connects to a transport peer ID and binds the connection to the unique
    /// trusted certificate key from which that ID is derived.
    pub async fn connect_as_server_with_expected_peer_id(
        &mut self,
        address: SocketAddr,
        expected_peer_id: PartyId,
    ) -> Result<Arc<dyn PeerConnection>, String> {
        if !self.network_config.peer_authentication.is_required() {
            return self.connect_as_server(address).await;
        }

        let expected_public_key = self.trusted_public_key_for_peer_id(expected_peer_id)?;
        self.connect_as_server_with_expected_public_key(address, &expected_public_key)
            .await
    }

    async fn connect_as_server_inner(
        &mut self,
        address: SocketAddr,
        expected_public_key: Option<&NodePublicKey>,
    ) -> Result<Arc<dyn PeerConnection>, String> {
        self.ensure_client_endpoint(ClientType::Server).await?;
        self.ensure_loopback_installed().await;

        let client_config =
            self.create_outbound_client_config(ClientType::Server, expected_public_key.cloned())?;
        let endpoint = self.endpoint.as_ref().unwrap();
        let connecting = endpoint.connect_with(client_config, address, "localhost");
        let connection = connecting
            .map_err(|e| format!("Failed to initiate connection: {}", e))?
            .await
            .map_err(|e| format!("Failed to establish connection: {}", e))?;

        // Verify ALPN negotiation - both sides must see server-protocol.
        let connection_role = match Self::verify_negotiated_role(
            &connection,
            ClientType::Server,
            "server connection",
        ) {
            Ok(role) => role,
            Err(err) => {
                connection.close(0u32.into(), b"ALPN role mismatch");
                return Err(err);
            }
        };

        // Extract and authorize peer's public key from TLS certificate.
        let peer_public_key = match self.extract_and_verify_peer_public_key(
            &connection,
            ClientType::Server,
            "server connection",
        ) {
            Ok(peer_public_key) => peer_public_key,
            Err(err) => {
                connection.close(0u32.into(), b"certificate public key not allowed");
                return Err(err);
            }
        };

        if let Some(expected_public_key) = expected_public_key {
            if let Err(err) = Self::verify_expected_server_public_key(
                peer_public_key.as_ref(),
                expected_public_key,
                "server connection",
            ) {
                connection.close(0u32.into(), b"server certificate mismatch");
                return Err(format!("{} at {}", err, address));
            }
        }

        // Open persistent stream and send sync byte to establish it
        let (mut send, recv) = connection
            .open_bi()
            .await
            .map_err(|e| format!("Failed to open stream: {}", e))?;

        send_stream_sync(&mut send)
            .await
            .map_err(|e| format!("Failed to sync stream: {}", e))?;

        // Derive peer's ID from its public key
        let peer_id = if let Some(ref pk) = peer_public_key {
            pk.derive_id()
        } else {
            warn!(
                "Could not extract peer public key from {}, using address-based ID",
                address
            );
            self.fallback_node_lookup(address)
        };

        // Store peer's public key if available
        if let Some(ref pk) = peer_public_key {
            if let Some(existing) = self.peer_public_keys.get(&peer_id) {
                if existing.value() != pk {
                    connection.close(0u32.into(), b"server certificate identity collision");
                    return Err(format!(
                        "server certificate identity collision for compact party ID {peer_id}"
                    ));
                }
            }
            self.peer_public_keys.insert(peer_id, pk.clone());
            trace!("Stored public key for peer {}", peer_id);
        }

        // Ensure node exists
        if !self.nodes.iter().any(|n| n.id() == peer_id) {
            self.nodes.push(QuicNode::from_party_id(peer_id, address));
        }

        // Deduplicate simultaneous connections (STO-481):
        // If we already have a connection to this peer (e.g. from accept()),
        // use a deterministic tie-breaker to decide which to keep.
        // The peer with the higher derived ID keeps its outgoing connection.
        if self.server_connections.contains_key(&peer_id) {
            let local_id = self.local_derived_id();
            if local_id > peer_id {
                // We win: our outgoing connection replaces the existing one
                debug!(
                    "Duplicate connection to {}: replacing with outgoing (tie-breaker: {} > {})",
                    peer_id, local_id, peer_id
                );
            } else {
                // They win: keep the existing incoming connection, discard ours
                debug!(
                    "Duplicate connection to {}: keeping existing incoming (tie-breaker: {} < {})",
                    peer_id, local_id, peer_id
                );
                connection.close(0u32.into(), b"duplicate connection: tie-breaker");
                return self
                    .server_connections
                    .get(&peer_id)
                    .map(|r| r.value().clone())
                    .ok_or_else(|| {
                        "Existing connection vanished during deduplication".to_string()
                    });
            }
        }

        // Create Arc-wrapped connection
        let conn = Arc::new(QuicPeerConnection::new(
            connection.clone(),
            send,
            recv,
            connection_role,
            peer_public_key,
        )) as Arc<dyn PeerConnection>;

        self.server_connections.insert(peer_id, Arc::clone(&conn));

        // Log our own derived ID for debugging
        let our_id = self
            .local_public_key
            .as_ref()
            .map(|pk| pk.derive_id())
            .unwrap_or(self.node_id);
        info!(
            "Server {} connected to peer {} at {}",
            our_id, peer_id, address
        );

        let _ = self.peer_connected_tx.send(peer_id);
        self.maybe_start_consensus();

        Ok(conn)
    }

    // =========================================================================
    // NAT TRAVERSAL METHODS
    // =========================================================================

    /// Returns whether NAT traversal is enabled
    pub fn is_nat_traversal_enabled(&self) -> bool {
        self.network_config.enable_nat_traversal
    }

    /// Returns the local party ID
    pub fn party_id(&self) -> PartyId {
        self.node_id
    }

    /// Discovers local IP addresses by attempting to connect to external addresses
    ///
    /// This is a common technique to find local IPs that have routes to the internet.
    async fn discover_local_ips(&self) -> Vec<IpAddr> {
        let mut ips = Vec::new();

        // Try to discover the default local IP by "connecting" to a public address
        // (no actual connection is made, just route lookup)
        let targets = [
            "8.8.8.8:53", // Google DNS
            "1.1.1.1:53", // Cloudflare DNS
        ];

        for target in targets {
            if let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0") {
                if let Ok(target_addr) = target.parse::<SocketAddr>() {
                    if socket.connect(target_addr).is_ok() {
                        if let Ok(local_addr) = socket.local_addr() {
                            let ip = local_addr.ip();
                            if !ips.contains(&ip) && !ip.is_unspecified() && !ip.is_loopback() {
                                ips.push(ip);
                            }
                        }
                    }
                }
            }
        }

        // Also try to find IPs from local interfaces by binding to specific ports
        // and checking what IPs we can use
        if ips.is_empty() {
            // Try common private network ranges
            let test_addrs = ["10.0.0.1:1", "192.168.1.1:1", "172.16.0.1:1"];

            for target in test_addrs {
                if let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0") {
                    if let Ok(target_addr) = target.parse::<SocketAddr>() {
                        if socket.connect(target_addr).is_ok() {
                            if let Ok(local_addr) = socket.local_addr() {
                                let ip = local_addr.ip();
                                if !ips.contains(&ip) && !ip.is_unspecified() && !ip.is_loopback() {
                                    ips.push(ip);
                                }
                            }
                        }
                    }
                }
            }
        }

        debug!("Discovered {} local IP(s): {:?}", ips.len(), ips);
        ips
    }

    /// Gathers ICE candidates for NAT traversal
    ///
    /// Discovers local host addresses and queries STUN servers for
    /// server reflexive (external) addresses.
    pub async fn gather_ice_candidates(
        &self,
    ) -> Result<crate::transports::ice::LocalCandidates, String> {
        use crate::transports::ice::LocalCandidates;

        if !self.network_config.enable_nat_traversal {
            return Err("NAT traversal not enabled".to_string());
        }

        // Check cache first
        {
            let cached = self.local_candidates.lock().await;
            if let Some(ref candidates) = *cached {
                return Ok(candidates.clone());
            }
        }

        let mut candidates = LocalCandidates::new();

        // Get local address from endpoint
        let local_addr = if let Some(endpoint) = &self.endpoint {
            endpoint
                .local_addr()
                .map_err(|e| format!("Failed to get local address: {}", e))?
        } else {
            // Create a temporary socket to determine local address
            let socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
                .await
                .map_err(|e| format!("Failed to bind socket: {}", e))?;
            socket
                .local_addr()
                .map_err(|e| format!("Failed to get local address: {}", e))?
        };

        let port = local_addr.port();

        // If bound to 0.0.0.0, discover actual local IP addresses
        if local_addr.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
            // Try to discover local IP by connecting to a known address
            // This is a common technique to find the "default" local IP
            let discovered_ips = self.discover_local_ips().await;

            if discovered_ips.is_empty() {
                // Fallback: just add the unspecified address
                candidates.add_host(local_addr);
                debug!("Added host candidate (fallback): {}", local_addr);
            } else {
                for ip in discovered_ips {
                    let addr = SocketAddr::new(ip, port);
                    candidates.add_host(addr);
                    debug!("Added host candidate: {}", addr);
                }
            }
        } else {
            // Add host candidate as-is
            candidates.add_host(local_addr);
            debug!("Added host candidate: {}", local_addr);
        }

        // Gather server reflexive candidates via STUN
        if let Some(ref stun_client) = self.stun_client {
            let socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
                .await
                .map_err(|e| format!("Failed to bind STUN socket: {}", e))?;

            let results = stun_client.discover_all(&socket).await;

            for result in results {
                if result.reflexive_address != local_addr {
                    candidates.add_server_reflexive(
                        result.reflexive_address,
                        local_addr,
                        result.server_address,
                    );
                    debug!(
                        "Added server reflexive candidate: {} (from {})",
                        result.reflexive_address, result.server_address
                    );
                }
            }
        }

        if candidates.is_empty() {
            return Err("No candidates gathered".to_string());
        }

        info!("Gathered {} ICE candidates", candidates.len());

        // Cache the candidates
        {
            let mut cached = self.local_candidates.lock().await;
            *cached = Some(candidates.clone());
        }

        Ok(candidates)
    }

    /// Creates an ICE candidates message for sending to a peer
    pub async fn create_ice_candidates_message(&self) -> Result<NetEnvelope, String> {
        let candidates = self.gather_ice_candidates().await?;

        Ok(Self::ice_candidates_envelope(&candidates))
    }

    fn ice_candidates_envelope(candidates: &LocalCandidates) -> NetEnvelope {
        NetEnvelope::IceCandidates {
            ufrag: candidates.ufrag.clone(),
            pwd: candidates.pwd.clone(),
            candidates: candidates.candidates.clone(),
        }
    }

    async fn send_ice_candidates(
        signaling_connection: &Arc<dyn PeerConnection>,
        local_candidates: &LocalCandidates,
    ) -> Result<(), String> {
        let candidates_msg = Self::ice_candidates_envelope(local_candidates);
        signaling_connection
            .send(&candidates_msg.serialize())
            .await
            .map_err(|e| format!("Failed to send ICE candidates: {}", e))
    }

    async fn receive_ice_candidates(
        signaling_connection: &Arc<dyn PeerConnection>,
    ) -> Result<(String, String, Vec<IceCandidate>), String> {
        let remote_data = signaling_connection
            .receive()
            .await
            .map_err(|e| format!("Failed to receive remote candidates: {}", e))?;

        let remote_envelope = NetEnvelope::try_deserialize(&remote_data)
            .map_err(|e| format!("Failed to deserialize remote candidates: {}", e))?;

        match remote_envelope {
            NetEnvelope::IceCandidates {
                ufrag,
                pwd,
                candidates,
            } => Ok((ufrag, pwd, candidates)),
            _ => Err("Expected IceCandidates message".to_string()),
        }
    }

    async fn configured_ice_agent(
        &self,
        local_candidates: &LocalCandidates,
        remote_party_id: PartyId,
        remote_ufrag: String,
        remote_pwd: String,
        remote_candidates: Vec<IceCandidate>,
    ) -> Result<IceAgent, String> {
        let mut ice_agent = IceAgent::new(self.network_config.ice_config.clone(), self.node_id)
            .map_err(|e| format!("Failed to create ICE agent: {}", e))?;

        let host_addresses: Vec<_> = local_candidates
            .candidates
            .iter()
            .map(|c| c.address)
            .collect();

        if host_addresses.is_empty() {
            return Err("No local candidates".to_string());
        }

        // TODO: Consider reusing the QUIC endpoint's socket for accurate NAT mappings
        let stun_socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| format!("Failed to create STUN socket: {}", e))?;

        ice_agent
            .gather_candidates(&host_addresses, &stun_socket)
            .await
            .map_err(|e| format!("ICE gathering failed: {}", e))?;

        ice_agent
            .set_remote_candidates(remote_party_id, remote_ufrag, remote_pwd, remote_candidates)
            .map_err(|e| format!("Failed to set remote candidates: {}", e))?;

        Ok(ice_agent)
    }

    async fn run_p2p_ice_checks(
        &mut self,
        ice_agent: &mut IceAgent,
    ) -> Result<CandidatePair, String> {
        self.ensure_client_endpoint(ClientType::Server).await?;
        let endpoint = self
            .endpoint
            .as_ref()
            .ok_or_else(|| "QUIC endpoint was not initialized".to_string())?;

        ice_agent
            .run_connectivity_checks(endpoint)
            .await
            .map_err(|e| format!("ICE connectivity checks failed: {}", e))
    }

    async fn connect_to_nominated_peer(
        endpoint: &Endpoint,
        nominated_pair: &CandidatePair,
        client_config: ClientConfig,
    ) -> Result<Connection, String> {
        endpoint
            .connect_with(client_config, nominated_pair.remote.address, "localhost")
            .map_err(|e| format!("Failed to initiate connection: {}", e))?
            .await
            .map_err(|e| format!("Failed to establish connection: {}", e))
    }

    async fn accept_nominated_p2p_connection(
        endpoint: &Endpoint,
        nominated_pair: &CandidatePair,
    ) -> Result<Connection, String> {
        let incoming = endpoint.accept().await.ok_or("No incoming connection")?;
        let connection = incoming
            .await
            .map_err(|e| format!("Failed to accept connection: {}", e))?;

        let remote_addr = connection.remote_address();
        if remote_addr.ip() != nominated_pair.remote.address.ip() {
            connection.close(0u32.into(), b"unexpected p2p remote address");
            return Err(format!(
                "Rejected unexpected P2P remote address {} (expected IP {})",
                remote_addr,
                nominated_pair.remote.address.ip()
            ));
        }

        Ok(connection)
    }

    fn negotiated_p2p_role(connection: &Connection) -> Result<ClientType, String> {
        match Self::verify_negotiated_role(connection, ClientType::Server, "p2p connection") {
            Ok(role) => Ok(role),
            Err(err) => {
                connection.close(0u32.into(), b"ALPN role mismatch");
                Err(err)
            }
        }
    }

    fn verify_and_store_p2p_identity(
        &self,
        connection: &Connection,
        party_id: PartyId,
    ) -> Result<Option<NodePublicKey>, String> {
        let peer_public_key = match self.extract_and_verify_peer_public_key(
            connection,
            ClientType::Server,
            "p2p connection",
        ) {
            Ok(peer_public_key) => peer_public_key,
            Err(err) => {
                connection.close(0u32.into(), b"certificate public key not allowed");
                return Err(err);
            }
        };

        if self.network_config.peer_authentication.is_required() {
            let expected_public_key = self.trusted_public_key_for_peer_id(party_id)?;
            if let Err(err) = Self::verify_expected_server_public_key(
                peer_public_key.as_ref(),
                &expected_public_key,
                "p2p connection",
            ) {
                connection.close(0u32.into(), b"p2p identity mismatch");
                return Err(err);
            }
        }

        if let Err(err) = Self::verify_expected_p2p_identity(peer_public_key.as_ref(), party_id) {
            connection.close(0u32.into(), b"p2p identity mismatch");
            return Err(err);
        }

        if let Some(ref pk) = peer_public_key {
            self.peer_public_keys.insert(party_id, pk.clone());
        }

        Ok(peer_public_key)
    }

    async fn open_synced_p2p_stream(
        connection: &Connection,
    ) -> Result<(quinn::SendStream, quinn::RecvStream), String> {
        let (mut send, recv) = connection
            .open_bi()
            .await
            .map_err(|e| format!("Failed to open stream: {}", e))?;

        send_stream_sync(&mut send)
            .await
            .map_err(|e| format!("Failed to sync stream: {}", e))?;

        Ok((send, recv))
    }

    async fn accept_p2p_stream(
        connection: &Connection,
        timeout_ms: u64,
    ) -> Result<(quinn::SendStream, quinn::RecvStream), String> {
        let accept_timeout = Duration::from_millis(timeout_ms);

        tokio::time::timeout(accept_timeout, connection.accept_bi())
            .await
            .map_err(|_| {
                format!(
                    "Timed out waiting for peer to open stream ({}ms)",
                    timeout_ms
                )
            })?
            .map_err(|e| format!("Failed to accept stream: {}", e))
    }

    fn store_p2p_connection(
        &self,
        party_id: PartyId,
        connection: Connection,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        connection_role: ClientType,
        peer_public_key: Option<NodePublicKey>,
    ) -> Arc<dyn PeerConnection> {
        let conn = Arc::new(QuicPeerConnection::new(
            connection,
            send,
            recv,
            connection_role,
            peer_public_key,
        )) as Arc<dyn PeerConnection>;

        self.server_connections.insert(party_id, Arc::clone(&conn));
        conn
    }

    /// Initiates a peer-to-peer connection with NAT traversal
    ///
    /// This method:
    /// 1. Gathers local ICE candidates
    /// 2. Sends candidates to the peer via the signaling connection
    /// 3. Receives remote candidates
    /// 4. Runs ICE connectivity checks
    /// 5. Returns the established connection
    pub async fn connect_p2p(
        &mut self,
        target_party_id: PartyId,
        signaling_connection: Arc<dyn PeerConnection>,
    ) -> Result<Arc<dyn PeerConnection>, String> {
        if !self.network_config.enable_nat_traversal {
            return Err("NAT traversal not enabled".to_string());
        }

        info!(
            "Starting P2P connection to party {} via NAT traversal",
            target_party_id
        );

        let local_candidates = self.gather_ice_candidates().await?;
        Self::send_ice_candidates(&signaling_connection, &local_candidates).await?;
        debug!("Sent {} ICE candidates to peer", local_candidates.len());

        let (remote_ufrag, remote_pwd, remote_candidates) =
            Self::receive_ice_candidates(&signaling_connection).await?;
        debug!("Received {} remote ICE candidates", remote_candidates.len());

        let mut ice_agent = self
            .configured_ice_agent(
                &local_candidates,
                target_party_id,
                remote_ufrag,
                remote_pwd,
                remote_candidates,
            )
            .await?;
        let nominated_pair = self.run_p2p_ice_checks(&mut ice_agent).await?;
        info!(
            "ICE completed: {} -> {} (RTT: {:?}ms)",
            nominated_pair.local.address, nominated_pair.remote.address, nominated_pair.rtt_ms
        );

        // Store agent for potential later use
        self.pending_ice_agents.insert(target_party_id, ice_agent);

        let expected = if self.network_config.peer_authentication.is_required() {
            Some(self.trusted_public_key_for_peer_id(target_party_id)?)
        } else {
            None
        };
        let client_config = self.create_outbound_client_config(ClientType::Server, expected)?;
        let endpoint = self
            .endpoint
            .as_ref()
            .ok_or_else(|| "QUIC endpoint was not initialized".to_string())?;
        let connection =
            Self::connect_to_nominated_peer(endpoint, &nominated_pair, client_config).await?;
        let connection_role = Self::negotiated_p2p_role(&connection)?;
        let peer_public_key = match self.verify_and_store_p2p_identity(&connection, target_party_id)
        {
            Ok(peer_public_key) => peer_public_key,
            Err(err) => {
                self.pending_ice_agents.remove(&target_party_id);
                return Err(err);
            }
        };
        let (send, recv) = Self::open_synced_p2p_stream(&connection).await?;
        let conn = self.store_p2p_connection(
            target_party_id,
            connection,
            send,
            recv,
            connection_role,
            peer_public_key,
        );

        self.pending_ice_agents.remove(&target_party_id);
        Ok(conn)
    }

    /// Handles an incoming P2P connection request with NAT traversal
    ///
    /// Called when we receive ICE candidates from a peer wanting to connect.
    pub async fn handle_p2p_request(
        &mut self,
        from_party_id: PartyId,
        remote_ufrag: String,
        remote_pwd: String,
        remote_candidates: Vec<crate::transports::ice::IceCandidate>,
        signaling_connection: Arc<dyn PeerConnection>,
    ) -> Result<Arc<dyn PeerConnection>, String> {
        if !self.network_config.enable_nat_traversal {
            return Err("NAT traversal not enabled".to_string());
        }

        info!(
            "Handling P2P request from party {} with {} candidates",
            from_party_id,
            remote_candidates.len()
        );

        let local_candidates = self.gather_ice_candidates().await?;
        Self::send_ice_candidates(&signaling_connection, &local_candidates).await?;

        let mut ice_agent = self
            .configured_ice_agent(
                &local_candidates,
                from_party_id,
                remote_ufrag,
                remote_pwd,
                remote_candidates,
            )
            .await?;
        let nominated_pair = self.run_p2p_ice_checks(&mut ice_agent).await?;
        info!(
            "ICE completed (responder): {} -> {}",
            nominated_pair.local.address, nominated_pair.remote.address
        );

        let endpoint = self
            .endpoint
            .as_ref()
            .ok_or_else(|| "QUIC endpoint was not initialized".to_string())?;
        let connection = Self::accept_nominated_p2p_connection(endpoint, &nominated_pair).await?;
        let connection_role = Self::negotiated_p2p_role(&connection)?;
        let peer_public_key = self.verify_and_store_p2p_identity(&connection, from_party_id)?;
        let (send, recv) =
            Self::accept_p2p_stream(&connection, self.network_config.timeout_ms).await?;

        Ok(self.store_p2p_connection(
            from_party_id,
            connection,
            send,
            recv,
            connection_role,
            peer_public_key,
        ))
    }

    /// Connects with automatic fallback strategies
    ///
    /// Tries connection methods in order:
    /// 1. Direct connection (if address provided)
    /// 2. NAT traversal with hole punching
    /// 3. Relay (future - returns error for now)
    pub async fn connect_with_fallback(
        &mut self,
        target_party_id: PartyId,
        direct_address: Option<SocketAddr>,
        signaling_connection: Option<Arc<dyn PeerConnection>>,
    ) -> Result<Arc<dyn PeerConnection>, String> {
        if self.network_config.peer_authentication.is_required() {
            // Resolve before attempting any route so missing or ambiguous trust
            // configuration cannot degrade into address-based authentication.
            self.trusted_public_key_for_peer_id(target_party_id)?;
        }

        // Strategy 1: Direct connection
        if let Some(addr) = direct_address {
            debug!("Attempting direct connection to {}", addr);

            let result = tokio::time::timeout(
                Duration::from_secs(3),
                self.connect_as_server_with_expected_peer_id(addr, target_party_id),
            )
            .await;

            match result {
                Ok(Ok(conn)) => {
                    info!("Direct connection succeeded to {}", addr);
                    return Ok(conn);
                }
                Ok(Err(e)) => {
                    debug!("Direct connection failed: {}", e);
                }
                Err(_) => {
                    debug!("Direct connection timed out");
                }
            }
        }

        // Strategy 2: NAT traversal
        if self.network_config.enable_nat_traversal {
            if let Some(signaling) = signaling_connection {
                debug!("Attempting NAT traversal to party {}", target_party_id);

                match self.connect_p2p(target_party_id, signaling).await {
                    Ok(conn) => {
                        info!("NAT traversal succeeded to party {}", target_party_id);
                        return Ok(conn);
                    }
                    Err(e) => {
                        warn!("NAT traversal failed: {}", e);
                    }
                }
            } else {
                debug!("No signaling connection available for NAT traversal");
            }
        }

        // Strategy 3: Relay (future implementation)
        // For now, return an error indicating relay is not available

        Err(format!(
            "All connection strategies failed for party {}",
            target_party_id
        ))
    }

    /// Processes an incoming signaling message for NAT traversal
    ///
    /// Returns an optional response message to send back.
    pub async fn process_signaling_message(
        &mut self,
        from_party_id: PartyId,
        envelope: NetEnvelope,
        signaling_connection: Arc<dyn PeerConnection>,
    ) -> Result<Option<Arc<dyn PeerConnection>>, String> {
        match envelope {
            NetEnvelope::IceCandidates {
                ufrag,
                pwd,
                candidates,
            } => {
                // Peer is initiating P2P connection
                let conn = self
                    .handle_p2p_request(from_party_id, ufrag, pwd, candidates, signaling_connection)
                    .await?;
                Ok(Some(conn))
            }
            NetEnvelope::RelayRequest { target_party_id } => {
                // Future: Handle relay request
                warn!(
                    "Relay request from {} for {} - not implemented",
                    from_party_id, target_party_id
                );
                Ok(None)
            }
            _ => {
                // Not a NAT traversal message
                Ok(None)
            }
        }
    }

    // =========================================================================
    // CONSENSUS METHODS
    // =========================================================================

    /// Returns a sorted list of all client public keys.
    pub fn get_sorted_client_keys(&self) -> Vec<NodePublicKey> {
        if let Some(ordering) = self.verified_ordering() {
            return ordering.client_keys().to_vec();
        }
        let mut keys: Vec<NodePublicKey> = self
            .client_public_keys
            .iter()
            .map(|e| e.value().clone())
            .collect();
        keys.sort();
        keys
    }

    /// Computes BLAKE3 digest of the sorted client public key list.
    pub fn compute_client_list_digest(&self) -> Vec<u8> {
        Self::client_digest(&self.get_sorted_client_keys())
    }

    fn client_digest(sorted: &[NodePublicKey]) -> Vec<u8> {
        let raw: Vec<Vec<u8>> = sorted.iter().map(|k| k.0.clone()).collect();
        let serialized = bincode::serialize(&raw).expect("serialization should not fail");
        blake3::hash(&serialized).as_bytes().to_vec()
    }

    /// Computes BLAKE3 digest of the sorted node public key list.
    pub fn compute_node_list_digest(&self) -> Vec<u8> {
        let sorted = self.get_sorted_public_keys();
        let raw: Vec<Vec<u8>> = sorted.iter().map(|k| k.0.clone()).collect();
        let serialized = bincode::serialize(&raw).expect("serialization should not fail");
        blake3::hash(&serialized).as_bytes().to_vec()
    }

    /// Checks if consensus should start and spawns the consensus task if so.
    /// Called from accept() and connect_as_server() after storing connections.
    fn maybe_start_consensus(&self) {
        let Some(expected_parties) = self.network_config.expected_parties else {
            return;
        };
        let Some(expected_clients) = self.network_config.expected_clients else {
            return;
        };

        // Check if all connections are established
        let peer_count = self.peer_public_keys.len() + 1; // +1 for self
        let client_count = self.client_public_keys.len();

        if peer_count < expected_parties || client_count < expected_clients {
            return;
        }

        // Only start once
        if self
            .consensus_started
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            return; // already started
        }

        info!(
            "Consensus auto-triggered: {} parties, {} clients",
            peer_count, client_count
        );

        // Clone Arcs for the spawned task
        let manager = self.clone();
        let timeout = Duration::from_millis(self.network_config.consensus_timeout_ms);

        tokio::spawn(async move {
            match manager.execute_consensus(timeout).await {
                Ok(ordering) => {
                    *manager
                        .verified_ordering
                        .lock()
                        .expect("verified_ordering lock poisoned") = Some(ordering);
                    let _ = manager.consensus_gate_tx.send(ConsensusGate::Ready);
                    info!("Consensus completed successfully");
                }
                Err(e) => {
                    warn!("Consensus failed: {}", e);
                    let _ = manager
                        .consensus_gate_tx
                        .send(ConsensusGate::Failed(e.to_string()));
                }
            }
        });
    }

    /// Executes the consensus protocol (private, runs in spawned task).
    async fn execute_consensus(
        &self,
        timeout: Duration,
    ) -> Result<VerifiedOrdering, ConsensusError> {
        // 1. Compute local state — snapshot once to avoid races with concurrent connections.
        let node_keys = self.get_sorted_public_keys();
        let party_count = node_keys.len();
        let local_pk = self
            .local_public_key
            .as_ref()
            .ok_or(ConsensusError::Aborted("No local public key".into()))?;
        let local_party_id =
            node_keys
                .iter()
                .position(|k| k == local_pk)
                .ok_or(ConsensusError::Aborted(
                    "Local key not found in sorted keys".into(),
                ))? as PartyId;
        let client_keys = self.get_sorted_client_keys();
        if let Some(expected_parties) = self.network_config.expected_parties {
            if party_count != expected_parties {
                return Err(ConsensusError::Aborted(format!(
                    "Expected {} parties, found {}",
                    expected_parties, party_count
                )));
            }
        }
        if let Some(expected_clients) = self.network_config.expected_clients {
            if client_keys.len() != expected_clients {
                return Err(ConsensusError::Aborted(format!(
                    "Expected {} clients, found {}",
                    expected_clients,
                    client_keys.len()
                )));
            }
        }
        let local_digest = Self::client_digest(&client_keys);
        let local_node_digest = self.compute_node_list_digest();

        debug!(
            "Executing consensus: party_id={}, party_count={}, client_count={}",
            local_party_id,
            party_count,
            client_keys.len()
        );

        // 2. Send digest to all peer nodes
        let digest_msg = NetEnvelope::ClientListDigest {
            digest: local_digest.clone(),
            client_count: client_keys.len(),
            node_digest: local_node_digest.clone(),
            node_count: node_keys.len(),
        };
        let digest_bytes = digest_msg.serialize();
        let mut send_tasks = tokio::task::JoinSet::new();
        for pid in 0..party_count {
            if pid == local_party_id {
                continue;
            }
            if let Some(conn) = self.get_connection_by_party_id(pid) {
                let bytes = digest_bytes.clone();
                send_tasks.spawn(async move {
                    conn.send(&bytes).await.map_err(|e| (pid, e))?;
                    Ok::<PartyId, (PartyId, String)>(pid)
                });
            }
        }
        while let Some(result) = send_tasks.join_next().await {
            match result {
                Ok(Ok(_)) => {}
                Ok(Err((pid, e))) => {
                    return Err(ConsensusError::Aborted(format!(
                        "Send digest to party {}: {}",
                        pid, e
                    )));
                }
                Err(e) => {
                    return Err(ConsensusError::Aborted(format!(
                        "Send digest task failed: {}",
                        e
                    )));
                }
            }
        }

        // 3. Collect digests from all peers
        let (tx, mut rx) = tokio::sync::mpsc::channel(party_count);
        for pid in 0..party_count {
            if pid == local_party_id {
                continue;
            }
            if let Some(conn) = self.get_connection_by_party_id(pid) {
                let tx = tx.clone();
                tokio::spawn(async move {
                    match conn.receive().await {
                        Ok(data) => match NetEnvelope::try_deserialize(&data) {
                            Ok(NetEnvelope::ClientListDigest {
                                digest,
                                client_count,
                                node_digest,
                                node_count,
                            }) => {
                                let _ = tx
                                    .send((pid, digest, client_count, node_digest, node_count))
                                    .await;
                            }
                            _ => {
                                let _ = tx.send((pid, vec![], 0, vec![], 0)).await;
                            }
                        },
                        Err(_) => {
                            let _ = tx.send((pid, vec![], 0, vec![], 0)).await;
                        }
                    }
                });
            }
        }
        drop(tx);

        let mut received = std::collections::HashMap::new();
        let deadline = tokio::time::Instant::now() + timeout;
        while received.len() < party_count - 1 {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Some((pid, digest, client_count, node_digest, node_count))) => {
                    received.insert(pid, (digest, client_count, node_digest, node_count));
                }
                _ => {
                    return Err(ConsensusError::ConsensusTimeout {
                        missing_count: party_count - 1 - received.len(),
                    });
                }
            }
        }

        // 4. Verify all digests match
        for (pid, (digest, client_count, node_digest, node_count)) in &received {
            if *client_count != client_keys.len() || *digest != local_digest {
                return Err(ConsensusError::ClientListDigestMismatch { party_id: *pid });
            }
            if *node_count != node_keys.len() || *node_digest != local_node_digest {
                return Err(ConsensusError::Aborted(format!(
                    "Node list mismatch from party {}",
                    pid
                )));
            }
        }

        // 5. Auto-push NodeListResponse to each client
        let node_key_bytes: Vec<Vec<u8>> = node_keys.iter().map(|k| k.0.clone()).collect();
        let response = NetEnvelope::NodeListResponse {
            node_keys: node_key_bytes,
        };
        let response_bytes = response.serialize();
        for entry in self.client_connections.iter() {
            for connection in entry.value() {
                let connection = Arc::clone(connection);
                let bytes = response_bytes.clone();
                tokio::spawn(async move {
                    let _ = connection.send(&bytes).await;
                });
            }
        }

        // 6. Return verified ordering
        Ok(VerifiedOrdering::new(node_keys, client_keys))
    }

    /// Transparently awaits consensus gate before allowing send/broadcast.
    async fn await_consensus_gate(&self) -> Result<(), NetworkError> {
        let mut rx = self.consensus_gate_rx.clone();
        loop {
            let should_wait = {
                let val = rx.borrow();
                match &*val {
                    ConsensusGate::NotRequired | ConsensusGate::Ready => return Ok(()),
                    ConsensusGate::Failed(_) => return Err(NetworkError::SendError),
                    ConsensusGate::Pending => true,
                }
            };
            if should_wait {
                rx.changed().await.map_err(|_| NetworkError::SendError)?;
            }
        }
    }

    /// Client-side: reads auto-pushed NodeListResponse from each node and verifies consistency.
    pub async fn verify_node_ordering(
        connections: &[Arc<dyn PeerConnection>],
    ) -> Result<VerifiedOrdering, ConsensusError> {
        if connections.is_empty() {
            return Err(ConsensusError::QueryFailed(
                "No connections provided".into(),
            ));
        }

        let mut orderings = Vec::new();
        for conn in connections {
            let data = conn.receive().await.map_err(|e| {
                ConsensusError::QueryFailed(format!("Failed to receive node list: {}", e))
            })?;
            let envelope = NetEnvelope::try_deserialize(&data)
                .map_err(|e| ConsensusError::QueryFailed(format!("Invalid response: {}", e)))?;
            match envelope {
                NetEnvelope::NodeListResponse { node_keys } => {
                    orderings.push(node_keys.into_iter().map(NodePublicKey).collect::<Vec<_>>());
                }
                _ => {
                    return Err(ConsensusError::QueryFailed(
                        "Unexpected message type".into(),
                    ));
                }
            }
        }

        // Verify all identical
        let reference = &orderings[0];
        for (i, ordering) in orderings.iter().enumerate().skip(1) {
            if ordering != reference {
                return Err(ConsensusError::NodeListMismatch {
                    node_address: connections[i].remote_address(),
                });
            }
        }

        Ok(VerifiedOrdering::new(
            orderings.into_iter().next().unwrap(),
            Vec::new(),
        ))
    }
}

impl NetworkManager for QuicNetworkManager {
    fn connect<'a>(&'a mut self, address: SocketAddr) -> SharedPeerConnectionFuture<'a> {
        Box::pin(async move { self.connect_as_server(address).await })
    }

    fn accept<'a>(&'a mut self) -> SharedPeerConnectionFuture<'a> {
        Box::pin(async move {
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or_else(|| "Endpoint not initialized. Call listen() first.".to_string())?;

            let incoming = endpoint
                .accept()
                .await
                .ok_or_else(|| "No incoming connections".to_string())?;

            let connection = incoming
                .await
                .map_err(|e| format!("Failed to accept connection: {}", e))?;

            let remote_addr = connection.remote_address();

            // Extract role from ALPN protocol negotiation. Missing or unknown
            // ALPN is rejected and can never acquire the privileged server role.
            let connection_role = match extract_alpn_role(&connection) {
                Ok(role) => role,
                Err(err) => {
                    connection.close(0u32.into(), b"invalid ALPN role");
                    return Err(format!("incoming connection rejected: {}", err));
                }
            };

            // Extract and authorize peer's public key from TLS certificate (mTLS).
            let peer_public_key = match self.extract_and_verify_peer_public_key(
                &connection,
                connection_role,
                "incoming connection",
            ) {
                Ok(peer_public_key) => peer_public_key,
                Err(err) => {
                    connection.close(0u32.into(), b"certificate public key not allowed");
                    return Err(err);
                }
            };

            // Accept persistent stream and receive sync byte (with timeout to
            // prevent indefinite hang if peer connects but never opens a stream)
            let accept_timeout = Duration::from_millis(self.network_config.timeout_ms);

            let (send, mut recv) = tokio::time::timeout(accept_timeout, connection.accept_bi())
                .await
                .map_err(|_| {
                    format!(
                        "Timed out waiting for peer to open stream ({}ms)",
                        self.network_config.timeout_ms
                    )
                })?
                .map_err(|e| format!("Failed to accept stream: {}", e))?;

            let recv_result = tokio::time::timeout(accept_timeout, recv_stream_sync(&mut recv))
                .await
                .map_err(|_| {
                    format!(
                        "Timed out waiting for stream sync byte ({}ms)",
                        self.network_config.timeout_ms
                    )
                })?;
            recv_result.map_err(|e| format!("Failed to sync stream: {}", e))?;

            // Derive peer ID from public key, or fallback to address-based lookup
            let peer_id = if let Some(ref pk) = peer_public_key {
                pk.derive_id()
            } else {
                warn!(
                    "No peer public key available from {}, using address-based ID",
                    remote_addr
                );
                // Fallback: use address-based lookup
                self.nodes
                    .iter()
                    .find(|n| n.address() == remote_addr)
                    .map(|n| n.id())
                    .unwrap_or_else(|| {
                        let node = QuicNode::new_with_random_id(remote_addr);
                        let id = node.id();
                        self.nodes.push(node);
                        id
                    })
            };

            // Create Arc-wrapped connection
            let conn = Arc::new(QuicPeerConnection::new(
                connection.clone(),
                send,
                recv,
                connection_role,
                peer_public_key.clone(),
            )) as Arc<dyn PeerConnection>;

            match connection_role {
                ClientType::Client => {
                    if self
                        .consensus_started
                        .load(std::sync::atomic::Ordering::SeqCst)
                    {
                        // Additional streams may only reuse an agreed identity.
                        let known = self.verified_ordering().is_some_and(|ordering| {
                            peer_public_key
                                .as_ref()
                                .is_some_and(|key| ordering.client_id_for_client(key).is_some())
                        });
                        if !known {
                            connection.close(0u32.into(), b"client roster closed");
                            return Err("client roster closed for consensus".into());
                        }
                    }
                    // Client connection identified via ALPN
                    info!(
                        "Accepted client connection from {} with derived ID {}",
                        remote_addr, peer_id
                    );

                    // Store as client connection
                    self.client_connections
                        .entry(peer_id)
                        .or_default()
                        .push(Arc::clone(&conn));
                    self.client_ids.insert(peer_id);

                    // Store client's public key for consensus
                    if let Some(ref pk) = peer_public_key {
                        self.client_public_keys.insert(peer_id, pk.clone());
                    }
                    let _ = self.client_connected_tx.send(peer_id);
                    self.maybe_start_consensus();
                }
                ClientType::Server => {
                    // Server-to-server connection identified via ALPN
                    info!(
                        "Accepted server connection from {} with derived ID {}",
                        remote_addr, peer_id
                    );

                    // Certificate-key authorization completed before the
                    // stream was accepted. Add a routing entry only after that
                    // check succeeds.
                    if !self.nodes.iter().any(|n| n.id() == peer_id) {
                        self.nodes
                            .push(QuicNode::from_party_id(peer_id, remote_addr));
                    }

                    // Store peer's public key only after authorization succeeds.
                    if let Some(pk) = peer_public_key {
                        self.peer_public_keys.insert(peer_id, pk);
                        trace!("Stored public key for peer {}", peer_id);
                    }

                    // Deduplicate simultaneous connections (STO-481):
                    // If we already have a connection (e.g. from connect_as_server()),
                    // use a deterministic tie-breaker. The peer with the higher
                    // derived ID keeps its outgoing connection.
                    if self.server_connections.contains_key(&peer_id) {
                        let local_id = self.local_derived_id();
                        if local_id < peer_id {
                            // They win: their outgoing = our incoming replaces existing
                            debug!(
                                "Duplicate accept from {}: replacing with incoming (tie-breaker: {} < {})",
                                peer_id, local_id, peer_id
                            );
                            if let Some(old_conn) = self.server_connections.get(&peer_id) {
                                let _ = old_conn.value().close().await;
                            }
                        } else {
                            // We win: keep our existing outgoing connection
                            debug!(
                                "Duplicate accept from {}: keeping existing outgoing (tie-breaker: {} > {})",
                                peer_id, local_id, peer_id
                            );
                            connection.close(0u32.into(), b"duplicate connection: tie-breaker");
                            return self
                                .server_connections
                                .get(&peer_id)
                                .map(|r| r.value().clone())
                                .ok_or_else(|| {
                                    "Existing connection vanished during deduplication".to_string()
                                });
                        }
                    }

                    // Store connection
                    self.server_connections.insert(peer_id, Arc::clone(&conn));

                    let _ = self.peer_connected_tx.send(peer_id);
                    self.maybe_start_consensus();
                }
            }

            Ok(conn)
        })
    }

    fn listen<'a>(
        &'a mut self,
        bind_address: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            // Ensure we have a local certificate
            self.ensure_local_certificate()?;
            let cert_der = self.local_cert_der.as_ref().unwrap();
            let key_der = self.local_key_der.as_ref().unwrap();

            let server_config = Self::create_self_signed_server_config(
                cert_der,
                key_der,
                self.network_config.idle_timeout_ms,
                self.network_config.peer_authentication.is_required(),
            )?;
            let mut endpoint = Endpoint::server(server_config, bind_address)
                .map_err(|e| format!("Failed to create server endpoint: {}", e))?;

            // Default client config for outgoing connections uses Server role with mTLS
            let client_config = Self::create_authenticated_client_config(
                ClientType::Server,
                Some(cert_der),
                Some(key_der),
                self.network_config.idle_timeout_ms,
                Arc::clone(&self.allowed_server_public_keys),
                self.network_config.peer_authentication.is_required(),
                None,
            )?;
            endpoint.set_default_client_config(client_config);

            self.endpoint = Some(endpoint);
            self.ensure_loopback_installed().await;
            Ok(())
        })
    }
}

// ============================================================================
// NETWORK TRAIT IMPLEMENTATION
// ============================================================================

#[async_trait]
impl Network for QuicNetworkManager {
    type NodeType = QuicNode;
    type NetworkConfig = QuicNetworkConfig;

    async fn send(&self, recipient: PartyId, message: &[u8]) -> Result<usize, NetworkError> {
        self.await_consensus_gate().await?;

        // Use party_id-based lookup for MPC protocols (recipient is a party_id 0..N-1)
        let connection = self
            .get_connection_by_party_id(recipient)
            .ok_or(NetworkError::PartyNotFound(recipient))?;

        // Detect an already-closed connection synchronously so callers observe
        // SendError instead of a silent enqueue-then-drop in the drainer
        // (STO-478 contract). This only locks the connection's state mutex — it
        // never touches the transport, so it cannot block on backpressure and
        // preserves the non-blocking enqueue the outbound drainer provides. A
        // connection that closes between this check and the drainer's write is
        // indistinguishable from any other send race and is logged by the drainer.
        if !connection.is_connected().await {
            debug!(
                "Connection to recipient {} is closed; send rejected",
                recipient
            );
            return Err(NetworkError::SendError);
        }

        // Enqueue onto the peer's outbound queue instead of awaiting the QUIC
        // write here. This never blocks on transport backpressure, so a caller
        // driven from a single message-processing loop cannot wedge the receive
        // path. The dedicated drainer performs the write in FIFO order.
        self.outbound_sender(recipient)
            .try_send((connection, message.to_vec()))
            .map_err(|_| NetworkError::SendError)?;
        self.record_outbound_send(message, 1);
        debug!("Queued message to recipient {}", recipient);
        Ok(message.len())
    }

    async fn broadcast(&self, message: &[u8]) -> Result<usize, NetworkError> {
        self.await_consensus_gate().await?;

        let mut total_bytes = 0usize;
        let mut recipients = 0usize;
        let party_count = self.party_count();

        // Broadcast to all parties using party_id (0..N-1).
        // Skip already-closed connections (STO-478 contract) so bytes are not
        // counted for peers that can never receive them, then enqueue to each
        // live peer's outbound queue (non-blocking); the dedicated drainers
        // perform the writes in FIFO order.
        for party_id in 0..party_count {
            if let Some(connection) = self.get_connection_by_party_id(party_id) {
                if !connection.is_connected().await {
                    debug!("Skipping broadcast to closed party_id {}", party_id);
                    continue;
                }
                match self
                    .outbound_sender(party_id)
                    .try_send((connection, message.to_vec()))
                {
                    Ok(()) => {
                        debug!("Queued broadcast message to party_id {}", party_id);
                        total_bytes += message.len();
                        recipients += 1;
                    }
                    Err(_) => {
                        debug!("Failed to queue broadcast to party_id {}", party_id);
                    }
                }
            } else {
                debug!(
                    "Warning: No connection for party_id {}, skipping broadcast",
                    party_id
                );
            }
        }

        // If no parties found, try legacy loopback as fallback
        if party_count == 0 {
            if let Some(connection) = self
                .server_connections
                .get(&self.node_id)
                .map(|entry| Arc::clone(entry.value()))
            {
                if !connection.is_connected().await {
                    debug!("Skipping broadcast to self: loopback connection closed");
                } else if self
                    .outbound_sender(self.node_id)
                    .try_send((connection, message.to_vec()))
                    .is_ok()
                {
                    debug!("Queued broadcast message to self (loopback fallback)");
                    total_bytes += message.len();
                    recipients += 1;
                }
            }
        }

        self.record_outbound_send(message, recipients);
        Ok(total_bytes)
    }

    fn parties(&self) -> Vec<&Self::NodeType> {
        self.nodes.iter().collect()
    }

    fn parties_mut(&mut self) -> Vec<&mut Self::NodeType> {
        self.nodes.iter_mut().collect()
    }

    fn config(&self) -> &Self::NetworkConfig {
        &self.network_config
    }

    fn node(&self, id: PartyId) -> Option<&Self::NodeType> {
        self.nodes.iter().find(|node| node.id() == id)
    }

    fn node_mut(&mut self, id: PartyId) -> Option<&mut Self::NodeType> {
        self.nodes.iter_mut().find(|node| node.id() == id)
    }

    async fn send_to_client(
        &self,
        client: ClientId,
        message: &[u8],
    ) -> Result<usize, NetworkError> {
        self.await_consensus_gate().await?;

        if let Some(transport_id) = self.resolve_client_transport_id(client) {
            let Some(conn_ref) = self.client_connections.get(&transport_id) else {
                return Err(NetworkError::ClientNotFound(client));
            };
            let connections = conn_ref.value().clone();
            drop(conn_ref);

            // A logical client certificate may be reused by concurrent
            // physical executions. The execution envelope ensures only the
            // intended connection accepts the payload.
            let mut delivered = false;
            for connection in connections {
                delivered |= connection.send(message).await.is_ok();
            }
            if delivered {
                Ok(message.len())
            } else {
                Err(NetworkError::SendError)
            }
        } else {
            Err(NetworkError::ClientNotFound(client))
        }
    }

    fn clients(&self) -> Vec<ClientId> {
        let sorted = self.get_sorted_client_keys();
        if sorted.is_empty() && self.verified_ordering().is_none() {
            return self.client_ids.iter().map(|entry| *entry.key()).collect();
        }
        (0..sorted.len()).collect()
    }

    fn is_client_connected(&self, client: ClientId) -> bool {
        self.resolve_client_transport_id(client).is_some()
    }

    fn local_party_id(&self) -> PartyId {
        self.compute_local_party_id().unwrap_or(self.node_id)
    }

    fn party_count(&self) -> usize {
        let local_count = if self.local_public_key.is_some() {
            1
        } else {
            0
        };
        local_count + self.peer_public_keys.len()
    }

    fn verified_ordering(&self) -> Option<VerifiedOrdering> {
        self.verified_ordering
            .lock()
            .expect("verified_ordering lock poisoned")
            .clone()
    }
}

// ============================================================================
// CERTIFICATE VERIFIERS (Development Only)
// ============================================================================

/// Client certificate verifier.
///
/// When `require_client_cert` is `true` (the production default), the
/// verifier mandates that every connecting peer presents a TLS certificate.
/// The certificate content is still accepted without chain verification because
/// identity is derived from the public key (mTLS key-pinning), but the peer
/// **must** present one.
///
/// When `require_client_cert` is `false` (explicit insecure development mode),
/// client certificates are entirely optional.
#[derive(Debug)]
struct SkipClientVerification {
    require_client_cert: bool,
}

impl SkipClientVerification {
    fn new(require_client_cert: bool) -> Arc<Self> {
        Arc::new(Self {
            require_client_cert,
        })
    }
}

impl rustls::server::danger::ClientCertVerifier for SkipClientVerification {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        // Accept all client certificates without verification
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.require_client_cert
    }
}

/// Server-certificate verifier for self-signed, public-key-pinned peers.
///
/// Standard WebPKI hostname validation is intentionally inapplicable because
/// Stoffel peers use self-signed certificates. In authenticated mode, this
/// verifier instead requires the certificate SPKI to be in the configured trust
/// roster and, for target-aware connections, to match the exact expected key.
#[derive(Debug)]
struct ServerCertificateVerifier {
    allowed_server_public_keys: Arc<DashSet<NodePublicKey>>,
    authenticate_peer: bool,
    expected_public_key: Option<NodePublicKey>,
}

impl ServerCertificateVerifier {
    fn new(
        allowed_server_public_keys: Arc<DashSet<NodePublicKey>>,
        authenticate_peer: bool,
        expected_public_key: Option<NodePublicKey>,
    ) -> Self {
        Self {
            allowed_server_public_keys,
            authenticate_peer,
            expected_public_key,
        }
    }

    #[cfg(test)]
    fn unauthenticated() -> Self {
        Self::new(Arc::new(DashSet::new()), false, None)
    }
}

impl rustls::client::danger::ServerCertVerifier for ServerCertificateVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if !self.authenticate_peer && self.expected_public_key.is_none() {
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }

        let peer_public_key = QuicNetworkManager::extract_public_key_from_cert(end_entity.as_ref())
            .map_err(rustls::Error::General)?;

        if self.authenticate_peer {
            if self.allowed_server_public_keys.is_empty() {
                return Err(rustls::Error::General(
                    "no trusted peer certificate public keys are configured".to_string(),
                ));
            }
            if !self.allowed_server_public_keys.contains(&peer_public_key) {
                return Err(rustls::Error::General(
                    "peer certificate public key is not in allowlist".to_string(),
                ));
            }
        }

        if let Some(expected_public_key) = self.expected_public_key.as_ref() {
            if &peer_public_key != expected_public_key {
                return Err(rustls::Error::General(
                    "peer certificate identity mismatch".to_string(),
                ));
            }
        }

        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transports::net_envelope::NetEnvelope;
    use rustls::server::danger::ClientCertVerifier;

    // Helper function to ensure crypto provider is installed
    fn ensure_crypto_provider() {
        // Install the default crypto provider (ring) if not already installed
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    #[derive(Clone)]
    struct StaticPeerConnection {
        response: Arc<Vec<u8>>,
        sent: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        remote_addr: SocketAddr,
        remote_party_id: Arc<std::sync::Mutex<Option<PartyId>>>,
    }

    impl StaticPeerConnection {
        fn new(response: Vec<u8>) -> Self {
            Self {
                response: Arc::new(response),
                sent: Arc::new(std::sync::Mutex::new(Vec::new())),
                remote_addr: "127.0.0.1:0".parse().unwrap(),
                remote_party_id: Arc::new(std::sync::Mutex::new(None)),
            }
        }
    }

    impl PeerConnection for StaticPeerConnection {
        fn send<'a>(
            &'a self,
            data: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async move {
                self.sent
                    .lock()
                    .map_err(|_| "sent lock poisoned".to_string())?
                    .push(data.to_vec());
                Ok(())
            })
        }

        fn receive<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>> {
            Box::pin(async move { Ok((*self.response).clone()) })
        }

        fn remote_address(&self) -> SocketAddr {
            self.remote_addr
        }

        fn close<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async move { Ok(()) })
        }

        fn state<'a>(&'a self) -> Pin<Box<dyn Future<Output = ConnectionState> + Send + 'a>> {
            Box::pin(async move { ConnectionState::Connected })
        }

        fn is_connected<'a>(&'a self) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
            Box::pin(async move { true })
        }

        fn get_connection_role(&self) -> ClientType {
            ClientType::Server
        }

        fn remote_party_id(&self) -> Option<PartyId> {
            self.remote_party_id.lock().ok().and_then(|id| *id)
        }

        fn set_remote_party_id(&self, party_id: PartyId) {
            if let Ok(mut id) = self.remote_party_id.lock() {
                *id = Some(party_id);
            }
        }
    }

    #[derive(Clone)]
    struct StalledPeerConnection {
        send_started: Arc<tokio::sync::Semaphore>,
        release_send: Arc<tokio::sync::Semaphore>,
        block_sends: Arc<AtomicBool>,
        sent: Arc<std::sync::atomic::AtomicUsize>,
        remote_addr: SocketAddr,
        remote_party_id: Arc<std::sync::Mutex<Option<PartyId>>>,
    }

    impl StalledPeerConnection {
        fn new() -> Self {
            Self {
                send_started: Arc::new(tokio::sync::Semaphore::new(0)),
                release_send: Arc::new(tokio::sync::Semaphore::new(0)),
                block_sends: Arc::new(AtomicBool::new(true)),
                sent: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                remote_addr: "127.0.0.1:0".parse().unwrap(),
                remote_party_id: Arc::new(std::sync::Mutex::new(None)),
            }
        }
    }

    impl PeerConnection for StalledPeerConnection {
        fn send<'a>(
            &'a self,
            _data: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async move {
                self.send_started.add_permits(1);
                if self.block_sends.load(Ordering::Acquire) {
                    self.release_send
                        .acquire()
                        .await
                        .map_err(|_| "release semaphore closed".to_string())?
                        .forget();
                }
                self.sent.fetch_add(1, Ordering::Release);
                Ok(())
            })
        }

        fn receive<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>> {
            Box::pin(async move { std::future::pending().await })
        }

        fn remote_address(&self) -> SocketAddr {
            self.remote_addr
        }

        fn close<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async move { Ok(()) })
        }

        fn state<'a>(&'a self) -> Pin<Box<dyn Future<Output = ConnectionState> + Send + 'a>> {
            Box::pin(async move { ConnectionState::Connected })
        }

        fn is_connected<'a>(&'a self) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
            Box::pin(async move { true })
        }

        fn get_connection_role(&self) -> ClientType {
            ClientType::Server
        }

        fn remote_party_id(&self) -> Option<PartyId> {
            self.remote_party_id.lock().ok().and_then(|id| *id)
        }

        fn set_remote_party_id(&self, party_id: PartyId) {
            if let Ok(mut id) = self.remote_party_id.lock() {
                *id = Some(party_id);
            }
        }
    }

    // ========================================================================
    // ALPN Constants Tests
    // ========================================================================

    #[test]
    fn test_alpn_constants_are_distinct() {
        assert_ne!(ALPN_CLIENT_PROTOCOL, ALPN_SERVER_PROTOCOL);
        assert_eq!(ALPN_CLIENT_PROTOCOL, b"client-protocol");
        assert_eq!(ALPN_SERVER_PROTOCOL, b"server-protocol");
    }

    // ========================================================================
    // Certificate and Public Key Tests
    // ========================================================================

    #[test]
    fn test_certificate_generation_and_public_key_extraction() {
        // Generate a self-signed certificate
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .expect("Failed to generate certificate");

        let cert_der = cert.cert.der().to_vec();

        // Extract public key
        let public_key = QuicNetworkManager::extract_public_key_from_cert(&cert_der)
            .expect("Failed to extract public key");

        // Public key should not be empty
        assert!(!public_key.0.is_empty());

        // Public key should be valid DER-encoded SPKI (starts with SEQUENCE tag 0x30)
        assert_eq!(
            public_key.0[0], 0x30,
            "Public key should start with SEQUENCE tag"
        );
    }

    #[test]
    fn test_different_certificates_have_different_public_keys() {
        let cert1 = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .expect("Failed to generate certificate 1");
        let cert2 = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .expect("Failed to generate certificate 2");

        let pk1 = QuicNetworkManager::extract_public_key_from_cert(cert1.cert.der())
            .expect("Failed to extract pk1");
        let pk2 = QuicNetworkManager::extract_public_key_from_cert(cert2.cert.der())
            .expect("Failed to extract pk2");

        // Different certificates should have different public keys
        assert_ne!(pk1, pk2);
    }

    #[test]
    fn test_same_certificate_same_public_key() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .expect("Failed to generate certificate");

        let pk1 = QuicNetworkManager::extract_public_key_from_cert(cert.cert.der())
            .expect("Failed to extract pk1");
        let pk2 = QuicNetworkManager::extract_public_key_from_cert(cert.cert.der())
            .expect("Failed to extract pk2");

        // Same certificate should yield same public key
        assert_eq!(pk1, pk2);
    }

    #[test]
    fn test_ensure_local_certificate() {
        let mut manager = QuicNetworkManager::new();

        // Initially no certificate
        assert!(manager.local_cert_der.is_none());
        assert!(manager.local_key_der.is_none());
        assert!(manager.local_public_key.is_none());

        // Ensure certificate is created
        manager
            .ensure_local_certificate()
            .expect("Failed to ensure certificate");

        // Now should have certificate
        assert!(manager.local_cert_der.is_some());
        assert!(manager.local_key_der.is_some());
        assert!(manager.local_public_key.is_some());

        // Store references for comparison
        let cert_der = manager.local_cert_der.clone();
        let public_key = manager.local_public_key.clone();

        // Calling again should not change the certificate
        manager
            .ensure_local_certificate()
            .expect("Failed on second call");

        assert_eq!(manager.local_cert_der, cert_der);
        assert_eq!(manager.local_public_key, public_key);
    }

    // ========================================================================
    // NodePublicKey Tests
    // ========================================================================

    #[test]
    fn test_node_public_key_ordering() {
        let pk1 = NodePublicKey(vec![0x00, 0x01, 0x02]);
        let pk2 = NodePublicKey(vec![0x00, 0x01, 0x03]);
        let pk3 = NodePublicKey(vec![0x00, 0x02, 0x01]);

        // Test ordering
        assert!(pk1 < pk2);
        assert!(pk2 < pk3);
        assert!(pk1 < pk3);
    }

    #[test]
    fn test_node_public_key_equality() {
        let pk1 = NodePublicKey(vec![0x00, 0x01, 0x02]);
        let pk2 = NodePublicKey(vec![0x00, 0x01, 0x02]);
        let pk3 = NodePublicKey(vec![0x00, 0x01, 0x03]);

        assert_eq!(pk1, pk2);
        assert_ne!(pk1, pk3);
    }

    #[test]
    fn test_node_public_key_clone() {
        let pk1 = NodePublicKey(vec![0x00, 0x01, 0x02]);
        let pk2 = pk1.clone();

        assert_eq!(pk1, pk2);
    }

    // ========================================================================
    // sender_id Computation Tests
    // ========================================================================

    #[test]
    fn test_compute_local_party_id_no_local_key() {
        let manager = QuicNetworkManager::new();

        // Without local public key, compute_local_party_id should return None
        assert!(manager.compute_local_party_id().is_none());
    }

    #[test]
    fn test_compute_local_party_id_single_node() {
        let mut manager = QuicNetworkManager::new();
        manager
            .ensure_local_certificate()
            .expect("Failed to ensure certificate");

        // With only local node, sender_id should be 0
        let sender_id = manager.compute_local_party_id();
        assert_eq!(sender_id, Some(0));
    }

    #[test]
    fn test_compute_local_party_id_multiple_nodes() {
        let mut manager = QuicNetworkManager::new();
        manager
            .ensure_local_certificate()
            .expect("Failed to ensure certificate");

        // Add peer public keys that are lexicographically before and after local
        let pk_before = NodePublicKey(vec![0x00]); // Likely before any real key
        let pk_after = NodePublicKey(vec![0xFF; 1000]); // Likely after any real key

        manager.peer_public_keys.insert(1, pk_before);
        manager.peer_public_keys.insert(2, pk_after);

        // Compute sender_id
        let sender_id = manager
            .compute_local_party_id()
            .expect("Should compute sender_id");

        // Local key should be in the middle (position 1)
        // Since pk_before < local_pk < pk_after when sorted
        assert_eq!(sender_id, 1);
    }

    #[test]
    fn test_compute_local_party_id_deterministic_ordering() {
        // Create three managers and ensure they compute consistent sender_ids
        let mut manager1 = QuicNetworkManager::new();
        let mut manager2 = QuicNetworkManager::new();
        let mut manager3 = QuicNetworkManager::new();

        manager1.ensure_local_certificate().unwrap();
        manager2.ensure_local_certificate().unwrap();
        manager3.ensure_local_certificate().unwrap();

        let pk1 = manager1.local_public_key.clone().unwrap();
        let pk2 = manager2.local_public_key.clone().unwrap();
        let pk3 = manager3.local_public_key.clone().unwrap();

        // Simulate full connectivity - each manager knows about others
        manager1.peer_public_keys.insert(2, pk2.clone());
        manager1.peer_public_keys.insert(3, pk3.clone());

        manager2.peer_public_keys.insert(1, pk1.clone());
        manager2.peer_public_keys.insert(3, pk3.clone());

        manager3.peer_public_keys.insert(1, pk1.clone());
        manager3.peer_public_keys.insert(2, pk2.clone());

        // Compute sender_ids
        let id1 = manager1.compute_local_party_id().unwrap();
        let id2 = manager2.compute_local_party_id().unwrap();
        let id3 = manager3.compute_local_party_id().unwrap();

        // All sender_ids should be distinct and in range [0, 2]
        let mut ids = vec![id1, id2, id3];
        ids.sort();
        assert_eq!(ids, vec![0, 1, 2]);
    }

    #[test]
    fn test_sender_id_fallback() {
        let manager = QuicNetworkManager::new();

        // Without local certificate, compute_local_party_id() should return None
        assert!(manager.compute_local_party_id().is_none());

        // After getting a certificate, it should return Some
        let mut manager = QuicNetworkManager::new();
        manager.ensure_local_certificate().unwrap();
        assert!(manager.compute_local_party_id().is_some());
    }

    #[test]
    fn test_is_fully_connected() {
        let mut manager = QuicNetworkManager::new();

        // Not fully connected without local key
        assert!(!manager.is_fully_connected(3));

        manager.ensure_local_certificate().unwrap();

        // With local key only, need 0 peers for count=1
        assert!(manager.is_fully_connected(1));

        // For count=3, need 2 peers
        assert!(!manager.is_fully_connected(3));

        manager
            .peer_public_keys
            .insert(1, NodePublicKey(vec![0x01]));
        assert!(!manager.is_fully_connected(3)); // Still need 1 more

        manager
            .peer_public_keys
            .insert(2, NodePublicKey(vec![0x02]));
        assert!(manager.is_fully_connected(3)); // Now fully connected
    }

    // ========================================================================
    // Client Config Tests
    // ========================================================================

    #[test]
    fn test_create_client_config_for_client_role() {
        ensure_crypto_provider();
        let config = QuicNetworkManager::create_insecure_client_config(
            ClientType::Client,
            None,
            None,
            300_000,
        );
        assert!(config.is_ok());
    }

    #[test]
    fn test_create_client_config_for_server_role() {
        ensure_crypto_provider();
        let config = QuicNetworkManager::create_insecure_client_config(
            ClientType::Server,
            None,
            None,
            300_000,
        );
        assert!(config.is_ok());
    }

    #[test]
    fn test_create_client_config_with_certificate() {
        ensure_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .expect("Failed to generate certificate");
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.signing_key.serialize_der();

        let config = QuicNetworkManager::create_insecure_client_config(
            ClientType::Client,
            Some(&cert_der),
            Some(&key_der),
            300_000,
        );
        assert!(config.is_ok());
    }

    // ========================================================================
    // Server Config Tests
    // ========================================================================

    #[test]
    fn test_create_server_config() {
        ensure_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .expect("Failed to generate certificate");

        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.signing_key.serialize_der();

        let config = QuicNetworkManager::create_self_signed_server_config(
            &cert_der, &key_der, 300_000, false,
        );
        assert!(config.is_ok());
    }

    // ========================================================================
    // Idle Timeout Config Tests (STO-466)
    // ========================================================================

    #[test]
    fn test_idle_timeout_default_value() {
        let config = QuicNetworkConfig::default();
        assert_eq!(config.idle_timeout_ms, 300_000);
    }

    #[test]
    fn test_idle_timeout_validation_rejects_zero() {
        let config = QuicNetworkConfig {
            idle_timeout_ms: 0,
            ..Default::default()
        };
        assert_eq!(config.validate(), Err(QuicConfigError::InvalidIdleTimeout));
    }

    #[test]
    fn test_idle_timeout_custom_value_accepted() {
        let config = QuicNetworkConfig {
            idle_timeout_ms: 600_000, // 10 minutes
            ..Default::default()
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_idle_timeout_propagates_to_client_config() {
        ensure_crypto_provider();
        // Just verify it compiles and doesn't panic with a custom value
        let config = QuicNetworkManager::create_insecure_client_config(
            ClientType::Server,
            None,
            None,
            600_000,
        );
        assert!(config.is_ok());
    }

    #[test]
    fn test_idle_timeout_propagates_to_server_config() {
        ensure_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .expect("Failed to generate certificate");
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.signing_key.serialize_der();

        let config = QuicNetworkManager::create_self_signed_server_config(
            &cert_der, &key_der, 600_000, false,
        );
        assert!(config.is_ok());
    }

    // ========================================================================
    // NetEnvelope Tests
    // ========================================================================

    #[test]
    fn test_net_envelope_handshake_serialization() {
        let envelope = NetEnvelope::Handshake { id: 42 };
        let bytes = envelope.serialize();

        let deserialized = NetEnvelope::try_deserialize(&bytes).expect("Failed to deserialize");

        match deserialized {
            NetEnvelope::Handshake { id } => assert_eq!(id, 42),
            _ => panic!("Expected Handshake variant"),
        }
    }

    #[test]
    fn test_net_envelope_honeybadger_serialization() {
        let data = vec![1, 2, 3, 4, 5];
        let envelope = NetEnvelope::HoneyBadger(data.clone());
        let bytes = envelope.serialize();

        let deserialized = NetEnvelope::try_deserialize(&bytes).expect("Failed to deserialize");

        match deserialized {
            NetEnvelope::HoneyBadger(d) => assert_eq!(d, data),
            _ => panic!("Expected HoneyBadger variant"),
        }
    }

    // ========================================================================
    // QuicNetworkManager Integration Tests
    // ========================================================================

    #[test]
    fn test_manager_initialization() {
        let manager = QuicNetworkManager::new();

        assert!(manager.endpoint.is_none());
        assert!(manager.nodes.is_empty());
        assert!(manager.server_connections.is_empty());
        assert!(manager.client_connections.is_empty());
        assert!(manager.client_ids.is_empty());
        assert!(manager.local_cert_der.is_none());
        assert!(manager.local_key_der.is_none());
        assert!(manager.local_public_key.is_none());
        assert!(manager.peer_public_keys.is_empty());
    }

    #[test]
    fn test_send_hook_records_message_and_recipient_count() {
        let manager = QuicNetworkManager::new();
        let bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let recipients = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        manager.set_send_hook(Arc::new({
            let bytes = Arc::clone(&bytes);
            let recipients = Arc::clone(&recipients);
            move |message, recipient_count| {
                bytes.fetch_add(
                    message.len() * recipient_count,
                    std::sync::atomic::Ordering::Relaxed,
                );
                recipients.fetch_add(recipient_count, std::sync::atomic::Ordering::Relaxed);
            }
        }));

        manager.record_outbound_send(b"hello", 3);
        manager.record_outbound_send(b"ignored", 0);

        assert_eq!(bytes.load(std::sync::atomic::Ordering::Relaxed), 15);
        assert_eq!(recipients.load(std::sync::atomic::Ordering::Relaxed), 3);
    }

    #[test]
    fn test_manager_with_node_id() {
        let custom_id = 12345;
        let manager = QuicNetworkManager::with_node_id(custom_id);

        assert_eq!(manager.node_id, custom_id);
        assert_eq!(manager.get_node_id(), custom_id);
    }

    #[test]
    fn test_get_public_key() {
        let mut manager = QuicNetworkManager::new();

        // Initially no public key
        assert!(manager.get_public_key().is_none());

        manager.ensure_local_certificate().unwrap();

        // Now should have public key
        assert!(manager.get_public_key().is_some());
    }

    // ========================================================================
    // Async Integration Tests
    // ========================================================================

    #[tokio::test]
    async fn test_listen_creates_endpoint_and_certificate() {
        ensure_crypto_provider();
        let mut manager = QuicNetworkManager::new();

        // Listen on a random port
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        manager.listen(addr).await.expect("Failed to listen");

        // Should have endpoint now
        assert!(manager.endpoint.is_some());

        // Should have certificate
        assert!(manager.local_cert_der.is_some());
        assert!(manager.local_key_der.is_some());
        assert!(manager.local_public_key.is_some());
    }

    #[tokio::test]
    async fn test_loopback_installed_after_listen() {
        ensure_crypto_provider();
        let mut manager = QuicNetworkManager::new();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        manager.listen(addr).await.expect("Failed to listen");

        // Loopback should be installed
        assert!(manager.server_connections.contains_key(&manager.node_id));
    }

    #[tokio::test]
    async fn test_server_to_server_connection() {
        ensure_crypto_provider();
        // Explicitly disable peer authentication for dynamic test discovery.
        let mut server1 = QuicNetworkManager::with_node_id(1);
        server1.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;
        let mut server2 = QuicNetworkManager::with_node_id(2);
        server2.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;

        // Start listening on server1
        let addr1: SocketAddr = "127.0.0.1:0".parse().unwrap();
        server1
            .listen(addr1)
            .await
            .expect("Failed to start server1");

        // Get actual bound address
        let bound_addr = server1.endpoint.as_ref().unwrap().local_addr().unwrap();

        // Server2 connects to server1 as a server (ID is derived from public key)
        let conn_task = tokio::spawn(async move {
            let result = server2.connect_as_server(bound_addr).await;
            (server2, result)
        });

        // Server1 accepts the connection
        let accept_result = server1.accept().await;

        // Wait for connection task
        let (server2, connect_result) = conn_task.await.unwrap();

        // Both should succeed
        assert!(
            accept_result.is_ok(),
            "Accept failed: {:?}",
            accept_result.err()
        );
        assert!(
            connect_result.is_ok(),
            "Connect failed: {:?}",
            connect_result.err()
        );

        // Check that connections were stored with derived IDs
        // Server1 should have a connection to server2 (by server2's derived ID)
        let server2_derived_id = server2.local_derived_id();
        assert!(
            server1.server_connections.contains_key(&server2_derived_id),
            "server1 should have connection to server2 with derived ID {}",
            server2_derived_id
        );
    }

    #[tokio::test]
    async fn test_client_to_server_connection() {
        ensure_crypto_provider();
        // Explicitly use development mode for dynamic peer discovery. The
        // authenticated default requires both certificate keys to be provisioned.
        let mut server = QuicNetworkManager::with_node_id(1);
        server.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;
        let mut client = QuicNetworkManager::with_node_id(100);
        client.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;

        // Start listening on server
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        server.listen(addr).await.expect("Failed to start server");

        let bound_addr = server.endpoint.as_ref().unwrap().local_addr().unwrap();

        // Client connects to server (ID is derived from public key)
        let conn_task = tokio::spawn(async move {
            let result = client.connect_as_client(bound_addr).await;
            (client, result)
        });

        // Server accepts the connection
        let accept_result = server.accept().await;

        // Wait for connection task
        let (client, connect_result) = conn_task.await.unwrap();

        // Both should succeed
        assert!(
            accept_result.is_ok(),
            "Accept failed: {:?}",
            accept_result.err()
        );
        assert!(
            connect_result.is_ok(),
            "Connect failed: {:?}",
            connect_result.err()
        );

        // Check that server stored client connection with derived ID
        let client_derived_id = client.local_derived_id();
        assert!(
            server.client_connections.contains_key(&client_derived_id),
            "server should have client connection with derived ID {}",
            client_derived_id
        );
        assert!(server.client_ids.contains(&client_derived_id));
    }

    #[tokio::test]
    async fn test_same_client_certificate_keeps_both_physical_connections() {
        ensure_crypto_provider();
        let mut server = QuicNetworkManager::with_node_id(1);
        server.listen("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let address = server.endpoint.as_ref().unwrap().local_addr().unwrap();
        let server_key = server.get_public_key().unwrap().clone();

        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = identity.cert.der().to_vec();
        let key = identity.signing_key.serialize_der();
        let client_key = QuicNetworkManager::public_key_from_certificate_der(&cert).unwrap();
        server.add_allowed_client_certificate_public_key(client_key);
        let mut client_a = QuicNetworkManager::with_node_id(100);
        client_a
            .set_local_certificate_der(cert.clone(), key.clone())
            .unwrap();
        client_a.add_allowed_server_certificate_public_key(server_key.clone());
        let mut client_b = QuicNetworkManager::with_node_id(101);
        client_b.set_local_certificate_der(cert, key).unwrap();
        client_b.add_allowed_server_certificate_public_key(server_key);

        let connect_a = tokio::spawn(async move {
            client_a.connect_as_client(address).await.unwrap();
            client_a
        });
        server.accept().await.unwrap();
        let client_a = connect_a.await.unwrap();

        let connect_b = tokio::spawn(async move {
            client_b.connect_as_client(address).await.unwrap();
            client_b
        });
        server.accept().await.unwrap();
        let client_b = connect_b.await.unwrap();

        let client_id = client_a.local_derived_id();
        assert_eq!(client_id, client_b.local_derived_id());
        assert_eq!(server.client_connections.get(&client_id).unwrap().len(), 2);
        assert_eq!(server.get_all_client_connections().len(), 2);
    }

    #[tokio::test]
    async fn test_connection_role_from_alpn() {
        ensure_crypto_provider();
        let mut server = QuicNetworkManager::with_node_id(1);
        server.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;
        let mut client = QuicNetworkManager::with_node_id(100);
        client.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        server.listen(addr).await.expect("Failed to start server");

        let bound_addr = server.endpoint.as_ref().unwrap().local_addr().unwrap();

        let conn_task = tokio::spawn(async move { client.connect_as_client(bound_addr).await });

        let accept_result = server.accept().await.expect("Accept failed");
        let _connect_result = conn_task.await.unwrap().expect("Connect failed");

        // Server should see the connection as coming from a Client
        assert_eq!(accept_result.get_connection_role(), ClientType::Client);
    }

    #[tokio::test]
    async fn test_public_keys_exchanged_on_server_connection() {
        ensure_crypto_provider();
        let mut server1 = QuicNetworkManager::with_node_id(1);
        server1.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;
        let mut server2 = QuicNetworkManager::with_node_id(2);
        server2.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;

        // Both servers need to have their certificates generated
        let addr1: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:0".parse().unwrap();
        server1
            .listen(addr1)
            .await
            .expect("Failed to start server1");
        server2
            .listen(addr2)
            .await
            .expect("Failed to start server2");

        let bound_addr = server1.endpoint.as_ref().unwrap().local_addr().unwrap();

        let conn_task = tokio::spawn(async move {
            server2
                .connect_as_server(bound_addr)
                .await
                .expect("Connect failed");
            server2
        });

        let _accept_result = server1.accept().await.expect("Accept failed");
        let server2 = conn_task.await.unwrap();

        // Both servers should have their own local public keys
        assert!(server1.local_public_key.is_some());
        assert!(server2.local_public_key.is_some());

        // With mTLS, server1 should have server2's public key stored
        let server2_derived_id = server2.local_derived_id();
        assert!(
            server1.peer_public_keys.contains_key(&server2_derived_id),
            "server1 should have server2's public key stored"
        );
    }

    #[tokio::test]
    async fn test_reject_unknown_server_peer_does_not_store_public_key() {
        ensure_crypto_provider();

        // Peer authentication is required by default, so unknown peers fail.
        let mut server = QuicNetworkManager::with_node_id(1);
        assert!(server.network_config.peer_authentication.is_required());
        server
            .listen("127.0.0.1:0".parse().unwrap())
            .await
            .expect("Failed to start server");
        let server_addr = server.endpoint.as_ref().unwrap().local_addr().unwrap();

        // Connect as a server peer that is not in the listener's allowlist.
        let connect_task = tokio::spawn(async move {
            let mut unknown_peer = QuicNetworkManager::with_node_id(2);
            // Keep the initiator permissive so the listener's allowlist is the
            // side under test.
            unknown_peer.network_config.peer_authentication =
                PeerAuthenticationMode::DangerouslyDisabledForDevelopment;
            unknown_peer.connect_as_server(server_addr).await
        });

        let accept_result = server.accept().await;
        let _connect_result = connect_task
            .await
            .expect("Unknown peer connect task should not panic");

        assert!(
            accept_result.is_err(),
            "accept() should reject unknown peer"
        );
        let err = accept_result.unwrap_err();
        assert!(
            err.contains("no trusted server certificate public keys"),
            "Expected fail-closed trust configuration error, got: {}",
            err
        );

        // Regression guard: rejected peers must not poison consensus key state.
        let leaked_peer_ids: Vec<PartyId> = server
            .peer_public_keys
            .iter()
            .map(|entry| *entry.key())
            .collect();
        assert!(
            leaked_peer_ids.is_empty(),
            "Rejected peer keys leaked into map: {:?}",
            leaked_peer_ids
        );
    }

    #[tokio::test]
    async fn test_certificate_public_key_allowlist_accepts_allowed_peer() {
        ensure_crypto_provider();

        let mut server = QuicNetworkManager::with_node_id(1);
        let mut client = QuicNetworkManager::with_node_id(2);
        server
            .ensure_local_certificate()
            .expect("server certificate generation should succeed");
        let server_key = server
            .get_public_key()
            .expect("server should have a public key")
            .clone();
        client
            .ensure_local_certificate()
            .expect("client certificate generation should succeed");
        let client_key = client
            .get_public_key()
            .expect("client should have a public key")
            .clone();

        server.add_allowed_server_certificate_public_key(client_key.clone());
        client.add_allowed_server_certificate_public_key(server_key);
        server
            .listen("127.0.0.1:0".parse().unwrap())
            .await
            .expect("server listen should succeed");
        let server_addr = server.endpoint.as_ref().unwrap().local_addr().unwrap();

        let connect_task = tokio::spawn(async move {
            let result = client.connect_as_server(server_addr).await;
            (client, result)
        });

        let accept_result = server.accept().await;
        let (client, connect_result) = connect_task
            .await
            .expect("allowed peer connect task should not panic");

        assert!(
            accept_result.is_ok(),
            "allowed peer should be accepted: {:?}",
            accept_result.err()
        );
        assert!(
            connect_result.is_ok(),
            "allowed peer should connect: {:?}",
            connect_result.err()
        );
        assert!(
            server
                .peer_public_keys
                .contains_key(&client.local_derived_id()),
            "allowed peer key should be stored"
        );
        assert_eq!(
            server
                .peer_public_keys
                .get(&client.local_derived_id())
                .map(|entry| entry.clone()),
            Some(client_key)
        );
    }

    #[tokio::test]
    async fn test_certificate_public_key_allowlist_rejects_unlisted_peer() {
        ensure_crypto_provider();

        let mut server = QuicNetworkManager::with_node_id(1);
        server.add_allowed_server_certificate_public_key(NodePublicKey(vec![0xAA, 0xBB, 0xCC]));
        server
            .listen("127.0.0.1:0".parse().unwrap())
            .await
            .expect("server listen should succeed");
        let server_addr = server.endpoint.as_ref().unwrap().local_addr().unwrap();

        let connect_task = tokio::spawn(async move {
            let mut unlisted_peer = QuicNetworkManager::with_node_id(2);
            unlisted_peer.network_config.peer_authentication =
                PeerAuthenticationMode::DangerouslyDisabledForDevelopment;
            unlisted_peer.connect_as_server(server_addr).await
        });

        let accept_result = server.accept().await;
        let _connect_result = connect_task
            .await
            .expect("unlisted peer connect task should not panic");

        assert!(accept_result.is_err(), "unlisted peer should be rejected");
        let err = accept_result.unwrap_err();
        assert!(
            err.contains("not authorized for the server role"),
            "Expected allowlist rejection, got: {}",
            err
        );
        assert!(
            server.peer_public_keys.is_empty(),
            "rejected peer key should not be stored"
        );
    }

    #[tokio::test]
    async fn test_certificate_public_key_allowlist_rejects_unlisted_server_on_connect() {
        ensure_crypto_provider();

        let mut server = QuicNetworkManager::with_node_id(1);
        server
            .listen("127.0.0.1:0".parse().unwrap())
            .await
            .expect("server listen should succeed");
        let server_addr = server.endpoint.as_ref().unwrap().local_addr().unwrap();

        let mut client = QuicNetworkManager::with_node_id(2);
        client.add_allowed_server_certificate_public_key(NodePublicKey(vec![0x11, 0x22, 0x33]));

        let accept_task = tokio::spawn(async move { server.accept().await });
        let connect_result = client.connect_as_client(server_addr).await;
        let _accept_result = accept_task
            .await
            .expect("server accept task should not panic");

        assert!(
            connect_result.is_err(),
            "client should reject unlisted server certificate public key"
        );
        let err = connect_result.unwrap_err();
        assert!(
            err.contains("not in allowlist"),
            "Expected allowlist rejection, got: {}",
            err
        );
        assert!(
            client.peer_public_keys.is_empty(),
            "rejected server key should not be stored"
        );
    }

    #[test]
    fn test_authenticated_tls_with_empty_allowlist_fails_closed() {
        let mut manager = QuicNetworkManager::new();
        let peer_key = NodePublicKey(vec![0x01, 0x02, 0x03]);

        let err = manager
            .verify_peer_public_key_allowed(Some(&peer_key), ClientType::Server, "test connection")
            .expect_err("authenticated TLS must reject peers when no trusted keys are configured");
        assert!(
            err.contains("no trusted server certificate public keys"),
            "unexpected fail-closed error: {}",
            err
        );

        manager.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;
        assert!(
            manager
                .verify_peer_public_key_allowed(
                    Some(&peer_key),
                    ClientType::Server,
                    "test connection",
                )
                .is_ok(),
            "explicit development mode should permit dynamic peer discovery"
        );
    }

    #[test]
    fn test_certificate_public_key_authorization_is_role_specific() {
        let mut manager = QuicNetworkManager::new();
        let client_key = NodePublicKey(vec![0x01, 0x02, 0x03]);
        let server_key = NodePublicKey(vec![0x04, 0x05, 0x06]);

        manager.add_allowed_client_certificate_public_key(client_key.clone());
        manager.add_allowed_server_certificate_public_key(server_key);

        assert!(manager
            .verify_peer_public_key_allowed(
                Some(&client_key),
                ClientType::Client,
                "client connection",
            )
            .is_ok());
        let err = manager
            .verify_peer_public_key_allowed(
                Some(&client_key),
                ClientType::Server,
                "server connection",
            )
            .expect_err("a client-authorized key must not acquire the server role");
        assert!(
            err.contains("not authorized for the server role"),
            "unexpected cross-role rejection: {}",
            err
        );
        assert!(manager.has_server_certificate_public_key_allowlist());
        assert!(manager.has_client_certificate_public_key_allowlist());
    }

    #[tokio::test]
    async fn test_default_outbound_tls_rejects_empty_allowlist() {
        ensure_crypto_provider();

        let mut server = QuicNetworkManager::with_node_id(1);
        server.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;
        server
            .listen("127.0.0.1:0".parse().unwrap())
            .await
            .expect("server listen should succeed");
        let server_addr = server.endpoint.as_ref().unwrap().local_addr().unwrap();
        let accept_task = tokio::spawn(async move { server.accept().await });

        let mut client = QuicNetworkManager::with_node_id(2);
        assert!(client.network_config.peer_authentication.is_required());
        let err = client
            .connect_as_server(server_addr)
            .await
            .expect_err("the authenticated default must reject an empty trust roster");
        assert!(
            err.contains("no trusted peer certificate public keys"),
            "unexpected TLS trust error: {}",
            err
        );
        assert!(
            client.peer_public_keys.is_empty(),
            "a peer rejected during TLS must not enter identity state"
        );

        let _ = tokio::time::timeout(Duration::from_secs(1), accept_task).await;
    }

    #[tokio::test]
    async fn test_connect_with_fallback_rejects_allowlisted_peer_with_wrong_identity() {
        ensure_crypto_provider();

        // The intended and attacking peers are both globally trusted. The
        // direct address is maliciously substituted to point at the attacker.
        let mut intended_peer = QuicNetworkManager::with_node_id(1);
        intended_peer
            .ensure_local_certificate()
            .expect("intended peer certificate generation should succeed");
        let intended_key = intended_peer
            .get_public_key()
            .expect("intended peer should expose its key")
            .clone();

        let mut attacker = QuicNetworkManager::with_node_id(2);
        attacker
            .ensure_local_certificate()
            .expect("attacker certificate generation should succeed");
        let attacker_key = attacker
            .get_public_key()
            .expect("attacker should expose its key")
            .clone();

        let mut connector = QuicNetworkManager::with_node_id(3);
        connector
            .ensure_local_certificate()
            .expect("connector certificate generation should succeed");
        let connector_key = connector
            .get_public_key()
            .expect("connector should expose its key")
            .clone();

        connector.set_allowed_server_certificate_public_keys(vec![
            intended_key.clone(),
            attacker_key.clone(),
        ]);
        attacker.add_allowed_server_certificate_public_key(connector_key);
        attacker
            .listen("127.0.0.1:0".parse().unwrap())
            .await
            .expect("attacker listen should succeed");
        let attacker_addr = attacker.endpoint.as_ref().unwrap().local_addr().unwrap();

        let accept_task = tokio::spawn(async move { attacker.accept().await });
        let result = connector
            .connect_with_fallback(intended_key.derive_id(), Some(attacker_addr), None)
            .await;

        assert!(
            result.is_err(),
            "an allowlisted peer must not impersonate the requested peer"
        );
        assert!(
            !connector
                .peer_public_keys
                .contains_key(&attacker_key.derive_id()),
            "the impersonating peer key must not be stored"
        );

        // The connector closes as soon as the identity mismatch is detected.
        // Bound the peer-side cleanup so this regression test cannot hang.
        let _ = tokio::time::timeout(Duration::from_secs(1), accept_task).await;
    }

    #[tokio::test]
    async fn test_send_receive_after_connection() {
        ensure_crypto_provider();
        let mut server = QuicNetworkManager::with_node_id(1);
        server.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;
        let mut client = QuicNetworkManager::with_node_id(100);
        client.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        server.listen(addr).await.expect("Failed to start server");

        let bound_addr = server.endpoint.as_ref().unwrap().local_addr().unwrap();

        let conn_task = tokio::spawn(async move {
            let conn = client
                .connect_as_client(bound_addr)
                .await
                .expect("Connect failed");
            (client, conn)
        });

        let server_conn = server.accept().await.expect("Accept failed");
        let (_client, client_conn) = conn_task.await.unwrap();

        // Test sending from client to server
        let test_data = b"Hello, server!";
        client_conn.send(test_data).await.expect("Send failed");

        let received = server_conn.receive().await.expect("Receive failed");
        assert_eq!(received, test_data);

        // Test sending from server to client
        let response_data = b"Hello, client!";
        server_conn
            .send(response_data)
            .await
            .expect("Send response failed");

        let received_response = client_conn
            .receive()
            .await
            .expect("Receive response failed");
        assert_eq!(received_response, response_data);
    }

    #[tokio::test]
    async fn test_local_derived_id() {
        ensure_crypto_provider();
        let mut manager = QuicNetworkManager::new();

        // Before certificate generation, local_derived_id should return node_id
        let initial_id = manager.local_derived_id();
        assert_eq!(initial_id, manager.node_id);

        // After certificate generation
        manager.ensure_local_certificate().unwrap();

        // Now local_derived_id should return derived ID from public key
        let derived_id = manager.local_derived_id();
        let expected_id = manager.local_public_key.as_ref().unwrap().derive_id();
        assert_eq!(derived_id, expected_id);
    }

    #[test]
    fn test_node_public_key_derive_id() {
        let pk1 = NodePublicKey(vec![0x00, 0x01, 0x02]);
        let pk2 = NodePublicKey(vec![0x00, 0x01, 0x02]);
        let pk3 = NodePublicKey(vec![0x00, 0x01, 0x03]);

        // Same public key should derive same ID
        assert_eq!(pk1.derive_id(), pk2.derive_id());

        // Different public keys should derive different IDs
        assert_ne!(pk1.derive_id(), pk3.derive_id());
    }

    #[test]
    fn test_node_public_key_derive_id_deterministic() {
        let pk = NodePublicKey(vec![
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        ]);

        // Multiple calls should return the same ID
        let id1 = pk.derive_id();
        let id2 = pk.derive_id();
        let id3 = pk.derive_id();

        assert_eq!(id1, id2);
        assert_eq!(id2, id3);
    }

    #[test]
    fn test_get_sorted_public_keys() {
        ensure_crypto_provider();
        let mut manager = QuicNetworkManager::new();
        manager.ensure_local_certificate().unwrap();

        // Create some peer public keys (manually sorted in reverse to test sorting)
        let pk_c = NodePublicKey(vec![0x03, 0x01, 0x02]);
        let pk_b = NodePublicKey(vec![0x02, 0x01, 0x02]);
        let pk_a = NodePublicKey(vec![0x01, 0x01, 0x02]);

        manager
            .peer_public_keys
            .insert(pk_c.derive_id(), pk_c.clone());
        manager
            .peer_public_keys
            .insert(pk_b.derive_id(), pk_b.clone());
        manager
            .peer_public_keys
            .insert(pk_a.derive_id(), pk_a.clone());

        let sorted = manager.get_sorted_public_keys();

        // Should have 4 keys (local + 3 peers)
        assert_eq!(sorted.len(), 4);

        // Keys should be sorted lexicographically
        for i in 1..sorted.len() {
            assert!(sorted[i - 1].0 < sorted[i].0, "Keys should be sorted");
        }
    }

    #[test]
    fn test_get_public_key_for_party_id() {
        ensure_crypto_provider();
        let mut manager = QuicNetworkManager::new();
        manager.ensure_local_certificate().unwrap();

        // Add a peer with a known public key
        let peer_pk = NodePublicKey(vec![0xFF, 0xFF, 0xFF]); // Will sort after local key
        manager
            .peer_public_keys
            .insert(peer_pk.derive_id(), peer_pk.clone());

        // Get the sorted keys to determine expected order
        let sorted = manager.get_sorted_public_keys();
        assert_eq!(sorted.len(), 2);

        // sender_id 0 should be the first in sorted order
        let pk0 = manager.get_public_key_for_party_id(0).unwrap();
        assert_eq!(pk0, sorted[0]);

        // sender_id 1 should be the second in sorted order
        let pk1 = manager.get_public_key_for_party_id(1).unwrap();
        assert_eq!(pk1, sorted[1]);

        // sender_id 2 should be None (out of range)
        assert!(manager.get_public_key_for_party_id(2).is_none());
    }

    #[test]
    fn test_get_party_id_for_public_key() {
        ensure_crypto_provider();
        let mut manager = QuicNetworkManager::new();
        manager.ensure_local_certificate().unwrap();

        // Add peers with known public keys
        let peer_pk1 = NodePublicKey(vec![0x00, 0x00, 0x01]);
        let peer_pk2 = NodePublicKey(vec![0xFF, 0xFF, 0xFF]);
        manager
            .peer_public_keys
            .insert(peer_pk1.derive_id(), peer_pk1.clone());
        manager
            .peer_public_keys
            .insert(peer_pk2.derive_id(), peer_pk2.clone());

        // Get sorted keys
        let sorted = manager.get_sorted_public_keys();
        assert_eq!(sorted.len(), 3);

        // Each key should map to its position in the sorted list
        for (expected_id, pk) in sorted.iter().enumerate() {
            let actual_id = manager.get_party_id_for_public_key(pk).unwrap();
            assert_eq!(
                actual_id, expected_id,
                "sender_id should match position in sorted list"
            );
        }

        // Unknown public key should return None
        let unknown_pk = NodePublicKey(vec![0xAA, 0xBB, 0xCC]);
        assert!(manager.get_party_id_for_public_key(&unknown_pk).is_none());
    }

    #[test]
    fn test_party_count() {
        ensure_crypto_provider();
        let mut manager = QuicNetworkManager::new();

        // Initially no parties (no certificate)
        assert_eq!(manager.party_count(), 0);

        // After generating certificate, we have 1 party (self)
        manager.ensure_local_certificate().unwrap();
        assert_eq!(manager.party_count(), 1);

        // Add peers
        let pk1 = NodePublicKey(vec![0x01]);
        let pk2 = NodePublicKey(vec![0x02]);
        manager.peer_public_keys.insert(pk1.derive_id(), pk1);
        assert_eq!(manager.party_count(), 2);

        manager.peer_public_keys.insert(pk2.derive_id(), pk2);
        assert_eq!(manager.party_count(), 3);
    }

    #[tokio::test]
    async fn test_sender_ids_are_sequential_0_to_n() {
        ensure_crypto_provider();

        // Explicitly disable peer authentication for dynamic test discovery.
        let mut server1 = QuicNetworkManager::with_node_id(1);
        server1.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;
        let mut server2 = QuicNetworkManager::with_node_id(2);
        server2.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;

        // Start listening (generates certificates)
        let addr1: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:0".parse().unwrap();
        server1
            .listen(addr1)
            .await
            .expect("Failed to start server1");
        server2
            .listen(addr2)
            .await
            .expect("Failed to start server2");

        let bound_addr = server1.endpoint.as_ref().unwrap().local_addr().unwrap();

        // Connect server2 to server1
        let conn_task = tokio::spawn(async move {
            server2
                .connect_as_server(bound_addr)
                .await
                .expect("Connect failed");
            server2
        });

        let _accept = server1.accept().await.expect("Accept failed");
        let server2 = conn_task.await.unwrap();

        // Both should now have 2 parties
        assert_eq!(server1.party_count(), 2);
        assert_eq!(server2.party_count(), 2);

        // Sender IDs should be 0 and 1
        let server1_sender_id = server1.compute_local_party_id().unwrap();
        let server2_sender_id = server2.compute_local_party_id().unwrap();

        // One should be 0, the other should be 1
        assert!(server1_sender_id == 0 || server1_sender_id == 1);
        assert!(server2_sender_id == 0 || server2_sender_id == 1);
        assert_ne!(
            server1_sender_id, server2_sender_id,
            "Sender IDs should be different"
        );

        // Verify the IDs are consistent across both servers
        // Both servers should agree on who is 0 and who is 1
        let server1_pk = server1.local_public_key.clone().unwrap();
        let server2_pk = server2.local_public_key.clone().unwrap();

        // From server1's perspective
        let s1_id_for_s1 = server1.get_party_id_for_public_key(&server1_pk).unwrap();
        let s1_id_for_s2 = server1.get_party_id_for_public_key(&server2_pk).unwrap();

        // From server2's perspective
        let s2_id_for_s1 = server2.get_party_id_for_public_key(&server1_pk).unwrap();
        let s2_id_for_s2 = server2.get_party_id_for_public_key(&server2_pk).unwrap();

        // Both should agree on sender IDs
        assert_eq!(
            s1_id_for_s1, s2_id_for_s1,
            "Both servers should agree on server1's sender_id"
        );
        assert_eq!(
            s1_id_for_s2, s2_id_for_s2,
            "Both servers should agree on server2's sender_id"
        );
    }

    // ========================================================================
    // Happy Path Tests
    // ========================================================================

    #[tokio::test]
    async fn test_loopback_send_receive() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
        let conn = LoopbackPeerConnection::new(addr, None);

        conn.send(b"hello").await.expect("Send failed");
        let received = conn.receive().await.expect("Receive failed");
        assert_eq!(received, b"hello");
    }

    #[tokio::test]
    async fn test_loopback_multiple_messages() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
        let conn = LoopbackPeerConnection::new(addr, None);

        conn.send(b"first").await.expect("Send first failed");
        conn.send(b"second").await.expect("Send second failed");
        conn.send(b"third").await.expect("Send third failed");

        let r1 = conn.receive().await.expect("Receive first failed");
        let r2 = conn.receive().await.expect("Receive second failed");
        let r3 = conn.receive().await.expect("Receive third failed");

        assert_eq!(r1, b"first");
        assert_eq!(r2, b"second");
        assert_eq!(r3, b"third");
    }

    #[test]
    fn test_framing_round_trip() {
        let original = b"round trip data";
        let framed = LoopbackPeerConnection::frame_message(original);
        let unframed = LoopbackPeerConnection::unframe_message(framed).expect("Unframe failed");
        assert_eq!(unframed, original);
    }

    #[test]
    fn test_loopback_remote_address() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
        let conn = LoopbackPeerConnection::new(addr, None);
        assert_eq!(conn.remote_address(), addr);
    }

    #[test]
    fn test_loopback_connection_role() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
        let conn = LoopbackPeerConnection::new(addr, None);
        assert_eq!(conn.get_connection_role(), ClientType::Server);
    }

    #[test]
    fn test_loopback_party_id() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
        let conn = LoopbackPeerConnection::new(addr, Some(42));
        assert_eq!(conn.remote_party_id(), Some(42));
    }

    #[test]
    fn test_loopback_set_party_id() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
        let conn = LoopbackPeerConnection::new(addr, None);
        assert_eq!(conn.remote_party_id(), None);

        conn.set_remote_party_id(99);
        assert_eq!(conn.remote_party_id(), Some(99));
    }

    // ========================================================================
    // Semi-Honest Tests
    // ========================================================================

    #[tokio::test]
    async fn test_loopback_send_empty_message() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
        let conn = LoopbackPeerConnection::new(addr, None);

        conn.send(&[]).await.expect("Send empty failed");
        let received = conn.receive().await.expect("Receive empty failed");
        assert!(received.is_empty());
    }

    #[tokio::test]
    async fn test_loopback_send_after_close() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
        let conn = LoopbackPeerConnection::new(addr, None);

        conn.close().await.expect("Close failed");
        let result = conn.send(b"should fail").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_loopback_state_after_close() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
        let conn = LoopbackPeerConnection::new(addr, None);

        assert_eq!(conn.state().await, ConnectionState::Connected);
        assert!(conn.is_connected().await);

        conn.close().await.expect("Close failed");
        assert_eq!(conn.state().await, ConnectionState::Closed);
        assert!(!conn.is_connected().await);
    }

    #[tokio::test]
    async fn test_loopback_receive_after_close() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
        let conn = LoopbackPeerConnection::new(addr, None);

        conn.close().await.expect("Close failed");
        let result = conn.receive().await;
        assert!(result.is_err(), "receive after close should fail");
    }

    // ========================================================================
    // Malicious / Framing Error Tests
    // ========================================================================

    #[test]
    fn test_unframe_message_too_short() {
        let result = LoopbackPeerConnection::unframe_message(vec![0, 0]);
        assert!(result.is_err());
        match result.unwrap_err() {
            ConnectionError::FramingError(_) => {} // expected
            other => panic!("Expected FramingError, got: {:?}", other),
        }
    }

    #[test]
    fn test_unframe_message_wrong_length() {
        // Header says length is 10, but only 5 bytes of data follow
        let mut data = Vec::new();
        data.extend_from_slice(&10u32.to_be_bytes());
        data.extend_from_slice(&[1, 2, 3, 4, 5]);

        let result = LoopbackPeerConnection::unframe_message(data);
        assert!(result.is_err());
        match result.unwrap_err() {
            ConnectionError::FramingError(_) => {} // expected
            other => panic!("Expected FramingError, got: {:?}", other),
        }
    }

    #[test]
    fn test_unframe_message_empty() {
        let result = LoopbackPeerConnection::unframe_message(vec![]);
        assert!(result.is_err());
        match result.unwrap_err() {
            ConnectionError::FramingError(_) => {} // expected
            other => panic!("Expected FramingError, got: {:?}", other),
        }
    }

    // ========================================================================
    // Framing security: incremental receive bounds memory
    // ========================================================================
    // recv_framed_message reads a 4-byte length header then drains the payload
    // in RECV_CHUNK_SIZE (64 KiB) increments, seeding the buffer with only
    // `len.min(RECV_CHUNK_SIZE)` of capacity. A spoofed header claiming a huge
    // payload therefore cannot trigger a large up-front allocation — memory
    // grows only as real bytes arrive, and a peer that sends the header but no
    // data pins at most ~64 KiB until the stream times out. MAX_MESSAGE_SIZE is
    // now a generous sanity ceiling (not a tight DoS cap), sized to admit large
    // legitimate payloads such as a fully-unrolled MPC program upload.

    #[test]
    fn test_max_message_size_admits_large_programs() {
        // MAX_MESSAGE_SIZE must comfortably exceed the largest framed payload we
        // emit (a fully-unrolled MPC circuit is ~40 MB), while staying well
        // under u32::MAX so the 4-byte length prefix never truncates.
        let max_message_size = std::hint::black_box(MAX_MESSAGE_SIZE);
        assert!(
            max_message_size >= 256 * 1024 * 1024,
            "MAX_MESSAGE_SIZE must admit large program uploads (>=256 MiB), got {max_message_size}"
        );
        assert!(
            max_message_size < u32::MAX as usize,
            "MAX_MESSAGE_SIZE must fit in the u32 length prefix"
        );
        // The real DoS bound is the incremental receive, not this ceiling:
        // initial allocation is capped at RECV_CHUNK_SIZE regardless of len.
        assert_eq!(RECV_CHUNK_SIZE, 64 * 1024);
    }

    #[test]
    fn test_recv_chunk_size_limits_initial_allocation() {
        // recv_framed_message now reads in RECV_CHUNK_SIZE chunks (64 KiB).
        // Initial Vec::with_capacity is capped at RECV_CHUNK_SIZE even for
        // larger declared payloads — memory only grows as data arrives.
        assert_eq!(RECV_CHUNK_SIZE, 64 * 1024);
        const {
            assert!(
                RECV_CHUNK_SIZE < MAX_MESSAGE_SIZE,
                "Chunk size must be smaller than max message size"
            );
        }
    }

    #[test]
    fn test_framing_rejects_oversized_header() {
        // A 4-byte header claiming > MAX_MESSAGE_SIZE must be rejected.
        // With the old 100MB limit, an attacker could request enormous allocs.
        let oversized: u32 = (MAX_MESSAGE_SIZE as u32) + 1;
        let mut spoofed_frame = Vec::with_capacity(4);
        spoofed_frame.extend_from_slice(&oversized.to_be_bytes());
        let result = LoopbackPeerConnection::unframe_message(spoofed_frame);
        assert!(
            result.is_err(),
            "Frames claiming > MAX_MESSAGE_SIZE must be rejected"
        );
    }

    // ========================================================================
    // Security Reproducer: TLS cert verification bypass
    // ========================================================================

    #[test]
    fn test_client_auth_mandatory_when_peer_authentication_is_required() {
        ensure_crypto_provider();
        let verifier = SkipClientVerification::new(true);
        assert!(
            verifier.client_auth_mandatory(),
            "client authentication must be mandatory in required mode"
        );
    }

    #[test]
    fn test_client_auth_optional_in_insecure_development_mode() {
        ensure_crypto_provider();
        let verifier = SkipClientVerification::new(false);
        assert!(
            !verifier.client_auth_mandatory(),
            "client authentication may be optional only in insecure development mode"
        );
    }

    #[test]
    fn test_server_config_with_required_authentication_requires_client_cert() {
        ensure_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert gen");
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.signing_key.serialize_der();

        // Required peer authentication must produce a valid server config.
        let config = QuicNetworkManager::create_self_signed_server_config(
            &cert_der, &key_der, 300_000, true,
        );
        assert!(
            config.is_ok(),
            "server config with required peer authentication must succeed"
        );
    }

    #[test]
    fn test_server_config_with_insecure_development_authentication_is_valid() {
        ensure_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert gen");
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.signing_key.serialize_der();

        let config = QuicNetworkManager::create_self_signed_server_config(
            &cert_der, &key_der, 300_000, false,
        );
        assert!(
            config.is_ok(),
            "server config with insecure development authentication must succeed"
        );
    }

    #[test]
    fn test_framing_empty_data() {
        let framed = LoopbackPeerConnection::frame_message(&[]);
        assert_eq!(framed, vec![0, 0, 0, 0]);

        let unframed =
            LoopbackPeerConnection::unframe_message(framed).expect("Unframe empty failed");
        assert!(unframed.is_empty());
    }

    // ========================================================================
    // Concurrency Tests
    // ========================================================================

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_concurrent_sends() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
        let conn = Arc::new(LoopbackPeerConnection::new(addr, None));

        // Spawn senders and a receiver concurrently to exercise actual contention
        let conn_recv = conn.clone();
        let receiver = tokio::spawn(async move {
            let mut received_values = Vec::new();
            for _ in 0..10 {
                let data = conn_recv
                    .receive()
                    .await
                    .expect("Concurrent receive failed");
                assert_eq!(data.len(), 1);
                received_values.push(data[0]);
            }
            received_values
        });

        let mut send_handles = Vec::new();
        for i in 0u8..10 {
            let conn_clone = conn.clone();
            let handle = tokio::spawn(async move {
                conn_clone.send(&[i]).await.expect("Concurrent send failed");
            });
            send_handles.push(handle);
        }

        for handle in send_handles {
            handle.await.expect("Task panicked");
        }

        let mut received_values = receiver.await.expect("Receiver panicked");
        received_values.sort();
        assert_eq!(received_values, (0u8..10).collect::<Vec<_>>());
    }

    // ========================================================================
    // Connection Error Display Tests
    // ========================================================================

    #[test]
    fn test_connection_error_display_contains_inner_message() {
        // Verify Display output includes the inner message for each variant
        let display_lost = format!(
            "{}",
            ConnectionError::ConnectionLost("peer gone".to_string())
        );
        assert!(
            display_lost.contains("peer gone"),
            "ConnectionLost should contain inner msg, got: {}",
            display_lost
        );

        let display_send = format!("{}", ConnectionError::SendFailed("write err".to_string()));
        assert!(
            display_send.contains("write err"),
            "SendFailed should contain inner msg, got: {}",
            display_send
        );

        let display_recv = format!("{}", ConnectionError::ReceiveFailed("read err".to_string()));
        assert!(
            display_recv.contains("read err"),
            "ReceiveFailed should contain inner msg, got: {}",
            display_recv
        );

        let display_frame = format!("{}", ConnectionError::FramingError("bad frame".to_string()));
        assert!(
            display_frame.contains("bad frame"),
            "FramingError should contain inner msg, got: {}",
            display_frame
        );

        let display_init = format!(
            "{}",
            ConnectionError::InitializationFailed("init err".to_string())
        );
        assert!(
            display_init.contains("init err"),
            "InitializationFailed should contain inner msg, got: {}",
            display_init
        );

        let display_state = format!(
            "{}",
            ConnectionError::InvalidState(ConnectionState::Disconnected)
        );
        assert!(
            !display_state.is_empty(),
            "InvalidState should produce non-empty display"
        );

        let display_closed = format!("{}", ConnectionError::StreamClosed);
        assert!(
            !display_closed.is_empty(),
            "StreamClosed should produce non-empty display"
        );
    }

    #[test]
    fn test_connection_error_to_string() {
        let error = ConnectionError::SendFailed("test".to_string());
        let s: String = error.into();
        assert!(
            s.contains("test"),
            "From<ConnectionError> for String should contain inner msg"
        );
    }

    // ========================================================================
    // Race Condition Reproduction Tests (STO-479, STO-478, STO-481)
    // ========================================================================

    /// STO-768 regression: a peer that stops consuming QUIC writes must not be
    /// able to make the per-peer outbound queue retain messages without bound.
    /// Queue saturation must fail fast, and delivery must resume after the peer
    /// becomes writable again.
    #[tokio::test]
    async fn test_sto_768_stalled_peer_has_bounded_outbound_queue() {
        const EXPECTED_QUEUE_CAPACITY: usize = OUTBOUND_QUEUE_CAPACITY;

        let mut manager = QuicNetworkManager::with_node_id(7);
        let local_key = NodePublicKey(vec![0]);
        let peer_key = NodePublicKey(vec![1]);
        let peer_id = peer_key.derive_id();
        manager.local_public_key = Some(local_key);
        manager.peer_public_keys.insert(peer_id, peer_key);

        let peer = Arc::new(StalledPeerConnection::new());
        manager
            .server_connections
            .insert(peer_id, Arc::clone(&peer) as Arc<dyn PeerConnection>);

        assert_eq!(manager.send(1, b"first").await, Ok(5));
        tokio::time::timeout(Duration::from_secs(1), peer.send_started.acquire())
            .await
            .expect("outbound drainer did not start")
            .expect("send-start semaphore closed")
            .forget();

        for _ in 0..EXPECTED_QUEUE_CAPACITY {
            assert_eq!(manager.send(1, b"queued").await, Ok(6));
        }

        let overflow = tokio::time::timeout(
            Duration::from_millis(100),
            manager.send(1, b"must-not-be-retained"),
        )
        .await
        .expect("queue saturation blocked the caller instead of failing fast");
        assert_eq!(overflow, Err(NetworkError::SendError));

        let broadcast_overflow = tokio::time::timeout(
            Duration::from_millis(100),
            manager.broadcast(b"broadcast-must-not-be-retained"),
        )
        .await
        .expect("broadcast queue saturation blocked the caller instead of failing fast");
        assert_eq!(broadcast_overflow, Ok(0));

        peer.block_sends.store(false, Ordering::Release);
        peer.release_send.add_permits(1);
        tokio::time::timeout(Duration::from_secs(1), async {
            while peer.sent.load(Ordering::Acquire) < EXPECTED_QUEUE_CAPACITY + 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("queued messages did not drain after the peer resumed");

        assert_eq!(manager.send(1, b"healthy").await, Ok(7));
        tokio::time::timeout(Duration::from_secs(1), async {
            while peer.sent.load(Ordering::Acquire) < EXPECTED_QUEUE_CAPACITY + 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("healthy delivery did not resume after backpressure cleared");
    }

    /// STO-479 stress test: Race send() and close() concurrently on a QUIC
    /// connection to verify state doesn't get corrupted.
    ///
    /// The TOCTOU window (state check released before stream lock acquired)
    /// was not reproducible in testing (0/500+ iterations), but we keep this
    /// stress test as a canary for future regressions.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_sto_479_send_close_no_state_corruption() {
        ensure_crypto_provider();

        let mut server = QuicNetworkManager::with_node_id(1);
        server.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        server.listen(addr).await.expect("Failed to start server");
        let bound_addr = server.endpoint.as_ref().unwrap().local_addr().unwrap();

        let iterations = 50;

        for _ in 0..iterations {
            let mut fresh_client = QuicNetworkManager::with_node_id(200);
            fresh_client.network_config.peer_authentication =
                PeerAuthenticationMode::DangerouslyDisabledForDevelopment;
            let conn_task = tokio::spawn(async move {
                let conn = fresh_client
                    .connect_as_client(bound_addr)
                    .await
                    .expect("Connect failed");
                (fresh_client, conn)
            });
            let _server_accept = server.accept().await.expect("Accept failed");
            let (_fresh_client, fresh_conn) = conn_task.await.unwrap();

            let c1 = fresh_conn.clone();
            let c2 = fresh_conn.clone();

            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let b1 = barrier.clone();
            let b2 = barrier.clone();

            let close_handle = tokio::spawn(async move {
                b1.wait().await;
                let _ = c1.close().await;
            });
            let send_handle = tokio::spawn(async move {
                b2.wait().await;
                tokio::task::yield_now().await;
                let _ = c2.send(b"race test").await;
            });

            let _ = close_handle.await;
            let _ = send_handle.await;

            let final_state = fresh_conn.state().await;
            // After close() + send(), state should be Closed or Disconnected.
            // It should NOT be Connected or Closing.
            assert!(
                final_state == ConnectionState::Closed
                    || final_state == ConnectionState::Disconnected,
                "Unexpected final state: {:?}",
                final_state
            );
        }
    }

    /// STO-478 regression: Network::send() on a closed connection should return
    /// SendError (not PartyNotFound).
    ///
    /// Before fix: is_connected() pre-check returned false for closed connections,
    /// causing send() to short-circuit with PartyNotFound (misleading) and also
    /// trigger cleanup_dead_connections() which removed the connection entirely.
    ///
    /// After fix: send() is attempted directly. PeerConnection::send() detects the
    /// closed state and the error propagates as SendError.
    #[tokio::test]
    async fn test_sto_478_closed_connection_returns_send_error() {
        ensure_crypto_provider();

        let mut server = QuicNetworkManager::with_node_id(1);
        server.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;
        let mut client = QuicNetworkManager::with_node_id(100);
        client.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        server.listen(addr).await.expect("Failed to start server");
        let bound_addr = server.endpoint.as_ref().unwrap().local_addr().unwrap();

        let conn_task = tokio::spawn(async move {
            let _conn = client
                .connect_as_server(bound_addr)
                .await
                .expect("Connect failed");
            client
        });
        let _server_conn = server.accept().await.expect("Accept failed");
        let _client = conn_task.await.unwrap();

        // Assign party IDs so Network::send can find connections
        server.assign_party_ids();

        // Find the peer's party_id (not our own loopback)
        let local_party_id = server.compute_local_party_id();
        let party_count = server.party_count();
        let peer_party_id = (0..party_count)
            .find(|&pid| Some(pid) != local_party_id)
            .expect("No peer party found");

        // Close the connection via the party_id lookup (same path Network::send uses)
        let conn = server
            .get_connection_by_party_id(peer_party_id)
            .expect("Peer connection not found");
        let _ = conn.close().await;

        // Send on the closed connection should return SendError, not PartyNotFound
        let result = server.send(peer_party_id, b"test").await;
        assert!(
            matches!(result, Err(NetworkError::SendError)),
            "Expected SendError for closed connection, got: {:?}",
            result
        );
    }

    /// STO-481 regression: Simultaneous connect/accept between two peers should
    /// produce matched connections that can communicate bidirectionally.
    ///
    /// Before fix: Both sides created outgoing+incoming connections for the same
    /// peer. The DashMap was overwritten by whichever completed last, leaving
    /// mismatched connections (send on one, receive times out on the other).
    ///
    /// After fix: Tie-breaker deduplication ensures each side keeps exactly one
    /// connection to the peer, and both sides agree on which connection to use.
    #[tokio::test]
    async fn test_sto_481_simultaneous_connect_accept() {
        ensure_crypto_provider();

        let mut server1 = QuicNetworkManager::with_node_id(1);
        server1.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;
        let mut server2 = QuicNetworkManager::with_node_id(2);
        server2.network_config.peer_authentication =
            PeerAuthenticationMode::DangerouslyDisabledForDevelopment;

        // Both listen
        let addr1: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:0".parse().unwrap();
        server1
            .listen(addr1)
            .await
            .expect("Failed to start server1");
        server2
            .listen(addr2)
            .await
            .expect("Failed to start server2");

        let bound_addr1 = server1.endpoint.as_ref().unwrap().local_addr().unwrap();
        let bound_addr2 = server2.endpoint.as_ref().unwrap().local_addr().unwrap();

        // Save shared DashMap references before moving managers into tasks.
        // Clones share server_connections (Arc<DashMap>), so these Arcs
        // point to the same maps that connect_as_server/accept will write to.
        let s1_connections = Arc::clone(&server1.server_connections);
        let s2_connections = Arc::clone(&server2.server_connections);
        let s1_derived_id = server1.local_derived_id();
        let s2_derived_id = server2.local_derived_id();

        // Clone managers so we can do connect + accept concurrently.
        let mut s1_connector = server1.clone();
        let mut s2_connector = server2.clone();

        // Server1 connects outbound to server2, server2 accepts
        // Server2 connects outbound to server1, server1 accepts
        // All four happen concurrently via clones.
        let s1_connect =
            tokio::spawn(async move { s1_connector.connect_as_server(bound_addr2).await });
        let s2_accept = tokio::spawn(async move { server2.accept().await });
        let s2_connect =
            tokio::spawn(async move { s2_connector.connect_as_server(bound_addr1).await });
        let s1_accept = tokio::spawn(async move { server1.accept().await });

        let s1_connect_result = s1_connect.await.unwrap();
        let s2_accept_result = s2_accept.await.unwrap();
        let s2_connect_result = s2_connect.await.unwrap();
        let s1_accept_result = s1_accept.await.unwrap();

        // All four operations should succeed (tie-breaker handles dedup gracefully)
        assert!(
            s1_connect_result.is_ok(),
            "s1 connect failed: {:?}",
            s1_connect_result.err()
        );
        assert!(
            s2_accept_result.is_ok(),
            "s2 accept failed: {:?}",
            s2_accept_result.err()
        );
        assert!(
            s2_connect_result.is_ok(),
            "s2 connect failed: {:?}",
            s2_connect_result.err()
        );
        assert!(
            s1_accept_result.is_ok(),
            "s1 accept failed: {:?}",
            s1_accept_result.err()
        );

        // After tie-breaker deduplication, each side should have exactly one
        // connection to the other peer in their shared DashMap.
        // Use the final DashMap entries (not the returned connections, which
        // may refer to connections that were closed by the tie-breaker).
        let s1_conn = s1_connections
            .get(&s2_derived_id)
            .expect("s1 should have a connection to s2 in DashMap")
            .value()
            .clone();
        let s2_conn = s2_connections
            .get(&s1_derived_id)
            .expect("s2 should have a connection to s1 in DashMap")
            .value()
            .clone();

        // Test: s1 sends to s2 through the surviving connection
        s1_conn
            .send(b"hello from s1")
            .await
            .expect("s1 send failed");

        let receive_result =
            tokio::time::timeout(Duration::from_millis(500), s2_conn.receive()).await;
        assert!(
            receive_result.is_ok(),
            "STO-481 regression: receive timed out, connections are mismatched"
        );
        let data = receive_result
            .unwrap()
            .expect("STO-481 regression: receive returned error");
        assert_eq!(data, b"hello from s1");
    }

    // ========================================================================
    // STO-485 Regression: accept_bi / recv_stream_sync must time out
    // ========================================================================

    /// STO-485 regression: accept() must return a timeout error (not hang
    /// indefinitely) when a peer connects via QUIC but never opens a
    /// bidirectional stream or sends the sync byte.
    ///
    /// Uses a manual tokio runtime so we can forcefully shut it down after
    /// the test body to cancel QUIC background tasks.
    #[test]
    fn test_sto_485_accept_times_out_without_stream() {
        ensure_crypto_provider();

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();

        let result = rt.block_on(async {
            let mut server = QuicNetworkManager::with_node_id(1);
            server.network_config.timeout_ms = 500;
            server.network_config.peer_authentication =
                PeerAuthenticationMode::DangerouslyDisabledForDevelopment;
            server.listen("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let server_addr = server.endpoint.as_ref().unwrap().local_addr().unwrap();

            let mut bad_peer = QuicNetworkManager::with_node_id(2);
            bad_peer.network_config.peer_authentication =
                PeerAuthenticationMode::DangerouslyDisabledForDevelopment;
            bad_peer
                .listen("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let bad_ep = bad_peer.endpoint.as_ref().unwrap().clone();

            // The QUIC handshake requires the server to poll accept() while
            // the client is connecting, so run both concurrently.
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let connect_task = tokio::spawn(async move {
                let _conn = bad_ep
                    .connect(server_addr, "localhost")
                    .unwrap()
                    .await
                    .expect("QUIC connect should succeed");
                // Keep the connection alive until the server accept times out
                let _ = rx.await;
            });

            // accept() should return a timeout error since the peer
            // never opens a bidirectional stream.
            let accept_result = server.accept().await;

            // Signal the bad peer to close
            let _ = tx.send(());
            let _ = connect_task.await;

            accept_result
        });

        rt.shutdown_timeout(Duration::from_secs(1));

        assert!(
            result.is_err(),
            "accept() should return an error on timeout"
        );
        let err_msg = result.unwrap_err();
        assert!(
            err_msg.contains("Timed out"),
            "Error should mention timeout, got: {}",
            err_msg
        );
    }

    // ========================================================================
    // STO-480 Reproduction: ensure_loopback_installed race condition
    // ========================================================================

    /// STO-480 regression: concurrent calls to ensure_loopback_installed()
    /// must use the atomic DashMap entry API so that only one loopback is
    /// ever created, even under contention. Previously, a contains_key/insert
    /// gap allowed multiple loopbacks to be created, silently replacing the
    /// first and orphaning in-flight messages.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_sto_480_concurrent_loopback_install() {
        ensure_crypto_provider();

        let mut manager = QuicNetworkManager::with_node_id(42);
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        manager.listen(addr).await.expect("listen failed");

        // Remove the loopback that listen() installs so we can race
        manager.server_connections.remove(&manager.node_id);
        assert!(!manager.server_connections.contains_key(&manager.node_id));

        let barrier = Arc::new(tokio::sync::Barrier::new(10));
        let mut handles = Vec::new();

        for _ in 0..10 {
            let m = manager.clone();
            let b = barrier.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                m.ensure_loopback_installed().await;
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        // After all concurrent installs, exactly one loopback should exist
        assert!(
            manager.server_connections.contains_key(&manager.node_id),
            "Loopback connection should exist"
        );
        assert_eq!(
            manager.server_connections.len(),
            1,
            "Should have exactly one connection (the loopback)"
        );
    }

    // ========================================================================
    // Consensus Gate Tests
    // ========================================================================

    #[tokio::test]
    async fn test_consensus_gate_not_required() {
        ensure_crypto_provider();

        // Default config: no expected_parties/expected_clients
        let mut manager = QuicNetworkManager::new();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        manager.listen(addr).await.expect("listen failed");

        // Gate should be NotRequired, so send/broadcast should not block
        let gate = manager.consensus_gate_rx.borrow().clone();
        assert_eq!(gate, ConsensusGate::NotRequired);

        // await_consensus_gate should return immediately
        manager.await_consensus_gate().await.unwrap();
    }

    #[tokio::test]
    async fn test_consensus_gate_pending_with_config() {
        ensure_crypto_provider();

        let config = QuicNetworkConfig {
            expected_parties: Some(3),
            expected_clients: Some(2),
            ..Default::default()
        };
        let manager = QuicNetworkManager::with_config(config);

        let gate = manager.consensus_gate_rx.borrow().clone();
        assert_eq!(gate, ConsensusGate::Pending);
    }

    #[tokio::test]
    async fn test_consensus_gate_blocks_then_unblocks() {
        ensure_crypto_provider();

        let config = QuicNetworkConfig {
            expected_parties: Some(1),
            expected_clients: Some(1),
            ..Default::default()
        };
        let manager = QuicNetworkManager::with_config(config);

        // Gate is pending
        assert_eq!(*manager.consensus_gate_rx.borrow(), ConsensusGate::Pending);

        // Manually set to Ready (simulating consensus completion)
        let _ = manager.consensus_gate_tx.send(ConsensusGate::Ready);

        // Now gate should pass
        manager.await_consensus_gate().await.unwrap();
    }

    #[tokio::test]
    async fn test_consensus_gate_failed_returns_error() {
        ensure_crypto_provider();

        let config = QuicNetworkConfig {
            expected_parties: Some(3),
            expected_clients: Some(1),
            ..Default::default()
        };
        let manager = QuicNetworkManager::with_config(config);

        // Set gate to Failed
        let _ = manager
            .consensus_gate_tx
            .send(ConsensusGate::Failed("digest mismatch".into()));

        // Gate should return error
        let result = manager.await_consensus_gate().await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_maybe_start_consensus_does_not_trigger_without_config() {
        ensure_crypto_provider();

        // No expected_parties/expected_clients
        let manager = QuicNetworkManager::new();
        manager.maybe_start_consensus();

        // consensus_started should remain false
        assert!(!manager
            .consensus_started
            .load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn test_maybe_start_consensus_only_starts_once() {
        ensure_crypto_provider();

        let config = QuicNetworkConfig {
            expected_parties: Some(1),
            expected_clients: Some(0),
            ..Default::default()
        };
        let mut manager = QuicNetworkManager::with_config(config);
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        manager.listen(addr).await.expect("listen failed");

        // First call should set the flag
        manager.maybe_start_consensus();
        assert!(manager
            .consensus_started
            .load(std::sync::atomic::Ordering::SeqCst));

        // Second call should be a no-op (already started)
        manager.maybe_start_consensus();
    }

    #[tokio::test]
    async fn multi_server_roster_requires_destination_pin() {
        ensure_crypto_provider();
        let mut manager = QuicNetworkManager::new();
        manager.set_allowed_server_certificate_public_keys(vec![
            NodePublicKey(vec![1]),
            NodePublicKey(vec![2]),
        ]);
        for role in [ClientType::Client, ClientType::Server] {
            assert!(matches!(manager.create_outbound_client_config(role, None),
                Err(reason) if reason.contains("multiple trusted servers")));
        }
    }

    #[tokio::test]
    async fn verified_client_slots_survive_churn() {
        ensure_crypto_provider();
        let manager = QuicNetworkManager::new();
        let key = NodePublicKey(vec![9]);
        let id = key.derive_id();
        manager.client_public_keys.insert(id, key.clone());
        manager.client_connections.insert(id, vec![]);
        *manager.verified_ordering.lock().unwrap() = Some(VerifiedOrdering::new(vec![], vec![key]));
        let digest = manager.compute_client_list_digest();
        manager.client_public_keys.insert(1, NodePublicKey(vec![1]));
        manager.client_connections.insert(1, vec![]);
        assert_eq!(manager.clients(), vec![0]);
        assert_eq!(manager.resolve_client_transport_id(0), Some(id));
        assert_eq!(manager.resolve_client_transport_id(1), None);
        manager.client_connections.remove(&id);
        manager.client_public_keys.remove(&id);
        manager.client_connections.insert(0, vec![]);
        assert_eq!(manager.resolve_client_transport_id(0), None);
        assert_eq!(manager.compute_client_list_digest(), digest);
    }

    #[tokio::test]
    async fn test_sorted_client_keys_deterministic() {
        ensure_crypto_provider();

        let manager = QuicNetworkManager::new();

        // Insert keys in different order
        let key_a = NodePublicKey(vec![3, 2, 1]);
        let key_b = NodePublicKey(vec![1, 2, 3]);
        let key_c = NodePublicKey(vec![2, 2, 2]);

        manager.client_public_keys.insert(100, key_a);
        manager.client_public_keys.insert(200, key_b);
        manager.client_public_keys.insert(300, key_c);

        let sorted1 = manager.get_sorted_client_keys();
        let sorted2 = manager.get_sorted_client_keys();

        assert_eq!(sorted1, sorted2);
        // Should be sorted lexicographically
        assert_eq!(sorted1[0].0, vec![1, 2, 3]);
        assert_eq!(sorted1[1].0, vec![2, 2, 2]);
        assert_eq!(sorted1[2].0, vec![3, 2, 1]);
    }

    #[tokio::test]
    async fn test_compute_client_list_digest_deterministic() {
        ensure_crypto_provider();

        let manager = QuicNetworkManager::new();
        manager
            .client_public_keys
            .insert(1, NodePublicKey(vec![1, 2, 3]));
        manager
            .client_public_keys
            .insert(2, NodePublicKey(vec![4, 5, 6]));

        let digest1 = manager.compute_client_list_digest();
        let digest2 = manager.compute_client_list_digest();

        assert_eq!(digest1, digest2);
        assert_eq!(digest1.len(), 32); // BLAKE3 = 32 bytes
    }

    #[tokio::test]
    async fn test_backward_compatible_no_consensus() {
        ensure_crypto_provider();

        // Default config should have no consensus gating
        let mut manager = QuicNetworkManager::new();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        manager.listen(addr).await.expect("listen failed");

        // Verify gate is NotRequired
        assert_eq!(
            *manager.consensus_gate_rx.borrow(),
            ConsensusGate::NotRequired
        );

        // Verify verified_ordering returns None
        assert!(manager.verified_ordering().is_none());
    }

    #[tokio::test]
    async fn test_verified_ordering_returns_none_before_consensus() {
        ensure_crypto_provider();

        let config = QuicNetworkConfig {
            expected_parties: Some(2),
            expected_clients: Some(1),
            ..Default::default()
        };
        let manager = QuicNetworkManager::with_config(config);

        // Before consensus completes, verified_ordering should be None
        assert!(manager.verified_ordering().is_none());
    }

    // ========================================================================
    // Regression Tests — Bug Fixes
    // ========================================================================

    /// Security regression reproducer:
    /// connect_p2p must reject a QUIC peer whose certificate-derived identity
    /// does not match the expected target_party_id from signaling.
    ///
    /// Before the fix, this succeeded and stored the attacker's connection
    /// under the trusted target_party_id (identity misbinding).
    #[tokio::test]
    async fn test_connect_p2p_rejects_identity_mismatch() {
        ensure_crypto_provider();

        // A maximal legacy ID makes this test endpoint the controlling ICE
        // agent regardless of the certificate-derived target ID.
        let mut victim = QuicNetworkManager::with_node_id(usize::MAX);
        victim.network_config.enable_nat_traversal = true;
        victim
            .listen("127.0.0.1:0".parse().unwrap())
            .await
            .expect("victim listen failed");

        let mut attacker = QuicNetworkManager::with_node_id(2000);
        attacker.network_config.enable_nat_traversal = true;
        attacker
            .listen("127.0.0.1:0".parse().unwrap())
            .await
            .expect("attacker listen failed");

        let attacker_key = attacker
            .get_public_key()
            .expect("attacker should expose its key")
            .clone();
        let mut intended_peer = QuicNetworkManager::with_node_id(3000);
        intended_peer
            .ensure_local_certificate()
            .expect("intended peer certificate generation should succeed");
        let intended_key = intended_peer
            .get_public_key()
            .expect("intended peer should expose its key")
            .clone();

        // Both identities are globally trusted. The exact target binding must
        // still prevent the attacker from occupying the intended peer's slot.
        victim.set_allowed_server_certificate_public_keys(vec![
            attacker_key.clone(),
            intended_key.clone(),
        ]);

        // Drive incoming accepts on attacker so QUIC handshakes in ICE checks and
        // final P2P connect can complete deterministically during the test.
        let attacker_endpoint = attacker.endpoint.as_ref().unwrap().clone();
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    incoming = attacker_endpoint.accept() => {
                        let Some(incoming) = incoming else {
                            break;
                        };
                        if let Ok(connection) = incoming.await {
                            if let Ok(Ok((_send, mut recv))) = tokio::time::timeout(
                                Duration::from_millis(200),
                                connection.accept_bi(),
                            )
                            .await
                            {
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(200),
                                    recv_stream_sync(&mut recv),
                                )
                                .await;
                            }
                        }
                    }
                }
            }
        });

        let attacker_derived_id = attacker_key.derive_id();
        let target_party_id = intended_key.derive_id();
        assert_ne!(
            attacker_derived_id, target_party_id,
            "test precondition failed: attacker ID unexpectedly matched target ID"
        );

        // Prepare malicious signaling payload: attacker ICE candidates claimed
        // as if they came from target_party_id.
        let attacker_candidates = attacker
            .create_ice_candidates_message()
            .await
            .expect("attacker candidate gathering failed")
            .serialize();

        let signaling = Arc::new(LoopbackPeerConnection::new(
            "127.0.0.1:0".parse().unwrap(),
            None,
        )) as Arc<dyn PeerConnection>;
        signaling
            .send(&attacker_candidates)
            .await
            .expect("failed to preload signaling message");

        let result = victim
            .connect_p2p(target_party_id, Arc::clone(&signaling))
            .await;
        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(1), accept_task).await;

        let err = result
            .expect_err("connect_p2p should reject mismatched peer identity, but it succeeded");
        assert!(
            err.to_lowercase().contains("identity mismatch"),
            "expected identity mismatch error, got: {}",
            err
        );
    }

    /// Regression: verified_ordering() must reliably return the stored value
    /// without spurious None from lock contention. Previously used try_lock()
    /// on a tokio Mutex which could fail under contention.
    #[tokio::test]
    async fn test_verified_ordering_no_spurious_none() {
        ensure_crypto_provider();

        let manager = QuicNetworkManager::new();
        let ordering = VerifiedOrdering::new(
            vec![NodePublicKey(vec![1, 2, 3])],
            vec![NodePublicKey(vec![4, 5, 6])],
        );

        // Simulate consensus completing by writing directly to the field
        *manager.verified_ordering.lock().expect("lock poisoned") = Some(ordering.clone());

        // Must reliably return the stored value on every call
        for _ in 0..100 {
            let result = manager.verified_ordering();
            assert_eq!(
                result,
                Some(ordering.clone()),
                "verified_ordering() must not return spurious None"
            );
        }
    }

    /// Regression: set_expected_parties(0) must set gate to Pending,
    /// matching the behavior of with_config({ expected_parties: Some(0) }).
    #[tokio::test]
    async fn test_set_expected_parties_zero_sets_pending() {
        ensure_crypto_provider();

        // Via config: gate should be Pending
        let config = QuicNetworkConfig {
            expected_parties: Some(0),
            ..Default::default()
        };
        let m_config = QuicNetworkManager::with_config(config);
        let gate_config = m_config.consensus_gate_rx.borrow().clone();

        // Via setter: gate should also be Pending (was NotRequired before fix)
        let mut m_setter = QuicNetworkManager::new();
        m_setter.set_expected_parties(0);
        let gate_setter = m_setter.consensus_gate_rx.borrow().clone();

        assert_eq!(
            gate_config, gate_setter,
            "set_expected_parties(0) must produce same gate state as with_config"
        );
        assert_eq!(gate_setter, ConsensusGate::Pending);
    }

    /// Regression: set_expected_clients(0) must set gate to Pending,
    /// matching the behavior of with_config({ expected_clients: Some(0) }).
    #[tokio::test]
    async fn test_set_expected_clients_zero_sets_pending() {
        ensure_crypto_provider();

        let config = QuicNetworkConfig {
            expected_clients: Some(0),
            ..Default::default()
        };
        let m_config = QuicNetworkManager::with_config(config);
        let gate_config = m_config.consensus_gate_rx.borrow().clone();

        let mut m_setter = QuicNetworkManager::new();
        m_setter.set_expected_clients(0);
        let gate_setter = m_setter.consensus_gate_rx.borrow().clone();

        assert_eq!(
            gate_config, gate_setter,
            "set_expected_clients(0) must produce same gate state as with_config"
        );
        assert_eq!(gate_setter, ConsensusGate::Pending);
    }

    /// Regression: calling set_expected_parties after consensus has completed
    /// must NOT reset the gate to Pending (which would permanently block sends).
    #[tokio::test]
    async fn test_setter_after_consensus_does_not_reset_gate() {
        ensure_crypto_provider();

        let config = QuicNetworkConfig {
            expected_parties: Some(1),
            expected_clients: Some(0),
            ..Default::default()
        };
        let mut manager = QuicNetworkManager::with_config(config);

        // Simulate consensus having completed
        manager
            .consensus_started
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = manager.consensus_gate_tx.send(ConsensusGate::Ready);

        // Calling setters after consensus must NOT revert gate to Pending
        manager.set_expected_parties(5);
        let gate = manager.consensus_gate_rx.borrow().clone();
        assert_eq!(
            gate,
            ConsensusGate::Ready,
            "Gate must remain Ready after setter called post-consensus"
        );

        manager.set_expected_clients(3);
        let gate = manager.consensus_gate_rx.borrow().clone();
        assert_eq!(
            gate,
            ConsensusGate::Ready,
            "Gate must remain Ready after setter called post-consensus"
        );
    }

    /// Regression: execute_consensus must use a consistent snapshot of sorted
    /// keys for party_count and local_party_id derivation.
    #[tokio::test]
    async fn test_consensus_snapshot_consistency() {
        ensure_crypto_provider();

        let mut manager = QuicNetworkManager::new();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        manager.listen(addr).await.expect("listen failed");

        // Add some peer public keys
        let pk_a = NodePublicKey(vec![1, 0, 0]);
        let pk_b = NodePublicKey(vec![2, 0, 0]);
        manager
            .peer_public_keys
            .insert(pk_a.derive_id(), pk_a.clone());
        manager
            .peer_public_keys
            .insert(pk_b.derive_id(), pk_b.clone());

        // Snapshot the sorted keys
        let sorted = manager.get_sorted_public_keys();
        let party_count = sorted.len();

        // Derive local_party_id from the same snapshot
        let local_pk = manager.local_public_key.as_ref().unwrap();
        let local_party_id = sorted.iter().position(|k| k == local_pk);

        assert!(local_party_id.is_some(), "local key must be in sorted list");
        assert_eq!(
            party_count, 3,
            "party_count must equal sorted keys length (self + 2 peers)"
        );

        // Verify the snapshot-derived party_id matches compute_local_party_id
        assert_eq!(
            local_party_id,
            manager.compute_local_party_id(),
            "snapshot-derived party_id must match compute_local_party_id"
        );
    }

    #[tokio::test]
    async fn test_execute_consensus_rejects_unexpected_client_count() {
        let mut manager = QuicNetworkManager::with_config(QuicNetworkConfig {
            expected_parties: Some(1),
            expected_clients: Some(0),
            ..QuicNetworkConfig::default()
        });
        manager.local_public_key = Some(NodePublicKey(vec![1]));
        manager
            .client_public_keys
            .insert(1, NodePublicKey(vec![10, 20, 30]));

        let result = manager.execute_consensus(Duration::from_millis(100)).await;

        assert!(matches!(
            result,
            Err(ConsensusError::Aborted(message))
                if message == "Expected 0 clients, found 1"
        ));
    }

    #[tokio::test]
    async fn test_execute_consensus_rejects_peer_client_count_mismatch() {
        let mut manager = QuicNetworkManager::with_config(QuicNetworkConfig {
            expected_parties: Some(2),
            expected_clients: Some(1),
            ..QuicNetworkConfig::default()
        });
        let local_pk = NodePublicKey(vec![1]);
        let peer_pk = NodePublicKey(vec![2]);
        manager.local_public_key = Some(local_pk);
        manager
            .peer_public_keys
            .insert(peer_pk.derive_id(), peer_pk.clone());
        manager
            .client_public_keys
            .insert(1, NodePublicKey(vec![10, 20, 30]));

        let peer_digest = NetEnvelope::ClientListDigest {
            digest: manager.compute_client_list_digest(),
            client_count: 2,
            node_digest: manager.compute_node_list_digest(),
            node_count: 2,
        }
        .serialize();
        let peer_conn = StaticPeerConnection::new(peer_digest);
        manager
            .server_connections
            .insert(peer_pk.derive_id(), Arc::new(peer_conn));

        let result = manager.execute_consensus(Duration::from_millis(100)).await;

        assert_eq!(
            result,
            Err(ConsensusError::ClientListDigestMismatch { party_id: 1 })
        );
    }

    #[test]
    fn test_execution_scanner_receive_owner_is_clone_shared() {
        let manager = QuicNetworkManager::new();
        let clone = manager.clone();
        let owner = manager
            .try_acquire_execution_scanner_receive_owner()
            .expect("first scanner claim succeeds");
        let child = owner.clone();

        assert!(clone
            .try_acquire_execution_scanner_receive_owner()
            .is_none());
        drop(owner);
        assert!(clone
            .try_acquire_execution_scanner_receive_owner()
            .is_none());
        drop(child);
        assert!(clone
            .try_acquire_execution_scanner_receive_owner()
            .is_some());
    }

    #[test]
    fn test_server_certificate_roster_is_idempotent_and_frozen() {
        let local = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let local_der = local.cert.der().to_vec();
        let local_key = local.signing_key.serialize_der();
        let local_public_key =
            QuicNetworkManager::public_key_from_certificate_der(&local_der).unwrap();
        let other_public_key =
            QuicNetworkManager::public_key_from_certificate_der(other.cert.der()).unwrap();
        let mut manager = QuicNetworkManager::new();
        manager
            .set_local_certificate_der(local_der, local_key)
            .unwrap();

        let roster = vec![local_public_key.clone(), other_public_key.clone()];
        manager
            .install_expected_server_public_keys(roster.clone())
            .unwrap();
        manager.install_expected_server_public_keys(roster).unwrap();
        assert!(manager
            .install_expected_server_public_keys([local_public_key])
            .is_err());
    }
}
