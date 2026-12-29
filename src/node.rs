use std::{sync::Arc, time::Duration};

use bitcoin::{
    block::Header,
    hashes::Hash,
    p2p::{
        message_blockdata::GetHeadersMessage,
        message_filter::{CFHeaders, CFilter},
        message_network::VersionMessage,
        ServiceFlags,
    },
    Block, BlockHash, Network, Wtxid,
};
use tokio::{
    select,
    sync::mpsc::{self},
};
use tokio::{
    sync::mpsc::{Receiver, UnboundedReceiver},
    time::MissedTickBehavior,
};

use crate::{
    chain::{
        block_queue::{BlockQueue, ProcessBlockResponse},
        chain::Chain,
        error::{CFHeaderSyncError, CFilterSyncError},
        CFHeaderChanges, ChainState, Checkpoint, FilterCheck, HeaderSyncEffect, IndexedHeader,
    },
    error::FetchBlockError,
    messages::ClientRequest,
    network::{
        peer_map::PeerMap, LastBlockMonitor, MainThreadMessage, PeerId, PeerMessage,
        PeerThreadMessage,
    },
    Config, IndexedBlock, NodeState, Package, Snapshot,
};

use super::{
    client::{Client, EventReceiver},
    error::NodeError,
    messages::{ClientMessage, ConnectionFailure, Event, Info, Misbehavior, SyncUpdate, Warning},
    Dialog,
};

pub(crate) const WTXID_VERSION: u32 = 70016;
const LOOP_TIMEOUT: Duration = Duration::from_millis(10);

type PeerRequirement = usize;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum FilterDownloads {
    #[default]
    Running,
    Paused,
}

/// Optional hooks for public filter delivery and transient connection hints.
pub trait SyncAssist: std::fmt::Debug + Send + Sync {
    /// Previously responsive endpoints, without priority over validation.
    fn hints(&self) -> Vec<std::net::SocketAddr>;
    /// A full node supplied an accepted filter-header message.
    fn contributor(&self, address: std::net::SocketAddr);
    /// Return a candidate body, pending work, or None for P2P.
    fn filter(&self, height: u32) -> std::task::Poll<Option<Vec<u8>>>;
    /// Discard the source after a rejected body.
    fn reject(&self);
    /// Observe the first handshake and header milestones.
    fn milestone(&self, name: &'static str);
    /// Addresses stay in memory for the lifetime of a recovery attempt.
    fn connected(&self, ip: std::net::IpAddr);
    /// Exclude the previous attempt's endpoints from the replacement quorum.
    fn excluded(&self, ip: std::net::IpAddr) -> bool;
    /// Metadata only. Peer numbers are scoped to the current node.
    fn filter_event(&self, kind: &'static str, peer: Option<u32>, range: Option<(u32, u32)>,
                    received: Option<u32>, failure: Option<String>);
}

/// A compact block filter node. Nodes download Bitcoin block headers, block filters, and blocks to send relevant events to a client.
#[derive(Debug)]
pub struct Node {
    state: NodeState,
    chain: Chain,
    peer_map: PeerMap,
    required_peers: PeerRequirement,
    dialog: Arc<Dialog>,
    block_queue: BlockQueue,
    client_recv: UnboundedReceiver<ClientMessage>,
    peer_recv: Receiver<PeerThreadMessage>,
    headers_only_sync: bool,
    filter_downloads: FilterDownloads,
    assist: Option<Arc<dyn SyncAssist>>,
    filter_responder: Option<PeerId>,
}

impl Node {
    /// Before starting the node, bind prior filter coverage to an exact block
    /// in the restored snapshot. New headers above that block remain unchecked.
    /// Reject snapshots that failed to reconstruct the expected canonical tip.
    pub fn resume_snapshot(&mut self, through: Checkpoint, tip: Checkpoint) -> bool {
        let tree = &mut self.chain.header_chain;
        if tree.height() != tip.height()
            || tree.tip_hash() != tip.block_hash()
            || tree.block_hash_at_height(through.height()) != Some(through.block_hash())
        {
            return false;
        }
        tree.assume_checked_to(through.height());
        true
    }

    /// Replay one contiguous forward batch before run(), through the same
    /// chain checks as peer delivery. Discard the node on any failure.
    /// This never assumes a filter or changes the peer requirement.
    pub fn extend_cached_headers(&mut self, headers: Vec<Header>, end: Checkpoint) -> bool {
        let tree = &self.chain.header_chain;
        if headers.is_empty()
            || headers.len() > 2_000
            || headers[0].prev_blockhash != tree.tip_hash()
            || tree.height().checked_add(headers.len() as u32) != Some(end.height())
            || headers.last().map(Header::block_hash) != Some(end.block_hash())
        {
            return false;
        }
        matches!(self.chain.sync_chain(headers), Ok(HeaderSyncEffect::Added))
            && self.chain.header_chain.height() == end.height()
            && self.chain.header_chain.tip_hash() == end.block_hash()
    }

    pub(crate) fn new(network: Network, config: Config) -> (Self, Client) {
        let Config {
            required_peers,
            white_list,
            whitelist_only,
            chain_state,
            connection_type,
            peer_timeout_config,
            filter_type,
            block_type,
            headers_only_sync,
            max_event_queue_size,
        } = config;
        // Set up a communication channel between the node and client
        let (info_tx, info_rx) = mpsc::channel::<Info>(32);
        let (warn_tx, warn_rx) = mpsc::channel::<Warning>(512);
        let (event_tx, event_rx) = mpsc::unbounded_channel::<Event>();
        let (ctx, crx) = mpsc::unbounded_channel::<ClientMessage>();
        // A structured way to talk to the client
        let dialog = Arc::new(Dialog::new(
            info_tx,
            warn_tx,
            event_tx,
            max_event_queue_size,
        ));
        let event_rx = EventReceiver::new(event_rx, Arc::clone(&dialog.pending_event_bytes));
        let client = Client::new(info_rx, warn_rx, event_rx, ctx);
        // We always assume we are behind
        let state = NodeState::Behind;
        // Configure the peer manager
        let (mtx, mrx) = mpsc::channel::<PeerThreadMessage>(32);
        let peer_map = PeerMap::new(
            mtx,
            network,
            block_type,
            white_list,
            whitelist_only,
            Arc::clone(&dialog),
            connection_type,
            peer_timeout_config,
        );
        // Build the chain
        let chain_state = chain_state.unwrap_or(ChainState::Snapshot(Snapshot::genesis(network)));
        let chain = Chain::new(
            network,
            chain_state,
            Arc::clone(&dialog),
            required_peers,
            filter_type,
        );
        (
            Self {
                state,
                chain,
                peer_map,
                required_peers: required_peers.into(),
                dialog,
                block_queue: BlockQueue::new(peer_timeout_config.response_timeout),
                client_recv: crx,
                peer_recv: mrx,
                headers_only_sync,
                filter_downloads: Default::default(),
                assist: None,
                filter_responder: None,
            },
            client,
        )
    }

    /// Stage a basic-filter prefix only on the reconstructed chain. No
    /// commitment is installed until a fresh successor quorum authenticates it.
    pub fn stage_commitments(
        &mut self,
        writer: Box<dyn crate::chain::CommitmentWriter>,
        first: u32,
        previous: bitcoin::FilterHeader,
        hashes: Vec<bitcoin::FilterHash>,
    ) {
        self.chain.writer = Some(writer);
        let Some(last) = first.checked_add(hashes.len() as u32).and_then(|v| v.checked_sub(1)) else {
            return;
        };
        let tree = &self.chain.header_chain;
        if hashes.is_empty() || last >= tree.height() {
            return;
        }
        if let Some(stop_hash) = tree.block_hash_at_height(last) {
            self.chain.candidate = Some((first, CFHeaders {
                filter_type: 0, stop_hash, previous_filter_header: previous, filter_hashes: hashes,
            }));
        }
    }

    /// Enable bounded direct connection races and optional basic filter delivery.
    pub fn assist(&mut self, source: Arc<dyn SyncAssist>) {
        self.peer_map.prefer(source.hints());
        self.assist = Some(source);
    }

    /// Run the node continuously. Typically run on a separate thread than the underlying application.
    ///
    /// # Errors
    ///
    /// If the node has exhausted all options to find connections.
    pub async fn run(mut self) -> Result<(), NodeError> {
        crate::debug!("Starting node");
        crate::debug!(format!(
            "Configured connection requirement: {} peers",
            self.required_peers
        ));
        let mut last_block = LastBlockMonitor::new();
        last_block.reset();
        let mut interval = tokio::time::interval(LOOP_TIMEOUT);
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            // Try to advance the state of the node
            self.advance_state(&mut last_block);
            // Connect to more peers if we need them and remove old connections
            self.dispatch().await?;
            // If there are blocks we need in the queue, we should request them of a random peer
            self.get_blocks();
            // Either handle a message from a remote peer or from our client
            select! {
                peer = self.peer_recv.recv() => {
                    match peer {
                        Some(peer_thread) => {
                            match peer_thread.message {
                                PeerMessage::Version(version) => {
                                    if let Ok(height) = u32::try_from(version.start_height) {
                                        self.dialog.send_info(Info::PeerHeight(height));
                                    }
                                    self.peer_map.set_services(peer_thread.nonce, version.services);
                                    let response = self.handle_version(peer_thread.nonce, version).await?;
                                    self.peer_map.send_message(peer_thread.nonce, response);
                                    crate::debug!(format!("[{}]: version", peer_thread.nonce));
                                }
                                PeerMessage::Headers(headers) => {
                                    let previous_tip = self.chain.header_chain.tip_hash();
                                    crate::debug!(format!("[{}]: headers", peer_thread.nonce));
                                    let response = self.handle_headers(peer_thread.nonce, headers).await;
                                    if self.chain.header_chain.tip_hash() != previous_tip {
                                        last_block.reset();
                                    }
                                    match response {
                                        Some(response) => {
                                            self.peer_map.send_message(peer_thread.nonce, response);
                                        }
                                        None => continue,
                                    }
                                }
                                PeerMessage::FilterHeaders(cf_headers) => {
                                    crate::debug!(format!("[{}]: filter headers", peer_thread.nonce));
                                    match self.handle_cf_headers(peer_thread.nonce, cf_headers).await {
                                        Some(response) => {
                                            self.peer_map.broadcast(response);
                                        }
                                        None => continue,
                                    }
                                }
                                PeerMessage::Filter(filter) => {
                                    match self.handle_filter(peer_thread.nonce, filter).await {
                                        Some(response) => {
                                            self.peer_map.send_message(peer_thread.nonce, response);
                                        }
                                        None => continue,
                                    }
                                }
                                PeerMessage::Block(block) => match self.handle_block(peer_thread.nonce, block).await {
                                    Some(response) => {
                                        self.peer_map.send_message(peer_thread.nonce, response);
                                    }
                                    None => continue,
                                },
                                PeerMessage::NewBlocks(blocks) => {
                                    crate::debug!(format!("[{}]: inv", peer_thread.nonce));
                                    match self.handle_inventory_blocks(blocks) {
                                        Some(response) => {
                                            self.peer_map.send_message(peer_thread.nonce, response);
                                        }
                                        None => continue,
                                    }
                                }
                                PeerMessage::FeeFilter(feerate) => {
                                    self.peer_map.set_broadcast_min(peer_thread.nonce, feerate);
                                }
                            }
                        },
                        _ => continue,
                    }
                },
                message = self.client_recv.recv() => {
                    if let Some(message) = message {
                        match message {
                            ClientMessage::Shutdown => return Ok(()),
                            ClientMessage::Broadcast(transaction) => {
                                self.broadcast_transaction(transaction).await;
                            },
                            ClientMessage::Rescan(height_opt) => {
                                if let Some(response) = self.rescan(height_opt) {
                                    self.peer_map.broadcast(response);
                                }
                            },
                            ClientMessage::GetBlock(request) => {
                                let (block_hash, _) = request.data();
                                let header_chain = &self.chain.header_chain;
                                let rejection = if header_chain.height_of_hash(block_hash).is_none() {
                                    Some(FetchBlockError::UnknownHash)
                                } else if header_chain.height_of_hash_canonical_only(block_hash).is_none() {
                                    Some(FetchBlockError::Reorged(block_hash))
                                } else {
                                    None
                                };
                                if let Some(err) = rejection {
                                    let (_, oneshot) = request.into_values();
                                    let err_reponse = oneshot.send(Err(err));
                                    if err_reponse.is_err() {
                                        self.dialog.send_warning(Warning::ChannelDropped);
                                    }
                                } else {
                                    crate::debug!(
                                        format!("Adding block {} to queue", block_hash)
                                    );
                                    self.block_queue.add(request);
                                }
                            },
                            ClientMessage::BestBlock(request) => {
                                let (_, oneshot) = request.into_values();
                                let block_tree = &self.chain.header_chain;
                                let hash = block_tree.tip_hash();
                                let height = block_tree.height();
                                let checkpoint = Checkpoint::new(height, hash);
                                let send_result = oneshot.send(checkpoint);
                                if send_result.is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            },
                            ClientMessage::AddPeer(peer) => {
                                self.peer_map.add_trusted_peer(peer);
                            },
                            ClientMessage::GetBroadcastMinFeeRate(request) => {
                                let (_, oneshot) = request.into_values();
                                let fee_rate = self.peer_map.broadcast_min();
                                let send_result = oneshot.send(fee_rate);
                                if send_result.is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::GetPeerInfo(request) => {
                                let (_, oneshot) = request.into_values();
                                let peers = self.peer_map.peer_info();
                                let send_result = oneshot.send(peers);
                                if send_result.is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::GetHeader(request) => {
                                let (height, oneshot) = request.into_values();
                                let header = self
                                    .chain
                                    .header_chain
                                    .header_at_height(height)
                                    .map(|h| IndexedHeader::new(height, h));
                                if oneshot.send(header).is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::HeightOfHash(request) => {
                                let (hash, oneshot) = request.into_values();
                                let height =
                                    self.chain.header_chain.height_of_hash_canonical_only(hash);
                                if oneshot.send(height).is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::SubscribeGossip(request) => {
                                let (req, oneshot) = request.into_values();
                                let recv = self.peer_map.subscribe_to_gossip(req.scripts, req.txins).await;
                                if oneshot.send(recv).is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::UnsubscribeGossip => {
                                self.peer_map.unsubscribe_from_gossip();
                            }
                            ClientMessage::NoOp => (),
                        }
                    }
                }
                _ = interval.tick() => (),
            }
        }
    }

    // Connect to a new peer if we are not connected to enough
    async fn dispatch(&mut self) -> Result<(), NodeError> {
        self.peer_map.clean();
        let live = self.peer_map.live();
        let required = self.next_required_peers();
        // Find more peers when lower than the desired threshold.
        if live < required {
            self.dialog.send_warning(Warning::NeedConnections {
                connected: live,
                required,
            });
            let connected = if let Some(source) = &self.assist {
                self.peer_map
                    .race(source.as_ref())
                    .await
                    .ok_or(NodeError::NoReachablePeers)?
            } else {
                let address = self
                    .peer_map
                    .next_peer()
                    .await
                    .ok_or(NodeError::NoReachablePeers)?;
                self.peer_map.dispatch(address).await
            };
            if connected.is_err() {
                self.dialog.send_warning(Warning::ConnectionFailed(
                    ConnectionFailure::CouldNotConnect,
                ));
            }
        }
        if self.peer_map.needs_gossip_listener() {
            if let Some(peer) = self.peer_map.next_peer().await {
                if self.peer_map.dispatch_gossip(peer).await.is_err() {
                    self.dialog.send_warning(Warning::ConnectionFailed(
                        ConnectionFailure::CouldNotConnect,
                    ));
                }
            }
        }
        Ok(())
    }

    // If there are blocks in the queue, we should request them of a random peer
    fn get_blocks(&mut self) {
        if let Some(block_request) = self.pop_block_queue() {
            crate::debug!("Sending block request to random peer");
            self.peer_map.send_random(block_request);
        }
    }

    // Broadcast transactions according to the configured policy
    async fn broadcast_transaction(&self, broadcast: ClientRequest<Package, Wtxid>) {
        let mut queue = self.peer_map.tx_queue.lock().await;
        let (transaction, oneshot) = broadcast.into_values();
        queue.add_to_queue(transaction, oneshot);
        drop(queue);
        crate::debug!("Sending transaction to a random peer");
        self.peer_map
            .send_random(MainThreadMessage::BroadcastPending);
    }

    // Try to continue with the syncing process
    fn advance_state(&mut self, last_block: &mut LastBlockMonitor) {
        match self.state {
            // This state is updated upon receiving new block headers
            NodeState::Behind => (),
            NodeState::HeadersSynced => {
                if self.headers_only_sync {
                    self.state = NodeState::FiltersSynced;
                    self.headers_only_sync = false;
                    let tip = self.chain.header_chain.height();
                    self.chain.header_chain.assume_checked_to(tip);
                    self.emit_sync_complete();
                } else if self.chain.is_cf_headers_synced() {
                    self.state = NodeState::FilterHeadersSynced;
                }
            }
            NodeState::FilterHeadersSynced => {
                if self.chain.is_filters_synced() {
                    self.state = NodeState::FiltersSynced;
                    self.emit_sync_complete();
                } else if self.filter_downloads == FilterDownloads::Paused {
                    if let Some(next_filters) = self.next_filter_request() {
                        self.peer_map.send_random(next_filters);
                    }
                }
            }
            NodeState::FiltersSynced => {
                if last_block.stale() {
                    self.dialog.send_warning(Warning::PotentialStaleTip);
                    crate::debug!("Disconnecting from remote nodes to find new connections");
                    self.peer_map.broadcast(MainThreadMessage::Disconnect);
                    last_block.reset();
                }
            }
        }
    }

    fn emit_sync_complete(&self) {
        let update = SyncUpdate::new(
            Checkpoint::new(
                self.chain.header_chain.height(),
                self.chain.header_chain.tip_hash(),
            ),
            self.chain.last_ten(),
        );
        self.dialog.send_event(Event::FiltersSynced(update));
    }

    // When syncing headers we are only interested in one peer to start
    fn next_required_peers(&self) -> PeerRequirement {
        match self.state {
            NodeState::Behind => 1,
            _ => self.required_peers,
        }
    }

    // After we receiving some chain-syncing message, we decide what chain of data needs to be
    // requested next.
    fn next_stateful_message(&mut self) -> Option<MainThreadMessage> {
        if self.state == NodeState::Behind {
            let headers = GetHeadersMessage {
                version: WTXID_VERSION,
                locator_hashes: self.chain.header_chain.locators(),
                stop_hash: BlockHash::all_zeros(),
            };
            return Some(MainThreadMessage::GetHeaders(headers));
        }
        if self.headers_only_sync {
            return None;
        }
        if !self.chain.is_cf_headers_synced() {
            return Some(MainThreadMessage::GetFilterHeaders(
                self.chain.next_cf_header_message(),
            ));
        } else if !self.chain.is_filters_synced() {
            return self.next_filter_request();
        }
        None
    }

    fn request_peer_filters(&mut self) -> MainThreadMessage {
        let request = self.chain.next_filter_message();
        if let Some(source) = &self.assist {
            source.filter_event("request", None, self.chain.filter_range(), None, None);
        }
        MainThreadMessage::GetFilters(request)
    }

    fn next_filter_request(&mut self) -> Option<MainThreadMessage> {
        if !self.dialog.can_fit_filter_batch() {
            self.filter_downloads = FilterDownloads::Paused;
            return None;
        }
        self.filter_downloads = FilterDownloads::Running;
        let req = self.chain.next_filter_message();
        let Some(source) = &self.assist else {
            return Some(MainThreadMessage::GetFilters(req));
        };
        source.milestone("commitments");
        // Use the same in-flight request and peer commitments as P2P.
        // A bad body cannot advance sync_filter. Resume at the first unchecked height.
        let Some(end) = self
            .chain
            .header_chain
            .height_of_hash_canonical_only(req.stop_hash)
        else {
            return Some(MainThreadMessage::GetFilters(req));
        };
        for height in req.start_height..=end {
            let filter = match source.filter(height) {
                std::task::Poll::Ready(Some(bytes)) => bytes,
                std::task::Poll::Ready(None) => {
                    return Some(self.request_peer_filters());
                }
                std::task::Poll::Pending => {
                    self.filter_downloads = FilterDownloads::Paused;
                    return None;
                }
            };
            let Some(block_hash) = self.chain.header_chain.block_hash_at_height(height) else {
                return Some(self.request_peer_filters());
            };
            if let Err(error) = self.chain.sync_filter(CFilter {
                    filter_type: 0,
                    block_hash,
                    filter,
                }) {
                source.filter_event("mirror", None, self.chain.filter_range(), Some(height), Some(format!("{error:?}")));
                source.reject();
                return Some(self.request_peer_filters());
            }
        }
        self.filter_downloads = FilterDownloads::Paused;
        None
    }

    // We accepted a handshake with a peer but we may disconnect if they do not support CBF
    async fn handle_version(
        &mut self,
        nonce: PeerId,
        version_message: VersionMessage,
    ) -> Result<MainThreadMessage, NodeError> {
        if version_message.version < WTXID_VERSION {
            self.dialog.send_warning(Warning::ConnectionFailed(
                ConnectionFailure::UnsupportedVersion,
            ));
            self.peer_map.ban(nonce).await;
            return Ok(MainThreadMessage::Disconnect);
        }
        match self.state {
            NodeState::Behind => (),
            _ => {
                if !version_message.services.has(ServiceFlags::COMPACT_FILTERS)
                    || !version_message.services.has(ServiceFlags::NETWORK)
                {
                    self.dialog.send_warning(Warning::ConnectionFailed(
                        ConnectionFailure::NoCompactFilters,
                    ));
                    self.peer_map.ban(nonce).await;
                    return Ok(MainThreadMessage::Disconnect);
                }
            }
        }
        if let Some(source) = &self.assist {
            source.milestone("handshake");
        }
        self.peer_map.tried(nonce).await;
        // First we signal for ADDRV2 support
        self.peer_map
            .send_message(nonce, MainThreadMessage::SendAddrV2);
        // Then for BIP 339 witness transaction broadcast
        self.peer_map
            .send_message(nonce, MainThreadMessage::WtxidRelay);
        self.peer_map.send_message(nonce, MainThreadMessage::Verack);
        if self.state != NodeState::Behind {
            self.peer_map
                .send_message(nonce, MainThreadMessage::SendHeaders);
        }
        // Request peer addresses unless restricted to the whitelist only.
        if !self.peer_map.whitelist_only {
            crate::debug!("Requesting new addresses");
            self.peer_map
                .send_message(nonce, MainThreadMessage::GetAddr);
        }
        // Inform the user we are connected to all required peers
        if self.peer_map.live().eq(&self.required_peers) {
            self.dialog.send_info(Info::ConnectionsMet);
        }
        // Even if we start the node as caught up in terms of height, we need to check for reorgs. So we can send this unconditionally.
        let next_headers = GetHeadersMessage {
            version: WTXID_VERSION,
            locator_hashes: self.chain.header_chain.locators(),
            stop_hash: BlockHash::all_zeros(),
        };
        Ok(MainThreadMessage::GetHeaders(next_headers))
    }

    // We always send headers to our peers, so our next message depends on our state
    async fn handle_headers(
        &mut self,
        peer_id: PeerId,
        headers: Vec<Header>,
    ) -> Option<MainThreadMessage> {
        let chain = &mut self.chain;
        match chain.sync_chain(headers) {
            Ok(effect) => match effect {
                HeaderSyncEffect::Added => {
                    if self.state != NodeState::Behind {
                        self.state = NodeState::Behind;
                    }
                    self.dialog
                        .send_info(Info::NewChainHeight(self.chain.header_chain.height()));
                }
                HeaderSyncEffect::Empty => {
                    if self.state == NodeState::Behind {
                        self.state = NodeState::HeadersSynced;
                        if let Some(source) = &self.assist {
                            source.milestone("headers");
                        }
                        self.peer_map
                            .send_message(peer_id, MainThreadMessage::SendHeaders);
                    }
                }
                HeaderSyncEffect::Reorg(reorgs) => {
                    if self.state != NodeState::Behind {
                        self.state = NodeState::Behind;
                    }
                    self.dialog
                        .send_info(Info::NewChainHeight(self.chain.header_chain.height()));
                    self.block_queue.remove(&reorgs);
                }
            },
            Err(_) => {
                self.dialog
                    .send_warning(Warning::PeerMisbehaved(Misbehavior::InvalidHeaders));
                self.peer_map.ban(peer_id).await;
                return Some(MainThreadMessage::Disconnect);
            }
        }
        self.next_stateful_message()
    }

    // Compact filter headers may result in a number of outcomes, including the need to audit filters.
    async fn handle_cf_headers(
        &mut self,
        peer_id: PeerId,
        cf_headers: CFHeaders,
    ) -> Option<MainThreadMessage> {
        let range = self.chain.commitment_range();
        let stop = cf_headers.stop_hash;
        let effect = self.chain.sync_cf_headers(peer_id, cf_headers);
        if let (Some(source), Err(error)) = (&self.assist, &effect) {
            source.filter_event("headers", Some(peer_id.0), range,
                self.chain.header_chain.height_of_hash_canonical_only(stop), Some(format!("{error:?}")));
        }
        if matches!(
            effect,
            Ok(CFHeaderChanges::AddedToQueue | CFHeaderChanges::Extended)
        ) {
            if let (Some(source), Some(addr)) = (&self.assist, self.peer_map.contributor(peer_id)) {
                source.contributor(addr);
            }
        }
        match effect {
            Ok(potential_message) => match potential_message {
                CFHeaderChanges::AddedToQueue => None,
                CFHeaderChanges::Extended | CFHeaderChanges::RetryUncached => self.next_stateful_message(),
                CFHeaderChanges::Conflict => {
                    if let Some(source) = &self.assist {
                        source.filter_event("headers", Some(peer_id.0), range,
                            self.chain.header_chain.height_of_hash_canonical_only(stop),
                            Some("ConflictingFilterHeaders".into()));
                    }
                    self.dialog.send_warning(Warning::PeerMisbehaved(
                        Misbehavior::ConflictingFilterHeaders,
                    ));
                    Some(MainThreadMessage::Disconnect)
                }
            },
            Err(e) => {
                let misbehavior = match e {
                    CFHeaderSyncError::UnrequestedStophash => Misbehavior::UnsolicitedMessage,
                    _ => Misbehavior::InvalidFilterHeaders,
                };
                self.dialog
                    .send_warning(Warning::PeerMisbehaved(misbehavior));
                self.peer_map.ban(peer_id).await;
                self.peer_map
                    .send_message(peer_id, MainThreadMessage::Disconnect);
                None
            }
        }
    }

    // Handle a new compact block filter
    async fn handle_filter(
        &mut self,
        peer_id: PeerId,
        filter: CFilter,
    ) -> Option<MainThreadMessage> {
        let block = filter.block_hash;
        let range = self.chain.filter_range();
        let result = self.chain.sync_filter(filter);
        if let Some(source) = &self.assist {
            if result.is_err() || self.filter_responder != Some(peer_id) {
                source.filter_event("peer", Some(peer_id.0), range,
                    self.chain.header_chain.height_of_hash_canonical_only(block),
                    result.as_ref().err().map(|error| format!("{error:?}")));
            }
        }
        self.filter_responder = Some(peer_id);
        match result {
            Ok(potential_message) => {
                let FilterCheck { was_last_in_batch } = potential_message;
                if was_last_in_batch && !self.chain.is_filters_synced() {
                    // A new tip can invalidate the download phase while the
                    // previous batch is in flight. Let the responding peer
                    // supply headers or commitments before requesting bodies.
                    if self.state != NodeState::FilterHeadersSynced {
                        return self.next_stateful_message();
                    }
                    return self.next_filter_request();
                }
                None
            }
            Err(e) => {
                let misbehavior = match e {
                    CFilterSyncError::UnrequestedStophash => Misbehavior::UnsolicitedMessage,
                    _ => Misbehavior::InvalidFilter,
                };
                self.dialog
                    .send_warning(Warning::PeerMisbehaved(misbehavior));
                self.peer_map.ban(peer_id).await;
                Some(MainThreadMessage::Disconnect)
            }
        }
    }

    // Scan a block for transactions.
    async fn handle_block(&mut self, peer_id: PeerId, block: Block) -> Option<MainThreadMessage> {
        let block_hash = block.block_hash();
        let height = match self.chain.header_chain.height_of_hash(block_hash) {
            Some(height) => height,
            None => {
                self.dialog
                    .send_warning(Warning::PeerMisbehaved(Misbehavior::UnknownBlock));
                self.peer_map.ban(peer_id).await;
                return Some(MainThreadMessage::Disconnect);
            }
        };
        if !block.check_merkle_root() {
            self.dialog
                .send_warning(Warning::PeerMisbehaved(Misbehavior::InvalidMerkleRoot));
            self.peer_map.ban(peer_id).await;
            return Some(MainThreadMessage::Disconnect);
        }
        let process_block_response = self.block_queue.process_block(&block_hash);
        match process_block_response {
            ProcessBlockResponse::Accepted { block_recipient } => {
                self.dialog
                    .send_info(Info::BlockReceived(block.block_hash()));
                let send_err = block_recipient
                    .send(Ok(IndexedBlock::new(height, block)))
                    .is_err();
                if send_err {
                    self.dialog.send_warning(Warning::ChannelDropped);
                };
            }
            ProcessBlockResponse::LateResponse => {
                crate::debug!(format!(
                    "Peer {} responded late to a request for hash {}",
                    peer_id, block_hash
                ));
            }
            ProcessBlockResponse::UnknownHash => {
                crate::debug!(format!(
                    "Peer {} responded with an irrelevant block",
                    peer_id
                ));
            }
        }
        None
    }

    // The block queue holds all the block hashes we may be interested in
    fn pop_block_queue(&mut self) -> Option<MainThreadMessage> {
        if matches!(
            self.state,
            NodeState::FilterHeadersSynced | NodeState::FiltersSynced
        ) {
            let next_block = self.block_queue.pop();
            return next_block
                .map(|(hash, block_type)| MainThreadMessage::GetBlock(hash, block_type));
        }
        None
    }

    // A peer announced new blocks with an `inv` instead of `headers`. Bitcoin Core
    // falls back to inv-of-tip, even after BIP-130 `sendheaders`, when more than
    // eight blocks connect in a single announcement round or when a block queued
    // for announcement was reorganized away. Probe the announcing peer with
    // `getheaders` and let the response drive any state changes through the usual
    // `handle_headers` path. Deliberately no `NodeState` mutation, no filter queue
    // changes, no tip assumption, and no `LastBlockMonitor` reset on the inv itself.
    fn handle_inventory_blocks(&mut self, blocks: Vec<BlockHash>) -> Option<MainThreadMessage> {
        // A header sync is already in progress.
        if self.state == NodeState::Behind {
            return None;
        }
        if blocks
            .into_iter()
            .all(|block| self.chain.header_chain.contains(block))
        {
            return None;
        }
        let next_headers = GetHeadersMessage {
            version: WTXID_VERSION,
            locator_hashes: self.chain.header_chain.locators(),
            stop_hash: BlockHash::all_zeros(),
        };
        Some(MainThreadMessage::GetHeaders(next_headers))
    }

    // Clear the filter hash cache and redownload the filters.
    fn rescan(&mut self, height_opt: Option<u32>) -> Option<MainThreadMessage> {
        match self.state {
            NodeState::Behind => None,
            NodeState::HeadersSynced => None,
            _ => {
                self.headers_only_sync = false;
                self.chain.clear_filters();
                if let Some(height) = height_opt {
                    self.chain.header_chain.assume_checked_to(height);
                }
                if !self.chain.is_cf_headers_synced() {
                    self.state = NodeState::HeadersSynced;
                    Some(MainThreadMessage::GetFilterHeaders(
                        self.chain.next_cf_header_message(),
                    ))
                } else {
                    self.state = NodeState::FilterHeadersSynced;
                    self.next_filter_request()
                }
            }
        }
    }
}
