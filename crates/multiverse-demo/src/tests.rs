//! Real loopback sockets for the demo protocol. No claims about VM restoration.
use super::*;
use tokio::task::JoinHandle;
use tokio::time::timeout;

fn member(name: &str) -> Arc<Mutex<NodeState>> {
    let peers = ["node-1", "node-2", "node-3"]
        .into_iter()
        .filter(|n| *n != name)
        .map(|n| (n.to_string(), "127.0.0.1".to_string()))
        .collect();
    Arc::new(Mutex::new(NodeState::new(
        name.to_string(),
        "127.0.0.1".to_string(),
        peers,
        instance_id().unwrap(),
        DEFAULT_LEASE_MS,
    )))
}

#[tokio::test]
async fn lease_override_changes_quorum_window_and_is_reported() -> Result<()> {
    assert_eq!(configured_lease_ms(None)?, 2200);
    for ms in [1000, 5000, 30_000] {
        assert_eq!(configured_lease_ms(Some(ms.to_string().as_ref()))?, ms);
    }
    for invalid in ["", "abc", "-1", "999", "30001", "1.5"] {
        assert!(configured_lease_ms(Some(invalid.as_ref())).is_err());
    }
    for node in ["node-1", "node-2"] {
        let member = member(node);
        let mut g = member.lock().await;
        let old = Instant::now() - Duration::from_secs(3);
        g.peer_last_ack.insert("node-3".into(), old);
        g.last_leader_contact = old;
        assert!(!g.has_quorum());
        g.lease_ms = 5000;
        assert!(g.has_quorum());
        assert_eq!(serde_json::to_value(g.status())?["lease_ms"], 5000);
    }
    Ok(())
}

async fn connected(
    listener: &TcpListener,
    member: Arc<Mutex<NodeState>>,
) -> Result<(BufReader<TcpStream>, JoinHandle<()>)> {
    let local = listener.local_addr()?;
    let (socket, (remote, _)) = tokio::try_join!(TcpStream::connect(local), listener.accept())?;
    Ok((
        BufReader::new(socket),
        tokio::spawn(handle_peer_rx(member, remote)),
    ))
}

#[tokio::test]
async fn simultaneous_streams_to_one_listener_keep_independent_sequences() -> Result<()> {
    timeout(Duration::from_secs(4), async {
        let peer = member("node-2");
        let identity = peer.lock().await.instance.clone();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let (mut active, handler) = connected(&listener, peer.clone()).await?;
        let (mut idle, _) = connected(&listener, peer.clone()).await?;
        let a = SocketIdentity::capture(active.get_ref())?;
        let b = SocketIdentity::capture(idle.get_ref())?;
        assert_ne!(a.local_addr, b.local_addr);
        assert_eq!(a.peer_addr, b.peer_addr);
        if a.inode.is_some() {
            assert_ne!(a.inode, b.inode);
        }
        for seq in 1..=12 {
            assert_eq!(echo(&mut active, "node-2", "a", seq).await?, identity);
        }
        assert_eq!(echo(&mut idle, "node-2", "b", 1).await?, identity);
        assert_eq!(peer.lock().await.frames_rx, 13);
        assert_eq!(SocketIdentity::capture(active.get_ref())?, a);
        // A lost stream cannot produce a valid result. A restarted peer
        // with the same name and listening port receives a different ID.
        handler.abort();
        assert!(handler.await.unwrap_err().is_cancelled());
        assert!(echo(&mut active, "node-2", "a", 13).await.is_err());
        let (mut replacement, _) = connected(&listener, member("node-2")).await?;
        assert_ne!(echo(&mut replacement, "node-2", "c", 1).await?, identity);
        assert!(echo(&mut replacement, "wrong-node", "c", 2).await.is_err());
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn pending_echo_preserves_partial_reply_while_sending_replication_frames() -> Result<()> {
    let state = member("node-1");
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let (socket, (remote, _)) = tokio::try_join!(
        TcpStream::connect(listener.local_addr()?),
        listener.accept()
    )?;
    let link = Link {
        id: "link".into(),
        progress: 0,
        healthy: false,
        socket: SocketIdentity::capture(&socket)?,
        peer_instance: None,
    };
    state
        .lock()
        .await
        .links
        .insert("node-2".into(), (link, Instant::now()));
    let (tx, mut rx) = mpsc::channel(2);
    let driver = drive_link(&state, &mut rx, socket, "node-2", "link");
    let peer = async {
        let mut wire = BufReader::new(remote);
        let mut line = String::new();
        wire.read_line(&mut line).await?;
        assert_eq!(line.as_bytes(), challenge("link", 1)?);
        let mut reply = serde_json::to_vec(&EchoReply {
            node: "node-2".into(),
            instance: "second".into(),
            id: "link".into(),
            sequence: 1,
        })?;
        reply.push(b'\n');
        wire.get_mut().write_all(&reply[..8]).await?;
        tokio::task::yield_now().await;
        let frame = serde_json::to_string(&PeerMsg::HeartbeatAck {
            term: 1,
            from: "node-1".into(),
            commit_index: 0,
        })? + "\n";
        tx.send(frame.clone()).await?;
        line.clear();
        wire.read_line(&mut line).await?;
        assert_eq!(line, frame);
        assert_eq!(state.lock().await.successful_ops, 0);
        wire.get_mut().write_all(&reply[8..]).await?;
        line.clear();
        wire.read_line(&mut line).await?;
        assert_eq!(line.as_bytes(), challenge("link", 2)?);
        // Replaying the first sequence must not advance the link a second time.
        wire.get_mut().write_all(&reply).await?;
        Ok::<_, anyhow::Error>(())
    };
    let (result, sent) =
        timeout(Duration::from_secs(3), async { tokio::join!(driver, peer) }).await?;
    sent?;
    assert_eq!(result.unwrap_err().to_string(), "unexpected echo reply");
    let g = state.lock().await;
    assert_eq!(g.links["node-2"].0.progress, 1);
    assert_eq!(g.successful_ops, 1);
    Ok(())
}

#[tokio::test]
async fn retry_reuses_request_and_duplicate_acks_do_not_form_a_majority() -> Result<()> {
    let leader = member("node-1");
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let (mut first, _) = connected(&listener, leader.clone()).await?;
    let (mut second, _) = connected(&listener, leader.clone()).await?;
    let (tx, mut requests) = mpsc::channel(16);
    {
        let mut g = leader.lock().await;
        g.peers.push(("node-4".into(), "127.0.0.1".into()));
        assert_eq!(g.quorum_size(), 3);
        for name in ["node-2", "node-3"] {
            g.peer_last_ack.insert(name.into(), Instant::now());
        }
        g.peer_tx.insert("node-2".into(), tx);
    }
    let send = async {
        let original = requests.recv().await.context("missing append")?;
        let retry = requests.recv().await.context("missing retry")?;
        assert_eq!(original, retry);
        let PeerMsg::Append { req_id, term, .. } = serde_json::from_str(&retry)? else {
            panic!("missing request")
        };
        let ack = |from: &str| -> Result<String> {
            Ok(serde_json::to_string(&PeerMsg::AppendAck {
                req_id,
                term,
                from: from.into(),
                ok: true,
            })? + "\n")
        };
        first
            .get_mut()
            .write_all(ack("node-2")?.repeat(2).as_bytes())
            .await?;
        echo(&mut first, "node-1", "ordered", 1).await?;
        {
            let g = leader.lock().await;
            assert_eq!(g.commit_index, 0);
            assert_eq!(g.pending_acks[&req_id].len(), 2);
        }
        second
            .get_mut()
            .write_all(ack("node-3")?.as_bytes())
            .await?;
        Ok::<_, anyhow::Error>(())
    };
    let update = propose(&leader, Update::Transfer("alice", "bob", 5));
    timeout(Duration::from_secs(4), async {
        tokio::try_join!(update, send)
    })
    .await??;
    let g = leader.lock().await;
    assert_eq!(g.commit_index, 1);
    assert_eq!(g.accounts["alice"], 995);
    assert_eq!(g.accounts["bob"], 1005);
    assert_eq!(g.proposal_failures, 0);
    assert!(g.pending_acks.is_empty());
    Ok(())
}

#[tokio::test]
async fn rejected_write_and_timed_out_append_do_not_mutate_committed_state() -> Result<()> {
    let state = member("node-1");
    assert!(
        propose(&state, Update::Put("minority".into(), "invalid".into()))
            .await
            .is_err()
    );
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let (mut socket, _) = connected(&listener, state.clone()).await?;
    let (tx, mut rx) = mpsc::channel(8);
    {
        let mut g = state.lock().await;
        g.peer_last_ack.insert("node-2".into(), Instant::now());
        g.peer_tx.insert("node-2".into(), tx);
    }
    // A live heartbeat lease alone cannot commit a proposal.
    assert!(
        propose(&state, Update::Put("expired".into(), "invalid".into()))
            .await
            .is_err()
    );
    let first = rx.try_recv()?;
    let PeerMsg::Append { req_id, term, .. } = serde_json::from_str(&first)? else {
        panic!("missing request");
    };
    let mut ack = serde_json::to_vec(&PeerMsg::AppendAck {
        req_id,
        term,
        ok: true,
        from: "node-2".into(),
    })?;
    ack.push(b'\n');
    socket.get_mut().write_all(&ack).await?;
    // Consecutive frames on the same socket prove the stale ack was processed.
    timeout(
        Duration::from_secs(2),
        echo(&mut socket, "node-1", "barrier", 1),
    )
    .await??;
    let g = state.lock().await;
    assert_eq!(g.commit_index, 0);
    assert!(g.pending_acks.is_empty() && g.kv.is_empty());
    assert_eq!(g.status().probe.failed_ops, 2);
    Ok(())
}

#[tokio::test]
async fn majority_ack_commits_exactly_one_write_and_propagates_state() -> Result<()> {
    let leader = member("node-1");
    let follower = member("node-2");
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let (mut to_leader, _) = connected(&listener, leader.clone()).await?;
    let (mut to_follower, _) = connected(&listener, follower.clone()).await?;
    let (tx, mut out) = mpsc::channel(8);
    let (back, mut responses) = mpsc::channel(8);
    {
        let mut g = leader.lock().await;
        g.peer_last_ack.insert("node-2".into(), Instant::now());
        g.peer_tx.insert("node-2".into(), tx);
    }
    follower.lock().await.peer_tx.insert("node-1".into(), back);
    timeout(Duration::from_secs(3), async {
        let proposal = propose(&leader, Update::Put("checkpoint".into(), "abc".into()));
        let transport = async {
            let append = out.recv().await.context("missing proposal")?;
            to_follower.get_mut().write_all(append.as_bytes()).await?;
            let ack = responses.recv().await.context("missing response")?;
            assert!(
                follower.lock().await.kv.is_empty(),
                "proposal visible before commit"
            );
            to_leader.get_mut().write_all(ack.as_bytes()).await?;
            let commit = out.recv().await.context("missing commit")?;
            to_follower.get_mut().write_all(commit.as_bytes()).await?;
            echo(&mut to_follower, "node-2", "barrier", 1).await
        };
        let (result, _) = tokio::try_join!(proposal, transport)?;
        assert_eq!(result["commit_index"], 1);
        let g = follower.lock().await;
        assert_eq!(g.kv["checkpoint"], "abc");
        assert_eq!(g.state_hash(), leader.lock().await.state_hash());
        Ok(())
    })
    .await?
}
