//! A peer killed and started again, in a child process: it tells no one,
//! and the other node keeps its connection to the dead run.

mod common;

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use common::*;
use vnet::quic::{Config, Quic};

const PEER: &str = "VNET_RESTARTED_PEER";

/// The child's part, by its spec: node 2 binding its address and knowing
/// node 1 at the other, greeting node 1 on start if told to
/// (`<own>,<other>,greet|silent`); node 2 taking no connection, knowing
/// node 1 at `<other>` (`dialer,<other>`); or node 1 binding `<own>` and
/// knowing node 2 without an address, which it greets
/// (`listener,<own>`). It prints each consensus frame it gets.
fn peer(spec: &str) {
    let fields: Vec<&str> = spec.split(',').collect();
    smol::block_on(async {
        let (node, arrivals) = match fields[..] {
            ["dialer", other] => {
                let (b, arrivals) = Quic::bind(dialer(2)).unwrap();
                b.set_peers(vec![peer_at(1, other.parse().unwrap())]);
                (b, arrivals)
            }
            ["listener", own] => {
                let (a, arrivals) = rebind(1, own.parse().unwrap()).await;
                a.set_peers(vec![unaddressed(2)]);
                send(&a, key(2), CONSENSUS, 1, b"hello".to_vec()).await;
                (a, arrivals)
            }
            [own, other, greet] => {
                let (b, arrivals) = rebind(2, own.parse().unwrap()).await;
                b.set_peers(vec![peer_at(1, other.parse().unwrap())]);
                if greet == "greet" {
                    send(&b, key(1), CONSENSUS, 1, b"hello".to_vec()).await;
                }
                (b, arrivals)
            }
            _ => panic!("a peer's spec: {spec}"),
        };
        println!("ready");
        while let Ok(incoming) = arrivals.queue(CONSENSUS).recv().await {
            println!("got {}", String::from_utf8_lossy(&incoming.frame));
        }
        drop(node);
    });
}

/// A run of the child, killed when dropped.
struct Run {
    process: std::process::Child,
    lines: Receiver<String>,
}

impl Run {
    fn start(test: &str, spec: String) -> Self {
        let mut process = Command::new(std::env::current_exe().unwrap())
            .args([test, "--exact", "--nocapture"])
            .env(PEER, spec)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = BufReader::new(process.stdout.take().unwrap()).lines();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                if sender.send(line).is_err() {
                    return;
                }
            }
        });
        let run = Self {
            process,
            lines: receiver,
        };
        // The test harness prints its own lines first.
        while run.lines.recv().unwrap() != "ready" {}
        run
    }

    /// Node 2 at `address`, knowing `a`.
    fn node_2(test: &str, address: SocketAddr, a: &Quic, greet: bool) -> Self {
        let greet = if greet { "greet" } else { "silent" };
        Self::start(test, format!("{address},{},{greet}", a.local_addr()))
    }

    /// The next frame it got, within `wait`.
    fn got(&self, wait: Duration) -> Option<String> {
        loop {
            match self.lines.recv_timeout(wait) {
                Ok(line) if line.starts_with("got ") => return Some(line[4..].to_string()),
                Ok(_) => continue,
                Err(_) => return None,
            }
        }
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Node 2 never sends after its restart: node 1's next frame meets the
/// new run, which resets the old connection, keyed by the node's secret.
#[test]
fn a_killed_peer_resets_the_old_connection_on_its_return() {
    const TEST: &str = "a_killed_peer_resets_the_old_connection_on_its_return";
    if let Ok(spec) = std::env::var(PEER) {
        peer(&spec);
        return;
    }
    let (a, _arrivals, address) = node_1();
    smol::block_on(async {
        let first = Run::node_2(TEST, address, &a, false);
        send(&a, key(2), CONSENSUS, 1, b"first run".to_vec()).await;
        assert_eq!(
            first.got(Duration::from_secs(10)).as_deref(),
            Some("first run")
        );
        drop(first);
        let second = Run::node_2(TEST, address, &a, false);
        let started = Instant::now();
        let mut sent = 0;
        let arrived = loop {
            let frame = format!("frame {sent}").into_bytes();
            send(&a, key(2), CONSENSUS, 1, frame).await;
            sent += 1;
            if let Some(frame) = second.got(Duration::from_millis(20)) {
                break frame;
            }
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "the old connection was not reset"
            );
        };
        println!(
            "reached after {:?}, {sent} sent, {arrived:?} first",
            started.elapsed()
        );
    });
}

/// Node 2 greets node 1 on each start. The greeting from a new run makes
/// node 1 close its connection to the old one, so the very next frame it
/// sends reaches the new run rather than being lost to a reset.
#[test]
fn a_peer_dialing_in_as_a_new_run_ends_the_connection_to_the_old() {
    const TEST: &str = "a_peer_dialing_in_as_a_new_run_ends_the_connection_to_the_old";
    if let Ok(spec) = std::env::var(PEER) {
        peer(&spec);
        return;
    }
    let (a, arrivals, address) = node_1();
    smol::block_on(async {
        let first = Run::node_2(TEST, address, &a, true);
        assert_eq!(next(arrivals.queue(CONSENSUS)).await.frame, b"hello");
        send(&a, key(2), CONSENSUS, 1, b"first run".to_vec()).await;
        assert_eq!(
            first.got(Duration::from_secs(10)).as_deref(),
            Some("first run")
        );
        drop(first);
        let second = Run::node_2(TEST, address, &a, true);
        assert_eq!(next(arrivals.queue(CONSENSUS)).await.frame, b"hello");
        send(&a, key(2), CONSENSUS, 1, b"welcome".to_vec()).await;
        assert_eq!(
            second.got(Duration::from_secs(1)).as_deref(),
            Some("welcome"),
            "the first frame after the new run dialed in was lost"
        );
    });
}

/// Node 2 takes no connection and node 1 lists it without an address:
/// node 2's new run dials in, and node 1 writes on that connection, the
/// old one replaced.
#[test]
fn a_peer_without_an_address_is_answered_on_its_new_run_s_connection() {
    const TEST: &str = "a_peer_without_an_address_is_answered_on_its_new_run_s_connection";
    if let Ok(spec) = std::env::var(PEER) {
        peer(&spec);
        return;
    }
    let (a, _arrivals) = bind(1);
    a.set_peers(vec![unaddressed(2)]);
    let spec = format!("dialer,{}", a.local_addr());
    smol::block_on(async {
        let first = Run::start(TEST, spec.clone());
        send(&a, key(2), CONSENSUS, 1, b"first run".to_vec()).await;
        assert_eq!(
            first.got(Duration::from_secs(10)).as_deref(),
            Some("first run")
        );
        drop(first);
        let second = Run::start(TEST, spec);
        let started = Instant::now();
        let mut sent = 0;
        let arrived = loop {
            send(
                &a,
                key(2),
                CONSENSUS,
                1,
                format!("frame {sent}").into_bytes(),
            )
            .await;
            sent += 1;
            if let Some(frame) = second.got(Duration::from_millis(20)) {
                break frame;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "the new run's connection was not written on"
            );
        };
        println!(
            "reached after {:?}, {sent} sent, {arrived:?} first",
            started.elapsed()
        );
    });
}

/// Node 1 lists node 2 without an address, and node 2, which takes no
/// connection, sends nothing. Node 1 is killed and started again: node
/// 2's next keepalive meets the new run, which resets the old connection,
/// and node 2 dials again at once, so the new run's frame reaches it well
/// before the old connection would idle out.
#[test]
fn a_silent_peer_redials_a_restarted_node_at_its_next_keepalive() {
    const TEST: &str = "a_silent_peer_redials_a_restarted_node_at_its_next_keepalive";
    if let Ok(spec) = std::env::var(PEER) {
        peer(&spec);
        return;
    }
    // Keepalives every 3 s.
    let idle = Duration::from_secs(9);
    let address = vacant_address();
    let (b, arrivals) = Quic::bind(Config { idle, ..dialer(2) }).unwrap();
    b.set_peers(vec![peer_at(1, address)]);
    let spec = format!("listener,{address}");
    smol::block_on(async {
        let first = Run::start(TEST, spec.clone());
        assert_eq!(next(arrivals.queue(CONSENSUS)).await.frame, b"hello");
        // A keepalive answered, so the old connection is fresh.
        smol::Timer::after(Duration::from_secs(1)).await;
        drop(first);
        let killed = Instant::now();
        let _second = Run::start(TEST, spec);
        assert_eq!(next(arrivals.queue(CONSENSUS)).await.frame, b"hello");
        let reached = killed.elapsed();
        println!("reached the new run {reached:?} after the old was killed");
        assert!(
            reached < idle - Duration::from_secs(1),
            "the old connection idled out ({reached:?}) instead of being reset"
        );
    });
}
