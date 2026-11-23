// SPDX-License-Identifier: AGPL-3.0-only

//! A 3xx from the bus address is not followed (the signed request never reaches a second
//! host) and comes back as a reply that is not a bus reply, not as a transport failure.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use plasma_core_client::bus::{self, BusLink, Error, HttpLink};

fn serve(l: TcpListener, resp: String, hits: Arc<AtomicUsize>) {
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            hits.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(resp.as_bytes());
        }
    });
}

#[test]
fn a_redirect_is_not_followed_and_is_a_reply_that_is_not_a_bus_reply() {
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let other_addr = other.local_addr().unwrap();
    let other_hits = Arc::new(AtomicUsize::new(0));
    serve(
        other,
        "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".into(),
        other_hits.clone(),
    );
    let bus_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let bus_addr = bus_l.local_addr().unwrap();
    let bus_hits = Arc::new(AtomicUsize::new(0));
    serve(
        bus_l,
        format!(
            "HTTP/1.1 307 Temporary Redirect\r\nlocation: http://{other_addr}/v1/summary\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        ),
        bus_hits.clone(),
    );

    let mut link = HttpLink::new(&format!("http://{bus_addr}"));
    let out = bus::request(&mut link, "summary", b"signed");
    assert_eq!(other_hits.load(Ordering::SeqCst), 0, "the redirect was followed");
    assert_eq!(bus_hits.load(Ordering::SeqCst), 1);
    assert!(matches!(out, Err(Error::Reply(_))), "{out:?}");
    assert_eq!(link.last_reachable(), Some(true));
}
