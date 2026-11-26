//! Background transport: Windows named-pipe client or `--mock` simulator.

use crate::model::{Inbound, LinkState};
use eframe::egui;
use shared_proto::{
    codec::{decode_payload, encode_frame, FrameDecoder, FrameFlags},
    message::{Event, Request, Response},
    PIPE_NAME,
};
use std::sync::mpsc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::ClientOptions;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

/// Sends to the UI thread and wakes the egui event loop immediately.
#[derive(Clone)]
pub struct Notifier {
    tx: mpsc::Sender<Inbound>,
    ctx: egui::Context,
}

impl Notifier {
    pub fn send(&self, msg: Inbound) -> bool {
        let ok = self.tx.send(msg).is_ok();
        self.ctx.request_repaint();
        ok
    }
}

pub struct Transport {
    pub tx: UnboundedSender<Request>,
    pub rx: mpsc::Receiver<Inbound>,
    _rt: tokio::runtime::Runtime,
}

impl Transport {
    pub fn send(&self, req: Request) {
        // A closed channel only means the transport task has ended during shutdown.
        let _ = self.tx.send(req);
    }
}

pub fn spawn(mock: bool, ctx: egui::Context) -> std::io::Result<Transport> {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().thread_name("net-ui-io").build()?;
    let (in_tx, in_rx) = mpsc::channel();
    let (cmd_tx, cmd_rx) = unbounded_channel();
    let n = Notifier { tx: in_tx, ctx };
    if mock {
        rt.spawn(crate::mock_sim::run(cmd_rx, n));
    } else {
        rt.spawn(run_pipe(cmd_rx, n));
    }
    Ok(Transport { tx: cmd_tx, rx: in_rx, _rt: rt })
}

async fn write_req(wr: &mut (impl AsyncWriteExt + Unpin), req: &Request) -> bool {
    match encode_frame(FrameFlags::default(), req) {
        Ok(buf) => wr.write_all(&buf).await.is_ok(),
        Err(_) => true, // unencodable request is dropped; the session itself is fine
    }
}

async fn run_pipe(mut cmd: UnboundedReceiver<Request>, n: Notifier) {
    loop {
        if !n.send(Inbound::Link(LinkState::Connecting)) {
            return;
        }
        let client = match ClientOptions::new().open(PIPE_NAME) {
            Ok(c) => c,
            Err(e) => {
                n.send(Inbound::Link(LinkState::Down(format!("daemon unreachable: {e}"))));
                tokio::time::sleep(Duration::from_millis(1000)).await;
                // Requests issued while offline are stale; drop them.
                while cmd.try_recv().is_ok() {}
                continue;
            }
        };
        n.send(Inbound::Link(LinkState::Up));
        let (mut rd, mut wr) = tokio::io::split(client);
        for r in [
            Request::Subscribe,
            Request::DiscoverHostAdapters,
            Request::ListAdapters,
            Request::GetPolicy,
        ] {
            if !write_req(&mut wr, &r).await {
                break;
            }
        }
        let mut dec = FrameDecoder::new();
        let mut buf = vec![0u8; 16 * 1024];
        let reason = loop {
            tokio::select! {
                read = rd.read(&mut buf) => match read {
                    Ok(0) => break "pipe closed by daemon".to_owned(),
                    Err(e) => break format!("pipe read error: {e}"),
                    Ok(k) => {
                        dec.feed(&buf[..k]);
                        let mut fatal: Option<String> = None;
                        loop {
                            match dec.try_next_frame() {
                                Ok(Some((flags, payload))) => dispatch(&n, flags, &payload),
                                Ok(None) => break,
                                Err(e) => {
                                    fatal = Some(format!("protocol error: {e}"));
                                    break;
                                }
                            }
                        }
                        if let Some(r) = fatal {
                            break r;
                        }
                    }
                },
                c = cmd.recv() => match c {
                    None => return,
                    Some(req) => if !write_req(&mut wr, &req).await { break "pipe write error".to_owned(); },
                },
            }
        };
        n.send(Inbound::Link(LinkState::Down(reason)));
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

fn return_after_protocol_error(n: &Notifier, msg: &str) {
    n.send(Inbound::Response(Response::Error { code: 1, message: format!("protocol error: {msg}") }));
}

fn dispatch(n: &Notifier, flags: FrameFlags, payload: &[u8]) {
    if flags.contains(FrameFlags::EVENT) {
        match decode_payload::<Event>(payload) {
            Ok(e) => {
                n.send(Inbound::Event(e));
            }
            Err(e) => return_after_protocol_error(n, &e.to_string()),
        }
    } else {
        match decode_payload::<Response>(payload) {
            Ok(r) => {
                n.send(Inbound::Response(r));
            }
            Err(e) => return_after_protocol_error(n, &e.to_string()),
        }
    }
}
