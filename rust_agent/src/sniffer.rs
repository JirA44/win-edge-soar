use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::ja4;

fn now_ts() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs_f64())
        .unwrap_or(0.0)
}

fn read_client_hello(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Option<ja4::ClientHello> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .ok()?;
    let mut chunk = [0u8; 4096];
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if buffer.len() >= 5 {
            let length = ((buffer[3] as usize) << 8) | buffer[4] as usize;
            if buffer.len() >= 5 + length {
                break;
            }
        }
        if buffer.len() > 65536 || std::time::Instant::now() > deadline {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => buffer.extend_from_slice(&chunk[..count]),
            Err(_) => break,
        }
    }
    ja4::parse_client_hello(buffer)
}

fn pump(source: &mut TcpStream, target: &mut TcpStream) {
    let mut chunk = [0u8; 16384];
    loop {
        match source.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                if target.write_all(&chunk[..count]).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = target.shutdown(Shutdown::Write);
}

pub fn run_proxy(listen: &str, upstream: &str) -> std::io::Result<()> {
    let listener = TcpListener::bind(listen)?;
    let (upstream_host, upstream_port) = match upstream.rsplit_once(':') {
        Some((host, port)) => (host.to_string(), port.parse::<u16>().unwrap_or(443)),
        None => (upstream.to_string(), 443),
    };
    println!(
        "[proxy] ecoute sur {} -> {}:{} (JA4 pass-through, TLS inchange)",
        listen, upstream_host, upstream_port
    );
    for incoming in listener.incoming() {
        let mut client = match incoming {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        let host = upstream_host.clone();
        let port = upstream_port;
        thread::spawn(move || {
            let mut buffer: Vec<u8> = Vec::new();
            let mut fingerprint = String::from("t00i0000_000000000000_000000000000_000000000000");
            let mut server_name = String::new();
            if let Some(hello) = read_client_hello(&mut client, &mut buffer) {
                fingerprint = ja4::ja4(&hello, false);
                server_name = hello.sni.clone().unwrap_or_default();
            }
            let peer = client
                .peer_addr()
                .map(|value| value.ip().to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            println!(
                "{{\"ts\":{},\"client\":\"{}\",\"sni\":\"{}\",\"ja4\":\"{}\"}}",
                now_ts(),
                peer,
                server_name,
                fingerprint
            );
            let mut server = match TcpStream::connect((host.as_str(), port)) {
                Ok(stream) => stream,
                Err(_) => return,
            };
            if server.write_all(&buffer).is_err() {
                return;
            }
            let mut client_write = match client.try_clone() {
                Ok(clone) => clone,
                Err(_) => return,
            };
            let mut server_write = match server.try_clone() {
                Ok(clone) => clone,
                Err(_) => return,
            };
            let handle = thread::spawn(move || pump(&mut client_write, &mut server_write));
            pump(&mut server, &mut client);
            let _ = handle.join();
        });
    }
    Ok(())
}
