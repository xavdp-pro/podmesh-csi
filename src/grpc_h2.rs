// SPDX-License-Identifier: AGPL-3.0-or-later
//! Safe-Rust HTTP/2 (`h2c` RFC 9113) + HPACK (RFC 7541 with Huffman) + gRPC Wire Server & Client
//! over Unix Domain Sockets (`/csi/csi.sock`) and TCP.
//!
//! Built specifically for Container Storage Interface (CSI v1.9) unary RPCs so `kubelet`,
//! `external-provisioner`, `external-snapshotter`, `Nomad`, and `podmesh-csi` CLI interoperate
//! natively over `application/grpc` with zero external C/protoc dependencies.

#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FRAME_CONTINUATION: u8 = 0x9;

const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

#[derive(Debug, Clone)]
pub struct GrpcStatus {
    pub code: u32,
    pub message: String,
}

impl GrpcStatus {
    pub fn invalid_argument(msg: impl Into<String>) -> Self {
        Self {
            code: 3,
            message: msg.into(),
        }
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            code: 5,
            message: msg.into(),
        }
    }
    #[allow(dead_code)]
    pub fn already_exists(msg: impl Into<String>) -> Self {
        Self {
            code: 6,
            message: msg.into(),
        }
    }
    pub fn internal(msg: impl Into<String>) -> Self {
        Self {
            code: 13,
            message: msg.into(),
        }
    }
    pub fn unimplemented(msg: impl Into<String>) -> Self {
        Self {
            code: 12,
            message: msg.into(),
        }
    }
}

async fn read_h2_frame<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<(u8, u8, u32, Vec<u8>), String> {
    let mut hdr = [0u8; 9];
    r.read_exact(&mut hdr)
        .await
        .map_err(|e| format!("h2 EOF/read: {}", e))?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    if len > 4 * 1024 * 1024 {
        return Err("h2 frame exceeds 4 MiB".to_string());
    }
    let ftype = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload)
            .await
            .map_err(|e| format!("h2 body read: {}", e))?;
    }
    Ok((ftype, flags, stream_id, payload))
}

async fn write_h2_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    ftype: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> Result<(), String> {
    let len = payload.len();
    let mut hdr = [0u8; 9];
    hdr[0] = ((len >> 16) & 0xff) as u8;
    hdr[1] = ((len >> 8) & 0xff) as u8;
    hdr[2] = (len & 0xff) as u8;
    hdr[3] = ftype;
    hdr[4] = flags;
    let sid = (stream_id & 0x7fff_ffff).to_be_bytes();
    hdr[5..9].copy_from_slice(&sid);
    w.write_all(&hdr).await.map_err(|e| e.to_string())?;
    if len > 0 {
        w.write_all(payload).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

// =============================================================================
// Minimal HPACK Decoder (Static Table + Dynamic Table + RFC 7541 Appendix B Huffman)
// =============================================================================

const HPACK_HUFFMAN_CODES: [(u32, u8); 257] = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28),
    (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
    (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
    (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
    (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28),
    (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
    (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
    (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
    (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11),
    (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6),
    (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),
    (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),
    (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7),
    (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7),
    (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
    (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
    (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
    (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13),
    (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),
    (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
    (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
    (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
    (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5),
    (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15),
    (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),
    (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),
    (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23),
    (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23),
    (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
    (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23),
    (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),
    (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23),
    (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
    (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22),
    (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
    (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24),
    (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23),
    (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
    (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23),
    (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22),
    (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19),
    (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),
    (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27),
    (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25),
    (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27),
    (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
    (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26),
    (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27),
    (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21),
    (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),
    (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25),
    (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26),
    (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27),
    (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),
    (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
    (0x3fffffff, 30),
];

fn huffman_decode(src: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(src.len() * 2);
    let mut acc: u64 = 0;
    let mut bits: u8 = 0;
    for &byte in src {
        acc = (acc << 8) | (byte as u64);
        bits += 8;
        while bits >= 5 {
            let mut matched = false;
            for (sym, &(code, clen)) in HPACK_HUFFMAN_CODES.iter().enumerate() {
                if bits >= clen {
                    let top = ((acc >> (bits - clen)) & ((1u64 << clen) - 1)) as u32;
                    if top == code {
                        if sym == 256 {
                            return Ok(out);
                        }
                        out.push(sym as u8);
                        bits -= clen;
                        acc &= (1u64 << bits) - 1;
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                break;
            }
        }
    }
    Ok(out)
}

fn hpack_static_entry(idx: usize) -> (&'static str, &'static str) {
    match idx {
        1 => (":authority", ""),
        2 => (":method", "GET"),
        3 => (":method", "POST"),
        4 => (":path", "/"),
        5 => (":path", "/index.html"),
        6 => (":scheme", "http"),
        7 => (":scheme", "https"),
        8 => (":status", "200"),
        16 => ("accept-encoding", "gzip, deflate"),
        31 => ("content-type", ""),
        59 => ("user-agent", ""),
        _ => ("", ""),
    }
}

fn read_hpack_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize, String> {
    if *pos >= buf.len() {
        return Err("HPACK int EOF".to_string());
    }
    let mask = (1usize << prefix_bits) - 1;
    let mut val = (buf[*pos] as usize) & mask;
    *pos += 1;
    if val < mask {
        return Ok(val);
    }
    let mut m = 0usize;
    while *pos < buf.len() {
        if m >= 56 {
            return Err("HPACK int overflow".to_string());
        }
        let b = buf[*pos] as usize;
        *pos += 1;
        val = val.saturating_add((b & 0x7f) << m);
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        m += 7;
    }
    Err("HPACK int continuation EOF".to_string())
}

fn read_hpack_str(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    if *pos >= buf.len() {
        return Err("HPACK str EOF".to_string());
    }
    let huff = (buf[*pos] & 0x80) != 0;
    let len = read_hpack_int(buf, pos, 7)?;
    if *pos + len > buf.len() {
        return Err("HPACK str body EOF".to_string());
    }
    let raw = &buf[*pos..*pos + len];
    *pos += len;
    if huff {
        let dec = huffman_decode(raw)?;
        Ok(String::from_utf8_lossy(&dec).into_owned())
    } else {
        Ok(String::from_utf8_lossy(raw).into_owned())
    }
}

fn decode_hpack_headers(
    block: &[u8],
    dyn_table: &mut Vec<(String, String)>,
) -> Result<Vec<(String, String)>, String> {
    let mut pos = 0usize;
    let mut headers = Vec::new();
    let lookup = |idx: usize, dt: &[(String, String)]| -> (String, String) {
        if idx <= 61 {
            let (k, v) = hpack_static_entry(idx);
            (k.to_string(), v.to_string())
        } else {
            let didx = idx - 62;
            dt.get(didx).cloned().unwrap_or_default()
        }
    };

    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            // Indexed Header Field
            let idx = read_hpack_int(block, &mut pos, 7)?;
            headers.push(lookup(idx, dyn_table));
        } else if (b & 0x40) != 0 {
            // Literal with Incremental Indexing
            let idx = read_hpack_int(block, &mut pos, 6)?;
            let name = if idx == 0 {
                read_hpack_str(block, &mut pos)?
            } else {
                lookup(idx, dyn_table).0
            };
            let val = read_hpack_str(block, &mut pos)?;
            dyn_table.insert(0, (name.clone(), val.clone()));
            if dyn_table.len() > 128 {
                dyn_table.pop();
            }
            headers.push((name, val));
        } else if (b & 0x20) != 0 {
            // Dynamic Table Size Update
            let _ = read_hpack_int(block, &mut pos, 5)?;
        } else {
            // Literal without Indexing / Never Indexed
            let idx = read_hpack_int(block, &mut pos, 4)?;
            let name = if idx == 0 {
                read_hpack_str(block, &mut pos)?
            } else {
                lookup(idx, dyn_table).0
            };
            let val = read_hpack_str(block, &mut pos)?;
            headers.push((name, val));
        }
    }
    Ok(headers)
}

fn encode_hpack_literal_never_indexed(name: &str, val: &str, out: &mut Vec<u8>) {
    out.push(0x00); // Literal Header Field without Indexing — New Name
    encode_hpack_len_bytes(name.as_bytes(), out);
    encode_hpack_len_bytes(val.as_bytes(), out);
}

fn encode_hpack_len_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    let mut n = bytes.len();
    if n < 127 {
        out.push(n as u8);
    } else {
        out.push(127);
        n -= 127;
        while n >= 128 {
            out.push(((n & 0x7f) as u8) | 0x80);
            n >>= 7;
        }
        out.push(n as u8);
    }
    out.extend_from_slice(bytes);
}

// =============================================================================
// HTTP/2 gRPC Unary Server Connection Loop
// =============================================================================

pub async fn serve_h2_connection<S, H, Fut>(mut stream: S, handler: Arc<H>) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
    H: Fn(String, Vec<u8>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Vec<u8>, GrpcStatus>> + Send,
{
    let mut preface = [0u8; 24];
    stream
        .read_exact(&mut preface)
        .await
        .map_err(|e| format!("client preface read error: {}", e))?;
    if &preface != H2_PREFACE {
        return Err("invalid HTTP/2 client preface".to_string());
    }

    // Send empty Server SETTINGS + large connection WINDOW_UPDATE
    write_h2_frame(&mut stream, FRAME_SETTINGS, 0, 0, &[]).await?;
    write_h2_frame(
        &mut stream,
        FRAME_WINDOW_UPDATE,
        0,
        0,
        &(16_777_216u32).to_be_bytes(),
    )
    .await?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut dyn_table: Vec<(String, String)> = Vec::new();
    let mut stream_paths: std::collections::HashMap<u32, String> = std::collections::HashMap::new();
    let mut stream_bodies: std::collections::HashMap<u32, Vec<u8>> = std::collections::HashMap::new();

    loop {
        let (ftype, flags, sid, mut payload) = match read_h2_frame(&mut stream).await {
            Ok(f) => f,
            Err(_) => return Ok(()),
        };

        match ftype {
            FRAME_SETTINGS => {
                if (flags & FLAG_ACK) == 0 {
                    write_h2_frame(&mut stream, FRAME_SETTINGS, FLAG_ACK, 0, &[]).await?;
                    stream.flush().await.map_err(|e| e.to_string())?;
                }
            }
            FRAME_PING => {
                if (flags & FLAG_ACK) == 0 && payload.len() == 8 {
                    write_h2_frame(&mut stream, FRAME_PING, FLAG_ACK, 0, &payload).await?;
                    stream.flush().await.map_err(|e| e.to_string())?;
                }
            }
            FRAME_WINDOW_UPDATE | FRAME_RST_STREAM => {}
            FRAME_GOAWAY => return Ok(()),
            FRAME_HEADERS => {
                let mut offset = 0usize;
                let mut pad_len = 0usize;
                if (flags & FLAG_PADDED) != 0 && !payload.is_empty() {
                    pad_len = payload[0] as usize;
                    offset += 1;
                }
                if (flags & FLAG_PRIORITY) != 0 {
                    offset += 5;
                }
                let end = payload.len().saturating_sub(pad_len);
                let mut hblock = if offset <= end {
                    payload[offset..end].to_vec()
                } else {
                    Vec::new()
                };
                if hblock.len() > 64 * 1024 {
                    return Err("HTTP/2 header block exceeds 64 KiB limit".to_string());
                }
                let mut end_hdrs = (flags & FLAG_END_HEADERS) != 0;
                while !end_hdrs {
                    let (ct, cf, csid, cp) = read_h2_frame(&mut stream).await?;
                    if ct != FRAME_CONTINUATION || csid != sid {
                        return Err("expected CONTINUATION frame".to_string());
                    }
                    if hblock.len().saturating_add(cp.len()) > 64 * 1024 {
                        return Err("HTTP/2 CONTINUATION header block exceeds 64 KiB limit".to_string());
                    }
                    hblock.extend_from_slice(&cp);
                    end_hdrs = (cf & FLAG_END_HEADERS) != 0;
                }
                let hdrs = decode_hpack_headers(&hblock, &mut dyn_table)?;
                let path = hdrs
                    .iter()
                    .find(|(k, _)| k == ":path")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                stream_paths.insert(sid, path);
                stream_bodies.entry(sid).or_default();

                if (flags & FLAG_END_STREAM) != 0 {
                    let p = stream_paths.remove(&sid).unwrap_or_default();
                    let b = stream_bodies.remove(&sid).unwrap_or_default();
                    dispatch_and_reply(&mut stream, sid, p, b, &handler).await?;
                }
            }
            FRAME_DATA => {
                if (flags & FLAG_PADDED) != 0 && !payload.is_empty() {
                    let pad = payload[0] as usize;
                    let end = payload.len().saturating_sub(pad);
                    payload = payload[1..end].to_vec();
                }
                if !payload.is_empty() {
                    let inc = (payload.len() as u32).max(1);
                    write_h2_frame(&mut stream, FRAME_WINDOW_UPDATE, 0, 0, &inc.to_be_bytes())
                        .await?;
                    write_h2_frame(&mut stream, FRAME_WINDOW_UPDATE, 0, sid, &inc.to_be_bytes())
                        .await?;
                }
                let entry = stream_bodies.entry(sid).or_default();
                if entry.len().saturating_add(payload.len()) > 16 * 1024 * 1024 {
                    stream_bodies.remove(&sid);
                    stream_paths.remove(&sid);
                    return Err("gRPC request body exceeds 16 MiB cap".to_string());
                }
                entry.extend_from_slice(&payload);
                if (flags & FLAG_END_STREAM) != 0 {
                    let p = stream_paths.remove(&sid).unwrap_or_default();
                    let b = stream_bodies.remove(&sid).unwrap_or_default();
                    dispatch_and_reply(&mut stream, sid, p, b, &handler).await?;
                }
            }
            _ => {}
        }
    }
}

async fn dispatch_and_reply<S, H, Fut>(
    stream: &mut S,
    sid: u32,
    path: String,
    grpc_body: Vec<u8>,
    handler: &Arc<H>,
) -> Result<(), String>
where
    S: AsyncWrite + Unpin,
    H: Fn(String, Vec<u8>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Vec<u8>, GrpcStatus>> + Send,
{
    // Unwrap 5-byte gRPC frame: [compressed_flag (1B = 0), msg_len (4B BE)]
    let req_msg = if grpc_body.len() >= 5 {
        let mlen = u32::from_be_bytes(grpc_body[1..5].try_into().unwrap()) as usize;
        let end = (5 + mlen).min(grpc_body.len());
        grpc_body[5..end].to_vec()
    } else {
        Vec::new()
    };

    let result = handler(path, req_msg).await;

    // Response initial HEADERS (:status = 200, content-type = application/grpc)
    let mut init_hdrs = Vec::new();
    init_hdrs.push(0x88); // Indexed :status: 200 (static index 8)
    encode_hpack_literal_never_indexed("content-type", "application/grpc", &mut init_hdrs);

    match result {
        Ok(resp_proto) => {
            write_h2_frame(stream, FRAME_HEADERS, FLAG_END_HEADERS, sid, &init_hdrs).await?;

            let mut data_frame = Vec::with_capacity(5 + resp_proto.len());
            data_frame.push(0x00); // Uncompressed
            data_frame.extend_from_slice(&(resp_proto.len() as u32).to_be_bytes());
            data_frame.extend_from_slice(&resp_proto);
            // Segment into RFC 9113 default max frame size (16 KiB) chunks
            for chunk in data_frame.chunks(16_384) {
                write_h2_frame(stream, FRAME_DATA, 0, sid, chunk).await?;
            }
            if data_frame.is_empty() {
                write_h2_frame(stream, FRAME_DATA, 0, sid, &[]).await?;
            }

            let mut trailers = Vec::new();
            encode_hpack_literal_never_indexed("grpc-status", "0", &mut trailers);
            write_h2_frame(
                stream,
                FRAME_HEADERS,
                FLAG_END_HEADERS | FLAG_END_STREAM,
                sid,
                &trailers,
            )
            .await?;
        }
        Err(status) => {
            encode_hpack_literal_never_indexed(
                "grpc-status",
                &status.code.to_string(),
                &mut init_hdrs,
            );
            let sanitized_msg: String = status
                .message
                .chars()
                .filter(|c| *c >= ' ' && *c <= '~')
                .collect();
            encode_hpack_literal_never_indexed("grpc-message", &sanitized_msg, &mut init_hdrs);
            write_h2_frame(
                stream,
                FRAME_HEADERS,
                FLAG_END_HEADERS | FLAG_END_STREAM,
                sid,
                &init_hdrs,
            )
            .await?;
        }
    }
    stream.flush().await.map_err(|e| e.to_string())
}

// =============================================================================
// Built-In HTTP/2 gRPC Unary Client (over Unix Socket or TCP)
// =============================================================================

pub async fn unary_grpc_call<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    method_path: &str,
    req_proto: &[u8],
) -> Result<Vec<u8>, String> {
    stream
        .write_all(H2_PREFACE)
        .await
        .map_err(|e| e.to_string())?;
    write_h2_frame(&mut stream, FRAME_SETTINGS, 0, 0, &[]).await?;

    let mut req_hdrs = Vec::new();
    req_hdrs.push(0x83); // :method = POST
    req_hdrs.push(0x86); // :scheme = http
    encode_hpack_literal_never_indexed(":path", method_path, &mut req_hdrs);
    encode_hpack_literal_never_indexed(":authority", "localhost", &mut req_hdrs);
    encode_hpack_literal_never_indexed("content-type", "application/grpc", &mut req_hdrs);
    encode_hpack_literal_never_indexed("te", "trailers", &mut req_hdrs);
    write_h2_frame(&mut stream, FRAME_HEADERS, FLAG_END_HEADERS, 1, &req_hdrs).await?;

    let mut data_frame = Vec::with_capacity(5 + req_proto.len());
    data_frame.push(0x00);
    data_frame.extend_from_slice(&(req_proto.len() as u32).to_be_bytes());
    data_frame.extend_from_slice(req_proto);
    write_h2_frame(&mut stream, FRAME_DATA, FLAG_END_STREAM, 1, &data_frame).await?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut dyn_table = Vec::new();
    let mut resp_data = Vec::new();
    let mut grpc_status = "0".to_string();
    let mut grpc_message = String::new();

    loop {
        let (ftype, flags, sid, payload) = read_h2_frame(&mut stream).await?;
        match ftype {
            FRAME_SETTINGS if (flags & FLAG_ACK) == 0 => {
                write_h2_frame(&mut stream, FRAME_SETTINGS, FLAG_ACK, 0, &[]).await?;
                stream.flush().await.map_err(|e| e.to_string())?;
            }
            FRAME_HEADERS if sid == 1 => {
                let hdrs = decode_hpack_headers(&payload, &mut dyn_table)?;
                for (k, v) in hdrs {
                    if k == "grpc-status" {
                        grpc_status = v;
                    } else if k == "grpc-message" {
                        grpc_message = v;
                    }
                }
                if (flags & FLAG_END_STREAM) != 0 {
                    break;
                }
            }
            FRAME_DATA if sid == 1 => {
                resp_data.extend_from_slice(&payload);
                if (flags & FLAG_END_STREAM) != 0 {
                    break;
                }
            }
            _ => {}
        }
    }

    if grpc_status != "0" {
        return Err(format!("gRPC status {}: {}", grpc_status, grpc_message));
    }
    if resp_data.len() >= 5 {
        let mlen = u32::from_be_bytes(resp_data[1..5].try_into().unwrap()) as usize;
        let end = (5 + mlen).min(resp_data.len());
        Ok(resp_data[5..end].to_vec())
    } else {
        Ok(Vec::new())
    }
}
