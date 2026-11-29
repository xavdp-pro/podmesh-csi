// SPDX-License-Identifier: AGPL-3.0-or-later
//! Zero-Dependency Safe-Rust Protobuf Wire Encoder/Decoder for CSI Specification v1.9 (`csi.v1.*`).
//!
//! Matches exact official `container-storage-interface/spec/v1.9.0/csi.proto` field numbers and
//! wire types (`0 = varint`, `2 = length-delimited`) for 100% wire compatibility with `kubelet`,
//! `external-provisioner`, `external-snapshotter`, `csi-sanity`, and HashiCorp Nomad.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub enum WireField<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed64,
    Fixed32,
}

pub fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub fn decode_varint(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        result |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 64 {
            return Err("varint overflow".to_string());
        }
    }
    Err("unexpected EOF in varint".to_string())
}

pub fn put_varint(field_num: u32, val: u64, out: &mut Vec<u8>) {
    if val == 0 {
        return;
    }
    encode_varint(((field_num as u64) << 3) | 0, out);
    encode_varint(val, out);
}

pub fn put_bool_always(field_num: u32, val: bool, out: &mut Vec<u8>) {
    encode_varint(((field_num as u64) << 3) | 0, out);
    encode_varint(if val { 1 } else { 0 }, out);
}

pub fn put_bytes(field_num: u32, bytes: &[u8], out: &mut Vec<u8>) {
    encode_varint(((field_num as u64) << 3) | 2, out);
    encode_varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

pub fn put_str(field_num: u32, s: &str, out: &mut Vec<u8>) {
    if !s.is_empty() {
        put_bytes(field_num, s.as_bytes(), out);
    }
}

pub fn put_map_entry(field_num: u32, k: &str, v: &str, out: &mut Vec<u8>) {
    let mut inner = Vec::new();
    put_str(1, k, &mut inner);
    put_str(2, v, &mut inner);
    put_bytes(field_num, &inner, out);
}

pub fn parse_fields(buf: &[u8]) -> Result<Vec<(u32, WireField<'_>)>, String> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        match wire_type {
            0 => {
                let v = decode_varint(buf, &mut pos)?;
                out.push((field_num, WireField::Varint(v)));
            }
            1 => {
                if pos + 8 > buf.len() {
                    return Err("EOF in fixed64".to_string());
                }
                pos += 8;
                out.push((field_num, WireField::Fixed64));
            }
            2 => {
                let len = decode_varint(buf, &mut pos)? as usize;
                if pos + len > buf.len() {
                    return Err("EOF in length-delimited field".to_string());
                }
                let slice = &buf[pos..pos + len];
                pos += len;
                out.push((field_num, WireField::Bytes(slice)));
            }
            5 => {
                if pos + 4 > buf.len() {
                    return Err("EOF in fixed32".to_string());
                }
                pos += 4;
                out.push((field_num, WireField::Fixed32));
            }
            wt => return Err(format!("unsupported protobuf wire type {}", wt)),
        }
    }
    Ok(out)
}

pub fn get_str_field(fields: &[(u32, WireField<'_>)], num: u32) -> String {
    for (f, w) in fields {
        if *f == num {
            if let WireField::Bytes(b) = w {
                return String::from_utf8_lossy(b).into_owned();
            }
        }
    }
    String::new()
}

pub fn get_varint_field(fields: &[(u32, WireField<'_>)], num: u32) -> Option<u64> {
    for (f, w) in fields {
        if *f == num {
            if let WireField::Varint(v) = w {
                return Some(*v);
            }
        }
    }
    None
}

pub fn get_map_field(fields: &[(u32, WireField<'_>)], num: u32) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (f, w) in fields {
        if *f == num {
            if let WireField::Bytes(b) = w {
                if let Ok(inner) = parse_fields(b) {
                    let k = get_str_field(&inner, 1);
                    let v = get_str_field(&inner, 2);
                    if !k.is_empty() {
                        map.insert(k, v);
                    }
                }
            }
        }
    }
    map
}

// =============================================================================
// CSI v1.9 Message Encoders
// =============================================================================

pub fn encode_plugin_info_response(name: &str, version: &str) -> Vec<u8> {
    let mut out = Vec::new();
    put_str(1, name, &mut out);
    put_str(2, version, &mut out);
    out
}

pub fn encode_plugin_capabilities_response() -> Vec<u8> {
    let mut out = Vec::new();
    // CONTROLLER_SERVICE = 1
    let mut svc1 = Vec::new();
    put_varint(1, 1, &mut svc1);
    let mut cap1 = Vec::new();
    put_bytes(1, &svc1, &mut cap1);
    put_bytes(1, &cap1, &mut out);

    // VOLUME_ACCESSIBILITY_CONSTRAINTS = 2
    let mut svc2 = Vec::new();
    put_varint(1, 2, &mut svc2);
    let mut cap2 = Vec::new();
    put_bytes(1, &svc2, &mut cap2);
    put_bytes(1, &cap2, &mut out);
    out
}

pub fn encode_probe_response(ready: bool) -> Vec<u8> {
    let mut bval = Vec::new();
    put_bool_always(1, ready, &mut bval);
    let mut out = Vec::new();
    put_bytes(1, &bval, &mut out);
    out
}

pub fn encode_controller_capabilities_response() -> Vec<u8> {
    // 1 = CREATE_DELETE_VOLUME, 3 = LIST_VOLUMES, 5 = CREATE_DELETE_SNAPSHOT, 6 = LIST_SNAPSHOTS
    let mut out = Vec::new();
    for rpc_type in [1u64, 3, 5, 6] {
        let mut rpc = Vec::new();
        put_varint(1, rpc_type, &mut rpc);
        let mut cap = Vec::new();
        put_bytes(1, &rpc, &mut cap);
        put_bytes(1, &cap, &mut out);
    }
    out
}

pub fn encode_volume_msg(
    volume_id: &str,
    capacity_bytes: i64,
    ctx: &BTreeMap<String, String>,
) -> Vec<u8> {
    let mut vol = Vec::new();
    if capacity_bytes > 0 {
        put_varint(1, capacity_bytes as u64, &mut vol);
    }
    put_str(2, volume_id, &mut vol);
    for (k, v) in ctx {
        put_map_entry(3, k, v, &mut vol);
    }
    vol
}

pub fn encode_create_volume_response(
    volume_id: &str,
    capacity_bytes: i64,
    ctx: &BTreeMap<String, String>,
) -> Vec<u8> {
    let vol = encode_volume_msg(volume_id, capacity_bytes, ctx);
    let mut out = Vec::new();
    put_bytes(1, &vol, &mut out);
    out
}

pub fn encode_list_volumes_response(volumes: &[(String, i64)]) -> Vec<u8> {
    let mut out = Vec::new();
    let empty_ctx = BTreeMap::new();
    for (vid, cap) in volumes {
        let vol = encode_volume_msg(vid, *cap, &empty_ctx);
        let mut entry = Vec::new();
        put_bytes(1, &vol, &mut entry);
        put_bytes(1, &entry, &mut out);
    }
    out
}

pub fn encode_snapshot_msg(
    snapshot_id: &str,
    source_volume_id: &str,
    size_bytes: i64,
    created_unix_secs: i64,
    ready: bool,
) -> Vec<u8> {
    let mut ts = Vec::new();
    if created_unix_secs > 0 {
        put_varint(1, created_unix_secs as u64, &mut ts);
    }
    let mut snap = Vec::new();
    if size_bytes > 0 {
        put_varint(1, size_bytes as u64, &mut snap);
    }
    put_str(2, snapshot_id, &mut snap);
    put_str(3, source_volume_id, &mut snap);
    put_bytes(4, &ts, &mut snap);
    put_bool_always(5, ready, &mut snap);
    snap
}

pub fn encode_create_snapshot_response(
    snapshot_id: &str,
    source_volume_id: &str,
    size_bytes: i64,
    created_unix_secs: i64,
) -> Vec<u8> {
    let snap = encode_snapshot_msg(snapshot_id, source_volume_id, size_bytes, created_unix_secs, true);
    let mut out = Vec::new();
    put_bytes(1, &snap, &mut out);
    out
}

pub fn encode_list_snapshots_response(snaps: &[(String, String, i64, i64)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (sid, svid, sz, ts) in snaps {
        let s = encode_snapshot_msg(sid, svid, *sz, *ts, true);
        let mut entry = Vec::new();
        put_bytes(1, &s, &mut entry);
        put_bytes(1, &entry, &mut out);
    }
    out
}

pub fn encode_node_get_info_response(node_id: &str, max_vols: i64) -> Vec<u8> {
    let mut out = Vec::new();
    put_str(1, node_id, &mut out);
    if max_vols > 0 {
        put_varint(2, max_vols as u64, &mut out);
    }
    out
}

pub fn encode_node_capabilities_response() -> Vec<u8> {
    // 1 = STAGE_UNSTAGE_VOLUME, 2 = GET_VOLUME_STATS
    let mut out = Vec::new();
    for rpc_type in [1u64, 2] {
        let mut rpc = Vec::new();
        put_varint(1, rpc_type, &mut rpc);
        let mut cap = Vec::new();
        put_bytes(1, &rpc, &mut cap);
        put_bytes(1, &cap, &mut out);
    }
    out
}

pub fn encode_node_volume_stats_response(avail: i64, total: i64, used: i64) -> Vec<u8> {
    let mut usage = Vec::new();
    put_varint(1, avail.max(0) as u64, &mut usage);
    put_varint(2, total.max(0) as u64, &mut usage);
    put_varint(3, used.max(0) as u64, &mut usage);
    put_varint(4, 1, &mut usage); // VolumeUsage.Unit.BYTES = 1
    let mut out = Vec::new();
    put_bytes(1, &usage, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protobuf_roundtrip_csi_plugin_info() {
        let encoded = encode_plugin_info_response("csi.meshfs.xavdp.pro", "2.5.6");
        let fields = parse_fields(&encoded).unwrap();
        assert_eq!(get_str_field(&fields, 1), "csi.meshfs.xavdp.pro");
        assert_eq!(get_str_field(&fields, 2), "2.5.6");
    }
}
