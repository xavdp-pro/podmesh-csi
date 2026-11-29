// SPDX-License-Identifier: AGPL-3.0-or-later
//! CSI v1.9 `Identity`, `Controller`, and `Node` RPC Implementations for MeshFS (`csi.meshfs.xavdp.pro`).

#![forbid(unsafe_code)]

use crate::grpc_h2::GrpcStatus;
use crate::proto::*;
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DRIVER_NAME: &str = "csi.meshfs.xavdp.pro";
pub const DRIVER_VERSION: &str = "2.5.6";
pub const DEFAULT_VOLUME_BYTES: i64 = 10 * 1024 * 1024 * 1024; // 10 GiB default PVC size

pub struct CsiDriver {
    pub node_id: String,
    pub meshfs_url: String,
    pub data_dir: PathBuf,
    pub auth_token: Option<String>,
    client: Client,
}

impl CsiDriver {
    pub fn new(
        node_id: String,
        meshfs_url: String,
        data_dir: PathBuf,
        auth_token: Option<String>,
    ) -> Result<Self, String> {
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            node_id,
            meshfs_url: meshfs_url.trim_end_matches('/').to_string(),
            data_dir,
            auth_token,
            client,
        })
    }

    fn sanitize_id(raw: &str) -> Result<String, GrpcStatus> {
        let s = raw.trim();
        if s.is_empty()
            || s.len() > 128
            || s.starts_with('.')
            || s.contains("..")
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            return Err(GrpcStatus::invalid_argument(format!(
                "invalid CSI identifier '{}'",
                raw
            )));
        }
        Ok(s.to_string())
    }

    fn backing_mount_dir(&self, volume_id: &str) -> PathBuf {
        self.data_dir.join("mounts").join(volume_id)
    }

    fn req_get(&self, path: &str) -> reqwest::RequestBuilder {
        let mut r = self.client.get(format!("{}{}", self.meshfs_url, path));
        if let Some(ref tok) = self.auth_token {
            r = r.bearer_auth(tok);
        }
        r
    }

    fn req_post(&self, path: &str) -> reqwest::RequestBuilder {
        let mut r = self.client.post(format!("{}{}", self.meshfs_url, path));
        if let Some(ref tok) = self.auth_token {
            r = r.bearer_auth(tok);
        }
        r
    }

    pub async fn dispatch(&self, method_path: String, req_bytes: Vec<u8>) -> Result<Vec<u8>, GrpcStatus> {
        match method_path.as_str() {
            // Identity Service
            "/csi.v1.Identity/GetPluginInfo" => {
                Ok(encode_plugin_info_response(DRIVER_NAME, DRIVER_VERSION))
            }
            "/csi.v1.Identity/GetPluginCapabilities" => Ok(encode_plugin_capabilities_response()),
            "/csi.v1.Identity/Probe" => {
                let ok = self
                    .req_get("/api/v1/meshfs/status")
                    .send()
                    .await
                    .map(|r| r.status().is_success())
                    .unwrap_or(false);
                Ok(encode_probe_response(ok))
            }

            // Controller Service
            "/csi.v1.Controller/ControllerGetCapabilities" => {
                Ok(encode_controller_capabilities_response())
            }
            "/csi.v1.Controller/CreateVolume" => self.create_volume(&req_bytes).await,
            "/csi.v1.Controller/DeleteVolume" => self.delete_volume(&req_bytes).await,
            "/csi.v1.Controller/ValidateVolumeCapabilities" => {
                self.validate_volume_capabilities(&req_bytes).await
            }
            "/csi.v1.Controller/ListVolumes" => self.list_volumes().await,
            "/csi.v1.Controller/CreateSnapshot" => self.create_snapshot(&req_bytes).await,
            "/csi.v1.Controller/DeleteSnapshot" => self.delete_snapshot(&req_bytes).await,
            "/csi.v1.Controller/ListSnapshots" => self.list_snapshots(&req_bytes).await,

            // Node Service
            "/csi.v1.Node/NodeGetInfo" => Ok(encode_node_get_info_response(&self.node_id, 256)),
            "/csi.v1.Node/NodeGetCapabilities" => Ok(encode_node_capabilities_response()),
            "/csi.v1.Node/NodeStageVolume" => self.node_stage_volume(&req_bytes).await,
            "/csi.v1.Node/NodeUnstageVolume" => self.node_unstage_volume(&req_bytes).await,
            "/csi.v1.Node/NodePublishVolume" => self.node_publish_volume(&req_bytes).await,
            "/csi.v1.Node/NodeUnpublishVolume" => self.node_unpublish_volume(&req_bytes).await,
            "/csi.v1.Node/NodeGetVolumeStats" => self.node_get_volume_stats(&req_bytes).await,

            other => Err(GrpcStatus::unimplemented(format!(
                "unsupported CSI method '{}'",
                other
            ))),
        }
    }

    async fn create_volume(&self, req_bytes: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
        let fields = parse_fields(req_bytes).map_err(GrpcStatus::invalid_argument)?;
        let raw_name = get_str_field(&fields, 1);
        let volume_id = Self::sanitize_id(&raw_name)?;

        let mut required_bytes = DEFAULT_VOLUME_BYTES;
        for (fnum, wf) in &fields {
            if *fnum == 2 {
                if let WireField::Bytes(cap_bytes) = wf {
                    if let Ok(cfields) = parse_fields(cap_bytes) {
                        if let Some(req_b) = get_varint_field(&cfields, 1) {
                            if req_b > 0 {
                                required_bytes = req_b as i64;
                            }
                        }
                    }
                }
            }
        }
        let params = get_map_field(&fields, 4);

        let resp = self
            .req_post("/api/v1/meshfs/volumes")
            .json(&json!({ "name": volume_id }))
            .send()
            .await
            .map_err(|e| GrpcStatus::internal(format!("MeshFS CreateVolume HTTP failed: {}", e)))?;
        if !resp.status().is_success() && resp.status().as_u16() != 409 {
            let txt = resp.text().await.unwrap_or_default();
            return Err(GrpcStatus::internal(format!(
                "MeshFS CreateVolume rejected: {}",
                txt
            )));
        }

        let _ = self
            .req_post("/api/v1/meshfs/volumes/quota")
            .json(&json!({
                "volume": volume_id,
                "max_bytes": required_bytes as u64,
            }))
            .send()
            .await;

        let backing = self.backing_mount_dir(&volume_id);
        let _ = fs::create_dir_all(&backing);

        let mut ctx = BTreeMap::new();
        ctx.insert("driver".to_string(), DRIVER_NAME.to_string());
        ctx.insert("meshfsUrl".to_string(), self.meshfs_url.clone());
        for (k, v) in params {
            ctx.insert(k, v);
        }

        Ok(encode_create_volume_response(
            &volume_id,
            required_bytes,
            &ctx,
        ))
    }

    async fn delete_volume(&self, req_bytes: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
        let fields = parse_fields(req_bytes).map_err(GrpcStatus::invalid_argument)?;
        let volume_id = Self::sanitize_id(&get_str_field(&fields, 1))?;
        let resp = self
            .req_post("/api/v1/meshfs/volumes/delete")
            .json(&serde_json::json!({ "name": volume_id }))
            .send()
            .await
            .map_err(|e| GrpcStatus::internal(e.to_string()))?;
        if !resp.status().is_success() && resp.status().as_u16() != 404 {
            let txt = resp.text().await.unwrap_or_default();
            return Err(GrpcStatus::internal(format!(
                "MeshFS volume delete failed for '{}': {}",
                volume_id, txt
            )));
        }
        let backing = self.backing_mount_dir(&volume_id);
        if backing.exists() {
            let _ = fs::remove_dir_all(&backing);
        }
        Ok(Vec::new())
    }

    async fn validate_volume_capabilities(&self, req_bytes: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
        let fields = parse_fields(req_bytes).map_err(GrpcStatus::invalid_argument)?;
        let volume_id = Self::sanitize_id(&get_str_field(&fields, 1))?;
        let vols = self.fetch_volumes_json().await?;
        let exists = vols
            .iter()
            .any(|v| v.get("name").and_then(Value::as_str) == Some(volume_id.as_str()));
        if !exists {
            return Err(GrpcStatus::not_found(format!(
                "volume '{}' not found",
                volume_id
            )));
        }
        let mut confirmed = Vec::new();
        for (f, w) in &fields {
            if *f == 3 {
                if let WireField::Bytes(cap) = w {
                    put_bytes(2, cap, &mut confirmed);
                }
            }
        }
        let mut out = Vec::new();
        put_bytes(1, &confirmed, &mut out);
        Ok(out)
    }

    async fn fetch_volumes_json(&self) -> Result<Vec<Value>, GrpcStatus> {
        let resp = self
            .req_get("/api/v1/meshfs/volumes")
            .send()
            .await
            .map_err(|e| GrpcStatus::internal(e.to_string()))?;
        let val: Value = resp
            .json()
            .await
            .map_err(|e| GrpcStatus::internal(e.to_string()))?;
        if let Some(arr) = val.get("volumes").and_then(Value::as_array) {
            return Ok(arr.clone());
        }
        if let Some(obj) = val.get("volumes").and_then(Value::as_object) {
            return Ok(obj.values().cloned().collect());
        }
        Ok(Vec::new())
    }

    async fn list_volumes(&self) -> Result<Vec<u8>, GrpcStatus> {
        let vols = self.fetch_volumes_json().await?;
        let mut entries = Vec::new();
        for v in vols {
            if let Some(name) = v.get("name").and_then(Value::as_str) {
                let cap = v
                    .get("maxBytes")
                    .or_else(|| v.get("max_bytes"))
                    .and_then(Value::as_i64)
                    .filter(|&c| c > 0)
                    .unwrap_or(DEFAULT_VOLUME_BYTES);
                entries.push((name.to_string(), cap));
            }
        }
        Ok(encode_list_volumes_response(&entries))
    }

    async fn create_snapshot(&self, req_bytes: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
        let fields = parse_fields(req_bytes).map_err(GrpcStatus::invalid_argument)?;
        let source_volume_id = Self::sanitize_id(&get_str_field(&fields, 1))?;
        let snap_name = Self::sanitize_id(&get_str_field(&fields, 2))?;

        // Flush any locally staged files into MeshFS 4 MiB CAS before sealing the Merkle snapshot!
        let backing = self.backing_mount_dir(&source_volume_id);
        if backing.exists() {
            self.sync_local_dir_to_cas(&source_volume_id, &backing)
                .await?;
        }

        let resp = self
            .req_post("/api/v1/meshfs/snapshots")
            .json(&json!({
                "volume": source_volume_id,
                "name": snap_name,
            }))
            .send()
            .await
            .map_err(|e| GrpcStatus::internal(format!("CreateSnapshot HTTP failed: {}", e)))?;
        if !resp.status().is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(GrpcStatus::internal(format!(
                "CreateSnapshot failed: {}",
                txt
            )));
        }
        let body: Value = resp.json().await.unwrap_or_default();
        let size_bytes = body
            .pointer("/snapshot/totalBytes")
            .or_else(|| body.pointer("/snapshot/total_bytes"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let snapshot_id = format!("{}@{}", source_volume_id, snap_name);
        Ok(encode_create_snapshot_response(
            &snapshot_id,
            &source_volume_id,
            size_bytes,
            now_secs,
        ))
    }

    async fn delete_snapshot(&self, req_bytes: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
        let fields = parse_fields(req_bytes).map_err(GrpcStatus::invalid_argument)?;
        let snapshot_id = get_str_field(&fields, 1);
        if let Some((vol, sname)) = snapshot_id.split_once('@') {
            let v = Self::sanitize_id(vol)?;
            let s = Self::sanitize_id(sname)?;
            let _ = self
                .req_post("/api/v1/meshfs/snapshots/delete")
                .json(&json!({ "volume": v, "name": s }))
                .send()
                .await;
        }
        Ok(Vec::new())
    }

    async fn list_snapshots(&self, req_bytes: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
        let fields = parse_fields(req_bytes).map_err(GrpcStatus::invalid_argument)?;
        let filter_vol = get_str_field(&fields, 3);
        let filter_snap = get_str_field(&fields, 4);

        let resp = self
            .req_get("/api/v1/meshfs/snapshots")
            .send()
            .await
            .map_err(|e| GrpcStatus::internal(e.to_string()))?;
        let val: Value = resp.json().await.unwrap_or_default();
        let arr = val
            .get("snapshots")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut entries = Vec::new();
        for s in arr {
            let vol = s.get("volume").and_then(Value::as_str).unwrap_or("default");
            let name = s.get("name").and_then(Value::as_str).unwrap_or("");
            if name.is_empty() {
                continue;
            }
            let sid = format!("{}@{}", vol, name);
            if !filter_vol.is_empty() && filter_vol != vol {
                continue;
            }
            if !filter_snap.is_empty() && filter_snap != sid {
                continue;
            }
            let sz = s
                .get("totalBytes")
                .or_else(|| s.get("total_bytes"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            entries.push((sid, vol.to_string(), sz, 0));
        }
        Ok(encode_list_snapshots_response(&entries))
    }

    async fn hydrate_cas_to_local_dir(&self, volume_id: &str, dir: &Path) -> Result<(), GrpcStatus> {
        fs::create_dir_all(dir).map_err(|e| GrpcStatus::internal(e.to_string()))?;
        let vols = self.fetch_volumes_json().await?;
        let Some(vol) = vols
            .iter()
            .find(|v| v.get("name").and_then(Value::as_str) == Some(volume_id))
        else {
            return Ok(());
        };
        if let Some(files_obj) = vol.get("files").and_then(Value::as_object) {
            let mut expected_rel_set = std::collections::HashSet::new();
            for rel_key in files_obj.keys() {
                let normalized = rel_key.replace('\\', "/");
                let clean = normalized.trim_start_matches('/');
                if clean.is_empty()
                    || clean
                        .split('/')
                        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
                {
                    continue;
                }
                expected_rel_set.insert(clean.to_string());

                // Traverse component-by-component refusing any symlink under `dir`!
                let mut cursor = dir.to_path_buf();
                let segments: Vec<&str> = clean.split('/').collect();
                for (idx, seg) in segments.iter().enumerate() {
                    cursor.push(seg);
                    let is_last = idx + 1 == segments.len();
                    if let Ok(smeta) = fs::symlink_metadata(&cursor) {
                        if smeta.file_type().is_symlink() {
                            return Err(GrpcStatus::internal(format!(
                                "refusing symlink during CSI hydration: '{}'",
                                cursor.display()
                            )));
                        }
                        if !is_last && !smeta.is_dir() {
                            let _ = fs::remove_file(&cursor);
                        } else if is_last && smeta.is_dir() {
                            let _ = fs::remove_dir_all(&cursor);
                        }
                    }
                    if !is_last {
                        fs::create_dir_all(&cursor)
                            .map_err(|e| GrpcStatus::internal(e.to_string()))?;
                    }
                }
                let local_path = cursor;

                let expected_digest = files_obj
                    .get(rel_key)
                    .and_then(|f| f.get("digest"))
                    .and_then(Value::as_str)
                    .map(|d| d.strip_prefix("blake3:").unwrap_or(d));
                if let Ok(smeta) = fs::symlink_metadata(&local_path) {
                    if smeta.is_file() {
                        if let (Ok(existing), Some(exp_hex)) = (fs::read(&local_path), expected_digest) {
                            if blake3::hash(&existing).to_hex().as_str() == exp_hex {
                                continue;
                            }
                        }
                    }
                }
                let dl = self
                    .req_get("/api/v1/meshfs/files/download")
                    .query(&[("volume", volume_id), ("path", rel_key.as_str())])
                    .send()
                    .await
                    .map_err(|e| GrpcStatus::internal(e.to_string()))?;
                if !dl.status().is_success() {
                    return Err(GrpcStatus::internal(format!(
                        "CSI hydration download failed for '{}': HTTP {}",
                        rel_key,
                        dl.status()
                    )));
                }
                let bytes = dl
                    .bytes()
                    .await
                    .map_err(|e| GrpcStatus::internal(e.to_string()))?;

                // Re-verify entire component chain synchronously AFTER network `.await`
                // and open temp file with O_NOFOLLOW + create_new so a concurrent process
                // cannot swap any directory or file component for a symlink!
                let mut post_cursor = dir.to_path_buf();
                for (idx, seg) in segments.iter().enumerate() {
                    post_cursor.push(seg);
                    let is_last = idx + 1 == segments.len();
                    if let Ok(smeta) = fs::symlink_metadata(&post_cursor) {
                        if smeta.file_type().is_symlink() {
                            return Err(GrpcStatus::internal(format!(
                                "refusing symlink race during CSI hydration: '{}'",
                                post_cursor.display()
                            )));
                        }
                        if !is_last && !smeta.is_dir() {
                            return Err(GrpcStatus::internal(
                                "non-directory component encountered during CSI hydration",
                            ));
                        }
                    } else if !is_last {
                        fs::create_dir_all(&post_cursor)
                            .map_err(|e| GrpcStatus::internal(e.to_string()))?;
                    }
                }
                let seq_nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let tmp_path = local_path.with_extension(format!(
                    "csitmp.{}.{}",
                    std::process::id(),
                    seq_nanos
                ));
                {
                    use std::io::Write;
                    let mut opts = fs::OpenOptions::new();
                    opts.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.custom_flags(libc::O_NOFOLLOW);
                    }
                    let mut tf = opts
                        .open(&tmp_path)
                        .map_err(|e| GrpcStatus::internal(e.to_string()))?;
                    tf.write_all(&bytes)
                        .map_err(|e| GrpcStatus::internal(e.to_string()))?;
                    tf.sync_all()
                        .map_err(|e| GrpcStatus::internal(e.to_string()))?;
                }
                if let Ok(lm) = fs::symlink_metadata(&local_path) {
                    if lm.file_type().is_symlink() {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(GrpcStatus::internal(
                            "refusing target symlink on CSI hydration commit",
                        ));
                    }
                }
                fs::rename(&tmp_path, &local_path)
                    .map_err(|e| GrpcStatus::internal(e.to_string()))?;
            }
            prune_stale_local_files(dir, dir, &expected_rel_set)?;
        }
        Ok(())
    }

    async fn sync_local_dir_to_cas(&self, volume_id: &str, dir: &Path) -> Result<(), GrpcStatus> {
        if !dir.exists() {
            return Ok(());
        }
        let mut stack = vec![dir.to_path_buf()];
        while let Some(cur) = stack.pop() {
            let entries = fs::read_dir(&cur).map_err(|e| GrpcStatus::internal(e.to_string()))?;
            for entry in entries {
                let entry = entry.map_err(|e| GrpcStatus::internal(e.to_string()))?;
                let ft = entry
                    .file_type()
                    .map_err(|e| GrpcStatus::internal(e.to_string()))?;
                let p = entry.path();
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    stack.push(p);
                } else if ft.is_file() {
                    let rel = p
                        .strip_prefix(dir)
                        .map_err(|e| GrpcStatus::internal(e.to_string()))?;
                    let rel_slash = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
                    let bytes =
                        fs::read(&p).map_err(|e| GrpcStatus::internal(e.to_string()))?;
                    let up = self
                        .req_post("/api/v1/meshfs/files/stream")
                        .query(&[("volume", volume_id), ("path", rel_slash.as_str())])
                        .body(bytes)
                        .send()
                        .await
                        .map_err(|e| GrpcStatus::internal(e.to_string()))?;
                    if !up.status().is_success() {
                        let txt = up.text().await.unwrap_or_default();
                        return Err(GrpcStatus::internal(format!(
                            "CAS sync failed for '{}': {}",
                            rel_slash, txt
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    async fn node_stage_volume(&self, req_bytes: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
        let fields = parse_fields(req_bytes).map_err(GrpcStatus::invalid_argument)?;
        let volume_id = Self::sanitize_id(&get_str_field(&fields, 1))?;
        let staging_path = get_str_field(&fields, 3);
        if staging_path.is_empty() {
            return Err(GrpcStatus::invalid_argument(
                "staging_target_path is required",
            ));
        }

        let backing = self.backing_mount_dir(&volume_id);
        self.hydrate_cas_to_local_dir(&volume_id, &backing).await?;
        bind_mount_dir(&backing, Path::new(&staging_path), false)?;
        Ok(Vec::new())
    }

    async fn node_unstage_volume(&self, req_bytes: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
        let fields = parse_fields(req_bytes).map_err(GrpcStatus::invalid_argument)?;
        let volume_id = Self::sanitize_id(&get_str_field(&fields, 1))?;
        let staging_path = get_str_field(&fields, 2);
        if !staging_path.is_empty() {
            unmount_dir(Path::new(&staging_path));
        }
        let backing = self.backing_mount_dir(&volume_id);
        self.sync_local_dir_to_cas(&volume_id, &backing).await?;
        Ok(Vec::new())
    }

    async fn node_publish_volume(&self, req_bytes: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
        // Official CSI v1.9 NodePublishVolumeRequest field numbers:
        // 1 = volume_id, 2 = publish_context, 3 = staging_target_path, 4 = target_path,
        // 5 = volume_capability, 6 = readonly
        let fields = parse_fields(req_bytes).map_err(GrpcStatus::invalid_argument)?;
        let volume_id = Self::sanitize_id(&get_str_field(&fields, 1))?;
        let staging_path = get_str_field(&fields, 3);
        let target_path = get_str_field(&fields, 4);
        let readonly = get_varint_field(&fields, 6).unwrap_or(0) != 0;
        if target_path.is_empty() {
            return Err(GrpcStatus::invalid_argument("target_path is required"));
        }

        let src = if !staging_path.is_empty() && Path::new(&staging_path).exists() {
            PathBuf::from(staging_path)
        } else {
            let b = self.backing_mount_dir(&volume_id);
            self.hydrate_cas_to_local_dir(&volume_id, &b).await?;
            b
        };
        bind_mount_dir(&src, Path::new(&target_path), readonly)?;
        Ok(Vec::new())
    }

    async fn node_unpublish_volume(&self, req_bytes: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
        let fields = parse_fields(req_bytes).map_err(GrpcStatus::invalid_argument)?;
        let volume_id = Self::sanitize_id(&get_str_field(&fields, 1))?;
        let target_path = get_str_field(&fields, 2);
        if !target_path.is_empty() {
            let tp = Path::new(&target_path);
            if tp.exists() {
                let _ = self.sync_local_dir_to_cas(&volume_id, tp).await;
                unmount_dir(tp);
            }
        }
        let backing = self.backing_mount_dir(&volume_id);
        self.sync_local_dir_to_cas(&volume_id, &backing).await?;
        Ok(Vec::new())
    }

    async fn node_get_volume_stats(&self, req_bytes: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
        let fields = parse_fields(req_bytes).map_err(GrpcStatus::invalid_argument)?;
        let volume_id = Self::sanitize_id(&get_str_field(&fields, 1))?;
        let vols = self.fetch_volumes_json().await?;
        let mut used = 0i64;
        let mut total = DEFAULT_VOLUME_BYTES;
        if let Some(v) = vols
            .iter()
            .find(|v| v.get("name").and_then(Value::as_str) == Some(volume_id.as_str()))
        {
            if let Some(m) = v
                .get("maxBytes")
                .or_else(|| v.get("max_bytes"))
                .and_then(Value::as_i64)
                .filter(|&c| c > 0)
            {
                total = m;
            }
            if let Some(files) = v.get("files").and_then(Value::as_object) {
                for f in files.values() {
                    used += f.get("size").and_then(Value::as_i64).unwrap_or(0);
                }
            }
        }
        let avail = (total - used).max(0);
        Ok(encode_node_volume_stats_response(avail, total, used))
    }
}

fn prune_stale_local_files(
    root: &Path,
    cur: &Path,
    expected_rel_set: &std::collections::HashSet<String>,
) -> Result<(), GrpcStatus> {
    if !cur.exists() {
        return Ok(());
    }
    let entries = fs::read_dir(cur).map_err(|e| GrpcStatus::internal(e.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|e| GrpcStatus::internal(e.to_string()))?;
        let p = entry.path();
        let ft = entry
            .file_type()
            .map_err(|e| GrpcStatus::internal(e.to_string()))?;
        if ft.is_symlink() {
            let _ = fs::remove_file(&p);
            continue;
        }
        if ft.is_dir() {
            prune_stale_local_files(root, &p, expected_rel_set)?;
        } else if ft.is_file() {
            if let Ok(rel) = p.strip_prefix(root) {
                let rel_norm = rel.to_string_lossy().replace('\\', "/");
                if !expected_rel_set.contains(&rel_norm) {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }
    Ok(())
}

fn is_mounted_linux(target: &Path) -> bool {
    if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
        let t = target.to_string_lossy();
        for line in mounts.lines() {
            let mut parts = line.split_whitespace();
            let _dev = parts.next();
            if let Some(mp) = parts.next() {
                if mp == t {
                    return true;
                }
            }
        }
    }
    false
}

fn bind_mount_dir(src: &Path, target: &Path, readonly: bool) -> Result<(), GrpcStatus> {
    fs::create_dir_all(src).map_err(|e| GrpcStatus::internal(e.to_string()))?;
    fs::create_dir_all(target).map_err(|e| GrpcStatus::internal(e.to_string()))?;

    #[cfg(target_os = "linux")]
    {
        if !is_mounted_linux(target) {
            let status = Command::new("mount")
                .arg("--bind")
                .arg(src)
                .arg(target)
                .status()
                .map_err(|e| GrpcStatus::internal(format!("mount --bind failed: {}", e)))?;
            if !status.success() {
                return Err(GrpcStatus::internal(format!(
                    "mount --bind '{}' -> '{}' exited with {}",
                    src.display(),
                    target.display(),
                    status
                )));
            }
        }
        if readonly {
            let ro_status = Command::new("mount")
                .args(["-o", "remount,bind,ro"])
                .arg(target)
                .status()
                .map_err(|e| {
                    unmount_dir(target);
                    GrpcStatus::internal(format!("remount,bind,ro failed: {}", e))
                })?;
            if !ro_status.success() {
                unmount_dir(target);
                return Err(GrpcStatus::internal(format!(
                    "remount,bind,ro on '{}' exited with {}",
                    target.display(),
                    ro_status
                )));
            }
        }
        return Ok(());
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = readonly;
        Ok(())
    }
}

fn unmount_dir(target: &Path) {
    #[cfg(target_os = "linux")]
    {
        if is_mounted_linux(target) {
            let _ = Command::new("umount").arg(target).status();
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = target;
    }
}
