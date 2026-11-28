// SPDX-License-Identifier: AGPL-3.0-or-later
//! `podmesh-csi` v2.5.4 — Sovereign CSI Specification v1.9 Driver for MeshFS (`csi.meshfs.xavdp.pro`).
//!
//! Serves native gRPC-over-HTTP/2 (`h2c`) on a Unix Domain Socket (`/csi/csi.sock`) for Kubernetes,
//! k3s, RKE2, OpenShift, and HashiCorp Nomad, and includes built-in gRPC client commands for live
//! verification and health probes without external tooling.

#![forbid(unsafe_code)]

mod grpc_h2;
mod proto;
mod service;

use clap::{Parser, Subcommand};
use grpc_h2::{serve_h2_connection, unary_grpc_call};
use proto::*;
use service::CsiDriver;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

#[derive(Parser, Debug)]
#[command(
    name = "podmesh-csi",
    version = "2.5.4",
    about = "Sovereign Container Storage Interface (CSI v1.9) Driver for MeshFS"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the CSI gRPC-over-HTTP/2 server on a Unix Domain Socket
    Serve {
        /// CSI Unix Domain Socket path (e.g. /csi/csi.sock)
        #[arg(long, default_value = "/csi/csi.sock", env = "CSI_ENDPOINT")]
        endpoint: String,

        /// Node ID reported by NodeGetInfo
        #[arg(long, default_value = "meshfs-node-0", env = "CSI_NODE_ID")]
        node_id: String,

        /// MeshFS REST API endpoint
        #[arg(long, default_value = "http://127.0.0.1:7443", env = "MESHFS_URL")]
        meshfs_url: String,

        /// Local MeshFS data/staging directory
        #[arg(long, default_value = "/var/lib/meshfs", env = "MESHFS_DATA_DIR")]
        data_dir: PathBuf,

        /// Optional Bearer token for authenticated MeshFS API
        #[arg(long, env = "MESHFS_AUTH_TOKEN")]
        auth_token: Option<String>,
    },

    /// Query GetPluginInfo & Probe over a live CSI socket
    Probe {
        #[arg(long, default_value = "/csi/csi.sock", env = "CSI_ENDPOINT")]
        endpoint: String,
    },

    /// Invoke Controller CreateVolume over gRPC
    CreateVolume {
        #[arg(long, default_value = "/csi/csi.sock", env = "CSI_ENDPOINT")]
        endpoint: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = 1073741824)]
        size_bytes: u64,
    },

    /// Invoke NodeStageVolume + NodePublishVolume over gRPC
    PublishVolume {
        #[arg(long, default_value = "/csi/csi.sock", env = "CSI_ENDPOINT")]
        endpoint: String,
        #[arg(long)]
        volume_id: String,
        #[arg(long)]
        staging_path: String,
        #[arg(long)]
        target_path: String,
        #[arg(long, default_value_t = false)]
        readonly: bool,
    },

    /// Invoke NodeUnpublishVolume + NodeUnstageVolume over gRPC
    UnpublishVolume {
        #[arg(long, default_value = "/csi/csi.sock", env = "CSI_ENDPOINT")]
        endpoint: String,
        #[arg(long)]
        volume_id: String,
        #[arg(long)]
        staging_path: String,
        #[arg(long)]
        target_path: String,
    },

    /// Invoke Controller CreateSnapshot (WORM Merkle Snapshot) over gRPC
    CreateSnapshot {
        #[arg(long, default_value = "/csi/csi.sock", env = "CSI_ENDPOINT")]
        endpoint: String,
        #[arg(long)]
        source_volume_id: String,
        #[arg(long)]
        name: String,
    },

    /// Invoke Controller DeleteVolume over gRPC
    DeleteVolume {
        #[arg(long, default_value = "/csi/csi.sock", env = "CSI_ENDPOINT")]
        endpoint: String,
        #[arg(long)]
        volume_id: String,
    },
}

fn normalize_unix_path(ep: &str) -> PathBuf {
    let s = ep
        .trim()
        .strip_prefix("unix://")
        .unwrap_or_else(|| ep.trim());
    PathBuf::from(s)
}

#[cfg(unix)]
async fn call_uds(ep: &str, method: &str, req: &[u8]) -> Result<Vec<u8>, String> {
    let path = normalize_unix_path(ep);
    let stream = UnixStream::connect(&path).await.map_err(|e| {
        format!(
            "failed to connect to CSI socket '{}': {}",
            path.display(),
            e
        )
    })?;
    unary_grpc_call(stream, method, req).await
}

#[cfg(not(unix))]
async fn call_uds(_ep: &str, _method: &str, _req: &[u8]) -> Result<Vec<u8>, String> {
    Err("CSI Unix Domain Socket requires a Unix/Linux host".to_string())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve {
            endpoint,
            node_id,
            meshfs_url,
            data_dir,
            auth_token,
        } => {
            #[cfg(not(unix))]
            {
                let _ = (endpoint, node_id, meshfs_url, data_dir, auth_token);
                eprintln!("ERROR: podmesh-csi serve requires Linux/Unix UDS support");
                std::process::exit(2);
            }
            #[cfg(unix)]
            {
                let sock_path = normalize_unix_path(&endpoint);
                if let Some(parent) = sock_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        if let Err(e) = fs::create_dir_all(parent) {
                            eprintln!("ERROR: failed to create socket parent dir: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                if sock_path.exists() {
                    let _ = fs::remove_file(&sock_path);
                }
                let driver = match CsiDriver::new(node_id.clone(), meshfs_url.clone(), data_dir, auth_token) {
                    Ok(d) => Arc::new(d),
                    Err(e) => {
                        eprintln!("ERROR: {}", e);
                        std::process::exit(1);
                    }
                };
                let listener = match UnixListener::bind(&sock_path) {
                    Ok(l) => l,
                    Err(e) => {
                        eprintln!(
                            "ERROR: failed to bind CSI socket '{}': {}",
                            sock_path.display(),
                            e
                        );
                        std::process::exit(1);
                    }
                };
                println!(
                    "podmesh-csi v2.5.4 listening on unix://{} | driver=csi.meshfs.xavdp.pro | node={} | meshfs={}",
                    sock_path.display(),
                    node_id,
                    meshfs_url
                );

                loop {
                    match listener.accept().await {
                        Ok((stream, _)) => {
                            let drv = Arc::clone(&driver);
                            let h = Arc::new(move |m: String, b: Vec<u8>| {
                                let d = Arc::clone(&drv);
                                async move { d.dispatch(m, b).await }
                            });
                            tokio::spawn(async move {
                                let _ = serve_h2_connection(stream, h).await;
                            });
                        }
                        Err(e) => eprintln!("[podmesh-csi] accept error: {}", e),
                    }
                }
            }
        }
        Commands::Probe { endpoint } => {
            let info_raw = call_uds(&endpoint, "/csi.v1.Identity/GetPluginInfo", &[])
                .await
                .unwrap_or_else(|e| {
                    eprintln!("ERROR: {}", e);
                    std::process::exit(1);
                });
            let info_fields = parse_fields(&info_raw).unwrap_or_default();
            let name = get_str_field(&info_fields, 1);
            let ver = get_str_field(&info_fields, 2);

            let probe_raw = call_uds(&endpoint, "/csi.v1.Identity/Probe", &[])
                .await
                .unwrap_or_else(|e| {
                    eprintln!("ERROR: {}", e);
                    std::process::exit(1);
                });
            let pfields = parse_fields(&probe_raw).unwrap_or_default();
            let mut ready = false;
            for (f, w) in &pfields {
                if *f == 1 {
                    if let WireField::Bytes(b) = w {
                        if let Ok(inner) = parse_fields(b) {
                            ready = get_varint_field(&inner, 1).unwrap_or(0) != 0;
                        }
                    }
                }
            }
            println!(
                "{{\"driver\":\"{}\",\"version\":\"{}\",\"ready\":{}}}",
                name, ver, ready
            );
            if !ready {
                std::process::exit(1);
            }
        }
        Commands::CreateVolume {
            endpoint,
            name,
            size_bytes,
        } => {
            let mut cap = Vec::new();
            put_varint(1, size_bytes, &mut cap);
            let mut req = Vec::new();
            put_str(1, &name, &mut req);
            put_bytes(2, &cap, &mut req);
            let raw = call_uds(&endpoint, "/csi.v1.Controller/CreateVolume", &req)
                .await
                .unwrap_or_else(|e| {
                    eprintln!("ERROR: {}", e);
                    std::process::exit(1);
                });
            let fields = parse_fields(&raw).unwrap_or_default();
            let mut vid = String::new();
            let mut vcap = 0u64;
            for (f, w) in &fields {
                if *f == 1 {
                    if let WireField::Bytes(vb) = w {
                        if let Ok(vf) = parse_fields(vb) {
                            vcap = get_varint_field(&vf, 1).unwrap_or(0);
                            vid = get_str_field(&vf, 2);
                        }
                    }
                }
            }
            println!("{{\"volume_id\":\"{}\",\"capacity_bytes\":{}}}", vid, vcap);
        }
        Commands::PublishVolume {
            endpoint,
            volume_id,
            staging_path,
            target_path,
            readonly,
        } => {
            let mut sreq = Vec::new();
            put_str(1, &volume_id, &mut sreq);
            put_str(3, &staging_path, &mut sreq);
            call_uds(&endpoint, "/csi.v1.Node/NodeStageVolume", &sreq)
                .await
                .unwrap_or_else(|e| {
                    eprintln!("ERROR (Stage): {}", e);
                    std::process::exit(1);
                });

            let mut preq = Vec::new();
            put_str(1, &volume_id, &mut preq);
            put_str(3, &staging_path, &mut preq);
            put_str(4, &target_path, &mut preq);
            if readonly {
                put_bool_always(6, true, &mut preq);
            }
            call_uds(&endpoint, "/csi.v1.Node/NodePublishVolume", &preq)
                .await
                .unwrap_or_else(|e| {
                    eprintln!("ERROR (Publish): {}", e);
                    std::process::exit(1);
                });
            println!(
                "{{\"status\":\"published\",\"volume_id\":\"{}\",\"target_path\":\"{}\"}}",
                volume_id, target_path
            );
        }
        Commands::UnpublishVolume {
            endpoint,
            volume_id,
            staging_path,
            target_path,
        } => {
            let mut ureq = Vec::new();
            put_str(1, &volume_id, &mut ureq);
            put_str(2, &target_path, &mut ureq);
            call_uds(&endpoint, "/csi.v1.Node/NodeUnpublishVolume", &ureq)
                .await
                .unwrap_or_else(|e| {
                    eprintln!("ERROR (Unpublish): {}", e);
                    std::process::exit(1);
                });

            let mut usreq = Vec::new();
            put_str(1, &volume_id, &mut usreq);
            put_str(2, &staging_path, &mut usreq);
            call_uds(&endpoint, "/csi.v1.Node/NodeUnstageVolume", &usreq)
                .await
                .unwrap_or_else(|e| {
                    eprintln!("ERROR (Unstage): {}", e);
                    std::process::exit(1);
                });
            println!(
                "{{\"status\":\"unpublished_and_synced\",\"volume_id\":\"{}\"}}",
                volume_id
            );
        }
        Commands::CreateSnapshot {
            endpoint,
            source_volume_id,
            name,
        } => {
            let mut req = Vec::new();
            put_str(1, &source_volume_id, &mut req);
            put_str(2, &name, &mut req);
            let raw = call_uds(&endpoint, "/csi.v1.Controller/CreateSnapshot", &req)
                .await
                .unwrap_or_else(|e| {
                    eprintln!("ERROR: {}", e);
                    std::process::exit(1);
                });
            let fields = parse_fields(&raw).unwrap_or_default();
            let mut sid = String::new();
            let mut sz = 0u64;
            for (f, w) in &fields {
                if *f == 1 {
                    if let WireField::Bytes(sb) = w {
                        if let Ok(sf) = parse_fields(sb) {
                            sz = get_varint_field(&sf, 1).unwrap_or(0);
                            sid = get_str_field(&sf, 2);
                        }
                    }
                }
            }
            println!("{{\"snapshot_id\":\"{}\",\"size_bytes\":{}}}", sid, sz);
        }
        Commands::DeleteVolume {
            endpoint,
            volume_id,
        } => {
            let mut req = Vec::new();
            put_str(1, &volume_id, &mut req);
            call_uds(&endpoint, "/csi.v1.Controller/DeleteVolume", &req)
                .await
                .unwrap_or_else(|e| {
                    eprintln!("ERROR: {}", e);
                    std::process::exit(1);
                });
            println!("{{\"status\":\"deleted\",\"volume_id\":\"{}\"}}", volume_id);
        }
    }
}
