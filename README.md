# `podmesh-csi` — Sovereign CSI v1.9 Driver for MeshFS (`csi.meshfs.xavdp.pro`)

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)

`podmesh-csi` implements the **Container Storage Interface (CSI v1.9)** over native HTTP/2 gRPC (`unix:///csi/csi.sock`) for **Kubernetes, k3s, RKE2, OpenShift, and HashiCorp Nomad**, backed directly by MeshFS's `4 MiB` BLAKE3 Content-Addressable Storage pool and OpenRaft quorum metadata.

## Supported CSI Services

- **Identity**: `GetPluginInfo` (`csi.meshfs.xavdp.pro` `2.5.6`), `GetPluginCapabilities`, `Probe`
- **Controller**: `CreateVolume` (with quota enforcement), `DeleteVolume`, `ValidateVolumeCapabilities`, `ListVolumes`, `CreateSnapshot` (instant `O(1)` Merkle CoW snapshot), `DeleteSnapshot`, `ListSnapshots`
- **Node**: `NodeGetInfo`, `NodeGetCapabilities`, `NodeStageVolume`, `NodeUnstageVolume`, `NodePublishVolume` (CAS hydration + Linux `mount --bind`), `NodeUnpublishVolume` (automatic `4 MiB` CAS deduplication commit), `NodeGetVolumeStats`

## Kubernetes Deployment

```bash
kubectl apply -f deploy/kubernetes/podmesh-csi.yaml
```

## License

Copyright (C) 2026 Xavier de Poorter — Distributed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [LICENSE](./LICENSE) and [DEDICATION.md](./DEDICATION.md).

## Work with Xavier de Poorter

I design and build infrastructure, custom applications and SaaS products. If you’re starting a project or need help with an existing system, email me directly at [xavier@xavdp.pro](mailto:xavier@xavdp.pro). A few lines about what you want to build or improve are enough. [Explore my work](https://xavdp.pro/).

---

## Support

If you find this project useful and would like to support its development, you can buy me a coffee:

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-support-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/xavdp)
