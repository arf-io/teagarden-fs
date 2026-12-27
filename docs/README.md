# TeaGarden documentation

- [Getting started](GETTING_STARTED.md), [Telegram setup](TELEGRAM_SETUP.md), and [user guide](USER_GUIDE.md)
- [Security model](SECURITY_MODEL.md) and [object format](OBJECT_FORMAT.md)
- [Block device](BLOCK_DEVICE.md) and [device formats](FORMAT.md)
- Gateways over a mounted volume: [NFS](NFS_COMPATIBILITY.md), [S3](S3_COMPATIBILITY.md), [Samba](SAMBA_GATEWAY.md) (no code, Samba does the work); [iSCSI scope](ISCSI_SCOPE.md) and [plan](ISCSI_PLAN.md) (not usable); design record [TDD-gateways](design/TDD-gateways.md)
- [Recovery sentence format](RECOVERY_SENTENCE_FORMAT.md), [platforms](SUPPORTED_PLATFORMS.md), and [environment variables](ENVIRONMENT_VARIABLES.md)
- [Troubleshooting](TROUBLESHOOTING.md) and [FAQ](FAQ.md)
- [Optional features](OPTIONAL_FEATURES.md): what is on or off in the default build
- Generated [CLI help](CLI_HELP.txt) and [command reference](CLI_REFERENCE.md)
- [Restoring web and portal](design/WEB-PORTAL-RESTORE.md)

## Restored pre-1.0 documents

These documents were removed at 1.0.0 and are restored from their pre-1.0 text
(names updated from tgcryptfs to TeaGarden). They describe the design as it stood
before 1.0 and the features that return behind cargo features; where one disagrees
with the generated [command reference](CLI_REFERENCE.md) or the
[security model](SECURITY_MODEL.md), those two are current.

- Design: [architecture](ARCHITECTURE.md), [content-addressable block store](CONTENT_ADDRESSABLE_BLOCK_STORE.md), [multi-device sync](MULTI_DEVICE_SYNC_SPEC.md), [sentence references](SentenceRefs_v1_Specification.md), [threat model](THREAT_MODEL.md), [security design](SECURITY.md)
- Block device: [TeaGarden vs. the block device](TEAGARDEN_FS_VS_DEV.md), [block device threat model](TEAGARDEN_DEV_THREAT_MODEL.md), [transports](TEAGARDEN_DEV_TRANSPORTS.md), [benchmarks](TEAGARDEN_DEV_BENCHMARKS.md)
- Sharing, bots and use: [collaboration and sharing](COLLABORATION_AND_SHARING.md), [storage bots by hand](BOTFATHER_SETUP.md), [best practices](BEST_PRACTICES.md), [use cases](USE_CASES.md), [deployment](DEPLOYING_TEAGARDEN.md)
- Release and verification: [verifying releases](VERIFYING.md), [publishing](PUBLISHING.md), [distribution policy](DISTRIBUTION_POLICY.md), [benchmark provenance](BENCHMARK_PROVENANCE.md), [performance benchmarks](PERFORMANCE_BENCHMARKS.md), [benchmark analysis](BENCH_ANALYSIS_2026-06-03.md)
- macOS and future: [File Provider scope](FILEPROVIDER_SCOPE.md) and [Swift plan](SWIFT_FILEPROVIDER_PLAN.md) (the Swift package is under `platform/macos/`), [Time Machine UI spec](TIME_MACHINE_UI_SPEC.md), [V2 roadmap](V2_ROADMAP.md)
- Technical design documents: [`tdds/`](tdds/) (grammar filenames, secure credential storage, wire metadata minimisation)
- Gateways and services: [HTTP API](HTTP_API.md), [API reference](API_REFERENCE.md), [portal administration](PORTAL_ADMIN_GUIDE.md), [NFS](NFS_COMPATIBILITY.md), [S3](S3_COMPATIBILITY.md), [Samba](SAMBA_GATEWAY.md), [iSCSI scope](ISCSI_SCOPE.md) and [plan](ISCSI_PLAN.md)
