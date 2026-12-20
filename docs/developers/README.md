# easy-sdnetwork 開発者ガイド

easy-sdnetwork は、複数のマシンを暗号化された IPv4 / IPv6 オーバーレイに参加させる Rust 製のメッシュ VPN です。単一バイナリ `esdn` が、コーディネーションサーバ、ノードエージェント、管理 CLI の入口になります。コマンドの使い方は [リポジトリの README](../../README.md) を参照してください。このガイドでは、登録・経路配布・TCP と UDP の通信がどのタスクとソースを通るかを扱います。

## 章構成

1. [制御プレーンと管理](control-plane.md) — CLI、ノード登録、永続状態、ネットワークマップ、経路承認、ACL、管理 API
2. [データプレーンと動作モード](data-plane.md) — IPv4 / IPv6、ピア間セッション、NAT 越えとリレー、ユーザ空間 TCP・UDP、TUN、MagicDNS
3. [サービス接続とプライベートエンドポイント](services.md) — SOCKS5、ローカルポート転送、ポート公開、サブネットルータ、プライベートエンドポイント、出口ノード
4. [診断、ビルド、テスト](development.md) — 障害の切り分け、テスト構成、OS 別の検証、`netsim-core` 依存の扱い

## 全体構成

```mermaid
flowchart LR
    A["アプリケーション A"] --> EntryA["SOCKS5・ローカル転送 または TUN"]
    EntryA --> PeerA["エージェント A"]
    PeerA <-->|"直接 UDP"| PeerB["エージェント B"]
    PeerA <-->|"登録・マップ・必要時のリレー"| Control["esdn control"]
    PeerB <-->|"登録・マップ・必要時のリレー"| Control
    PeerB --> EntryB["ユーザ空間 TCP または TUN"]
    EntryB --> B["実サービス B"]
    Admin["esdn admin・管理 Web"] --> Control
```

CLI が引数を解釈し、サーバには `ControlConfig`、エージェントには `AgentConfig` を渡します。Tokio 上でピア間エンジン、制御クライアント、ユーザ空間スタックまたは TUN の入出力を動かします。両アドレスファミリーのノード IP、ピア、経路、ACL はネットワークマップにまとめ、エンジンと各タスクで共有します。 [CLI](../../src/main.rs) · [エージェントの起動](../../src/agent/mod.rs)

## まず読むソース

| 調べたい処理 | 入口 |
| --- | --- |
| ノードが参加し、他のピアに見えるまで | [`main.rs`](../../src/main.rs)、[`agent/control_client.rs`](../../src/agent/control_client.rs)、[`control.rs`](../../src/control.rs) |
| 許可された経路と宛先に届くまで | [`proto.rs`](../../src/proto.rs)、[`policy.rs`](../../src/policy.rs)、[`agent/engine.rs`](../../src/agent/engine.rs) |
| アプリから VPN に TCP データを渡すところ | [`agent/socks.rs`](../../src/agent/socks.rs)、[`agent/netstack.rs`](../../src/agent/netstack.rs) |
| OS のインターフェースや名前解決との連携 | [`agent/tun.rs`](../../src/agent/tun.rs)、[`agent/magicdns.rs`](../../src/agent/magicdns.rs) |
| 実サービスへの接続と動作確認 | [`agent/mod.rs`](../../src/agent/mod.rs)、[`agent/netstack.rs`](../../src/agent/netstack.rs)、[結合テスト](../../tests/mesh.rs) |

yy-network の `netsim-core` を Git 依存として利用します。再利用するのは TCP 状態機械、パケット型、DNS メッセージ形式、CIDR、ACL などです。Tokio、実 UDP ソケット、OS の TCP ソケット、TUN が easy-sdnetwork 側の実行環境を担当します。
