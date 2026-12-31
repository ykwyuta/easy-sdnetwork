# 診断、ビルド、テスト

[開発者ガイド](README.md)

## 障害の切り分け

最初に `esdn status` または `esdn status --json` で、対象ノードの接続状態、割当 IP、ピア、経路、通信量を確認します。サーバ側のノード・広告経路・承認経路は `esdn admin nodes` でも確認できます。必要に応じて `-v`、`-vv` のログで、名前解決、経路、ACL、実ソケットのどこで止まったかを追います。

| 症状 | 確認すること | コード |
| --- | --- | --- |
| 参加できない、マップが届かない | サーバアドレス・公開鍵、参加用キー、制御 TCP の接続結果 | [`control_client.rs`](../../src/agent/control_client.rs)、[`control.rs`](../../src/control.rs) |
| ノード名で届かない | マップ上のノード名とドメイン、SOCKS5 に渡されたホスト名、TUN 利用時の OS 側 DNS 設定 | [`socks.rs`](../../src/agent/socks.rs)、[`magicdns.rs`](../../src/agent/magicdns.rs)、[`tun.rs`](../../src/agent/tun.rs) |
| ピアがリレー経由のまま | `esdn ping <peer>` の経路表示、STUN、候補アドレス、UDP の疎通 | [`engine.rs`](../../src/agent/engine.rs)、[`stun.rs`](../../src/stun.rs) |
| 専用 IP やサブネットへ届かない | 広告と承認の有無、各ノードが受け取ったマップ、専用 IP の重複、TUN の OS 経路 | [`control.rs`](../../src/control.rs)、[`engine.rs`](../../src/agent/engine.rs)、[`tun.rs`](../../src/agent/tun.rs) |
| ピアには届くが TCP ポートが開かない | 対象の宛先 IP・ポートに対応する受信 ACL、提供ノードの待受マップ、実サービスへの TCP 疎通 | [`policy.rs`](../../src/policy.rs)、[`engine.rs`](../../src/agent/engine.rs)、[`netstack.rs`](../../src/agent/netstack.rs) |
| クライアントのアプリだけ接続できない | ユーザ空間ならプロキシ設定かローカル転送先、TUN なら OS の経路とインターフェースを確認 | [`socks.rs`](../../src/agent/socks.rs)、[`tun.rs`](../../src/agent/tun.rs) |

`esdn ping` の成功はノード間の経路を確認するものです。提供ノードの実サービスや ACL まで確認するときは、目的の TCP ポートを SOCKS5、ローカルポート転送、または TUN 経由で試します。

## ビルドと結合テスト

リポジトリのルートで Rust のツールチェーンから実行します。依存クレートは [`Cargo.toml`](../../Cargo.toml) と [`Cargo.lock`](../../Cargo.lock) で確認できます。

```sh
cargo build --locked
cargo test --locked
cargo test --locked --test mesh private_endpoint
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

[`tests/mesh.rs`](../../tests/mesh.rs) は制御サーバ、複数のエージェント、OS の TCP・UDP エコーサーバを起動します。SOCKS5、MagicDNS、IPv4 / IPv6 の直接通信とリレー、サブネット経路、ACL、エンドポイントと出口ノードの承認・取消しを確認します。ノード鍵の失効と NAT-PMP の応答処理は、それぞれのモジュールの単体テストにあります。

## OS と NAT の検証

- [`scripts/nat-lab.sh`](../../scripts/nat-lab.sh) は Linux のネットワーク名前空間と NAT を使い、複数 NAT を挟む接続、直接 UDP、対称型 NAT を想定したリレーフォールバックを検証します。TUN クライアントの OS TCP とユーザ空間 TCP の接続も確認します。
- [`scripts/ikev2-lab.sh`](../../scripts/ikev2-lab.sh) は、strongSwan のクライアントを iPhone 役にして、[`examples/ikev2`](../../examples/ikev2) の設定で IKEv2 ゲートウェイからオーバーレイに入れることを検証します (失効・弱い暗号の拒否、ACL、MagicDNS、ファイアウォールを含む)。手順は [iPhone から接続する](../ikev2-iphone.md) を参照してください。
- [`scripts/windows-tun-test.ps1`](../../scripts/windows-tun-test.ps1) は Windows の Wintun を使うエージェントとユーザ空間エージェントを起動し、アダプタ、IP、ping、OS の MagicDNS、HTTP を検証します。実行には管理者権限と、`esdn.exe` の隣に対応する `wintun.dll` が必要です。
- [GitHub Actions](../../.github/workflows/build.yml) は通常のテストに加え、Linux の NAT ラボと Windows の Wintun テストを実行します。ローカルでユーザ空間の機能を変更した場合は、まず実ソケットの結合テストで確認し、OS に経路を登録する処理の変更は該当 OS のテストで確かめます。

## 共通ライブラリを変更するとき

`netsim-core` は [`Cargo.toml`](../../Cargo.toml) に記載の yy-network の Git リビジョンで固定されています。ローカルで yy-network を編集しても easy-sdnetwork のビルドには自動で反映されません。共通の TCP、パケット、ACL、DNS を変更する場合は、yy-network のシナリオと easy-sdnetwork の結合テストの両方で、仮想リンク上と実ソケット上の振る舞いを確認します。依存先の更新を適用する際は、固定リビジョンとロックファイルを合わせてレビューします。
