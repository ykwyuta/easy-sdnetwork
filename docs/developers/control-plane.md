# 制御プレーンと管理

[開発者ガイド](README.md)

## CLI と構成の保存

[`main.rs`](../../src/main.rs) が `control`、`admin`、`up`、`status`、`ping`、`logout` を振り分けます。`control` はサーバ、`up` はノードエージェントを起動します。`admin` はサーバの管理 API を呼びます。`status`、`ping`、`logout` は実行中のノードのローカル API に要求を送ります。

| 状態 | 所在と内容 |
| --- | --- |
| サーバの永続状態 | [`control.rs`](../../src/control.rs) の `PersistState`。既定の `esdn-control.json` にサーバ鍵、ノード、参加用キーを保存する |
| ノードの永続状態 | [`main.rs`](../../src/main.rs) の `NodeState`。ノード鍵と接続先・サーバ公開鍵をノード側の設定ファイルに保存する |
| サーバの実行時状態 | `Inner` がポリシー、接続中ノード、送信済みマップ、保存待ちなどを管理する |
| エージェントの実行時状態 | [`agent/mod.rs`](../../src/agent/mod.rs) の `Shared` と [`agent/engine.rs`](../../src/agent/engine.rs) の `Engine` が状態表示、ピア、セッション、経路、通信カウンタを管理する |

サーバ・ノードの状態ファイルは、それぞれの鍵を保持します。ノード側のポート中継や広告経路は、`up` の引数から `AgentConfig` に組み立てられます。ノード鍵の再利用と、起動時に指定するサービスの設定は別の処理です。

## 参加からネットワークマップ配布まで

```mermaid
sequenceDiagram
    participant A as 管理者
    participant C as ControlServer
    participant N as ControlClient
    participant E as Engine
    A->>C: 参加用キーを発行
    N->>C: サーバ公開鍵を指定して制御チャネルを接続
    N->>C: Login と参加用キー・広告経路・接続候補
    C->>C: ノード登録・IP 割当・経路承認と ACL の評価
    C-->>N: NetMap
    N-->>E: 制御メッセージ
    E->>E: ピア・経路表・ACL を更新
    E-->>N: 接続候補などの更新を制御チャネルへ送る
```

[`agent/control_client.rs`](../../src/agent/control_client.rs) は制御サーバへの接続・再接続とメッセージの送受信を担当します。[`secure.rs`](../../src/secure.rs) が Noise IK を使う TCP 上の制御チャネルを提供します。サーバの `login` は初回参加時に参加用キーの期限、再利用可否、タグを確認し、ノード鍵で識別するレコードを作ります。登録済みノードの再接続では既存レコードとオーバーレイ IPv4 を再利用します。

[`proto.rs`](../../src/proto.rs) の `NetMap` は自ノード・ピアの情報、オーバーレイのプレフィックスと DNS ドメイン、受信フィルタ、承認待ち経路を持ちます。`PeerInfo` はピアの鍵、IP、名前、到達候補、承認済み経路などを持ちます。サーバは変更をノードへ配布し、エージェントの `apply_netmap` は自身の状態を更新して `watch` チャネルで SOCKS5、TCP スタック、MagicDNS、TUN の各タスクにもマップを共有します。

IPv6 対応ノードには、割り当て済みの IPv4 を ULA プレフィックスに組み込んだ IPv6 アドレスも配布します。ノード鍵の期限はサーバが `key_expires` を永続化し、登録時に決まった時刻を再接続後も使います。制御サーバは期限切れの接続を閉じ、経路を配布対象から外します。更新済みエージェントもマップの期限を監視します。 [IPv6 割当](../../src/ipv6.rs) · [ノードの期限管理](../../src/control.rs)

## 経路承認と ACL

1. エージェントが到達可能な IPv4 プレフィックスを広告します。専用 IP のプライベートエンドポイントは、対応する `/32` も広告に加えます。
2. [`ControlServer::effective_routes`](../../src/control.rs) が、管理コマンドで明示承認された経路と、ポリシーの `autoApprovers` に合う経路を選びます。
3. `published_routes` が専用アドレスの所有者重複を確認し、配布する経路を確定します。経路広告を受け取った状態と、クライアントが使える状態を区別して表示します。
4. [`Policy::compile_for`](../../src/policy.rs) がノード名、タグ、グループ、CIDR、プロトコル、ポートを各ノードの `AclRule` に変換します。サーバはこれをマップに添え、実際の判定は受信エージェントが行います。

ポリシーのノード名セレクタと `autoApprovers` の名前は、`NodeRec::name_confirmed` が真のノードにだけ一致します。ノードが名乗ったホスト名は未確定で、名前付き認証キー (`authkey --name`) での参加か `rename` で確定します。名乗っただけの名前で他ノードの権限や経路の自動承認を得られないようにするためです。 [`NodeFacts`](../../src/policy.rs)

経路承認は「どのノードへ送るか」に作用し、ACL は「その通信を受け付けるか」に作用します。ポリシーファイルを指定しないと既定は全許可です。ポリシーを指定した場合は許可規則に合わない通信が拒否されます。サーバはポリシーファイルを監視し、変更をマップへ反映します。管理 CLI の `approve` は対象ノードの明示承認一覧を置き換えます。

出口ノードの承認はサブネット経路の明示承認と独立します。提供ノードが広告し、管理者が `approve-exit` で承認したときにだけ、マップに出口ノードとして載ります。 [承認の実装](../../src/control.rs)

## 管理とリレーの入口

管理側の入口は既定で localhost に待ち受け、CLI の JSON リクエストと管理 Web を提供します。CLI の変換は [`main.rs`](../../src/main.rs)、状態操作は `ControlServer::admin`、画面は [`web.rs`](../../src/web.rs) と [`admin.html`](../../src/admin.html) にあります。ノード側のローカル API は別の入口で、[`agent/mod.rs`](../../src/agent/mod.rs) が扱います。

どちらの API も、最初の行で状態ファイル横の `*.api-token` と同じトークンを送ったクライアントだけを受け付けます ([`apiauth.rs`](../../src/apiauth.rs))。管理 Web はページ URL のフラグメント (`#token=`) からトークンを読み、`X-Esdn` ヘッダで送ります。Host ヘッダがループバック名でない要求 (DNS リバインディング) は拒否します。

サーバは各ノードの受信フィルタから「どちらかの向きに許可があるノードの組」を求め (`netmaps_and_links`)、マップに載せるピアとリレーの転送先をその組に限ります。

制御チャネル上では、制御 JSON とリレーフレームを [`proto.rs`](../../src/proto.rs) のフレーム種別で区別します。サーバのリレー処理は、受け取ったピア間のデータを宛先ピアのチャネルへ渡します。STUN への応答は、制御サーバが同じ番号で待ち受ける UDP ソケットが担当します。
