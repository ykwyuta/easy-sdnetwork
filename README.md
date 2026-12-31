# easy-sdnetwork

**Tailscale のようなメッシュ VPN を、単一バイナリ `esdn` だけで簡単に構成できるツール (Pure Rust)**

離れた場所にある PC・サーバ同士を、NAT やファイアウォールの内側にあっても
**暗号化された 1 つの IPv4 / IPv6 プライベートネットワーク** にまとめます。
既定の IPv4 範囲は `100.64.0.0/10` で、IPv6 には `fd31:6573:646e:1::/64` を使います。
ノード同士は可能な限り **直接 (P2P) 通信** し、どうしても届かない場合だけ
コーディネーションサーバの **リレー** を経由します。

```
                         ┌──────────── esdn control ────────────┐
                         │ 登録・認証 / IP 割当 / MagicDNS 名      │
                         │ ACL ポリシー → パケットフィルタ配布      │
                         │ ネットワークマップの push              │
                         │ リレー (DERP 相当) / STUN              │
                         └───────▲──────────────────▲────────────┘
                     Noise IK/TCP │                  │ Noise IK/TCP
                                  │                  │
 ┌── 自宅 (NAT の内側) ──┐        │                  │        ┌── 会社 (NAT の内側) ──┐
 │ esdn up               │────────┘                  └────────│ esdn up               │
 │ laptop  100.64.0.1    │◀═══ WireGuard 風 暗号化 UDP (直接) ═══▶│ server  100.64.0.2    │
 └───────────────────────┘     ホールパンチングで NAT 越え       └───────────────────────┘
                               (届かなければリレー経由に自動切替)
```

## 特長

| 機能 | 内容 |
|---|---|
| かんたん構成 | サーバで `esdn control`、各マシンで表示された `esdn up ...` を 1 行実行するだけ |
| 暗号化 | Noise IK (`Noise_IK_25519_ChaChaPoly_BLAKE2s`)。ノードの鍵がそのまま ID。リプレイ防止ウィンドウ、2 分ごとの再鍵交換 |
| NAT 越え | STUN で外部アドレスを取得 → 全候補アドレスへ暗号化 ping → **CallMeMaybe** で相手にも同時に送らせて UDP ホールパンチング。最良 (最低遅延) の直接経路を自動選択 |
| リレー | 直接届かない (対称型 NAT・UDP 遮断) 場合はサーバ経由。通信内容はエンドツーエンドで暗号化されたまま。直接経路が見つかれば自動で切替 |
| MagicDNS | `pc2` / `pc2.esdn` でピアに届く。逆引き (PTR) 対応、それ以外は上流 DNS へ転送可 |
| ACL | Tailscale 風のポリシーファイル (グループ・タグ・ノード名・CIDR・ポート範囲)。サーバがノードごとのパケットフィルタにコンパイルして配布。ステートフル (戻りパケットは自動許可)。ファイル保存で即時反映 |
| 暗号鍵ルーティング | 受信パケットの送信元 IP がそのピアに許された範囲か検査 (なりすまし防止) |
| サブネットルータ | `--advertise-routes 192.168.1.0/24` で背後の LAN を公開 (管理者承認 or autoApprovers) |
| プライベートエンドポイント | 提供ノードの既存 IP または専用のオーバーレイ IP の TCP ポートを、実サービスに割り当てる (専用 IP は経路承認が必要) |
| UDP 中継 | ユーザ空間で `--serve-udp`、`--forward-udp`、SOCKS5 UDP ASSOCIATE |
| 出口ノード | 管理者が承認したノード経由で、SOCKS5・ローカルポート転送のオーバーレイ外通信を中継 |
| ノード鍵の期限 | 既定90日。期限切れのノードを切断し、ネットワークマップから除外 |
| ルータの UDP ポートマッピング | `--upnp` または `--nat-pmp` を明示すると、ルータに期限付きの直接通信ポートを登録 |
| 2 つの動作モード | **ユーザ空間モード** (既定・管理者権限不要・Windows/macOS/Linux): SOCKS5 プロキシ・ポート転送・`--serve` によるポート公開<br>**TUN モード** (Linux / Windows・管理者権限): 本物のネットワークインターフェース `esdn0` (Windows は Wintun)。全アプリがそのまま 100.x や `ピア名.esdn` に通信 |
| 管理 | CLI (`esdn admin ...`) と管理 Web 画面 (localhost のみ) |

## yy-network からの流用

ユーザ空間モードの TCP/IP スタックをはじめ、データプレーンの多くは
[yy-network](https://github.com/ykwyuta/yy-network) のエミュレーションエンジン `netsim-core` を
そのまま依存クレートとして使っています。シミュレータの中で検証済みの実装が、ここでは本物の通信を処理します。

| netsim-core | easy-sdnetwork での用途 |
|---|---|
| `tcp::TcpConn` (3 ウェイハンドシェイク、スライディングウィンドウ、NewReno 輻輳制御、RTO、遅延 ACK、持続タイマ、RST) | ユーザ空間 TCP/IP スタック (`agent/netstack.rs`)。SOCKS5・ポート転送・`--serve`・サブネット中継の TCP は全てこれで終端 |
| `packet::{Ipv4Packet, TcpSegment, UdpDatagram, IcmpPacket}` とエンコーダ (チェックサム込み) | オーバーレイ上の IP パケットの生成。デコーダ (`wire.rs`) は同じ構造体へ復元 |
| `acl::{AclRule, Acl, flow_key, reverse}` | ACL ポリシーのコンパイル先 (ノードごとのパケットフィルタ) とステートフル判定 |
| `addr::Ipv4Cidr` | アドレス範囲・経路・ポリシーの CIDR |
| `dns::{DnsMessage, Rr, RData}` (RFC 1035 形式、名前圧縮) | MagicDNS サーバ |

## クイックスタート

### 1. コーディネーションサーバ (インターネットから届く 1 台)

```sh
esdn control --listen 0.0.0.0:7443 --state esdn-control.json
```

TCP と UDP の 7443 番を開けておきます (UDP は STUN 用)。管理画面は `esdn admin web` が表示する URL を、サーバ上のブラウザで開きます。

`esdn admin` は、状態ファイルの横に作られる `esdn-control.api-token` を読んで管理 API に認証します。
サーバを起動したユーザ (とディレクトリ) で実行してください。状態ファイルを別の場所に置いた場合は `esdn admin --state <状態ファイル> ...` と指定します。

### 2. 参加用の認証キーを発行

```sh
esdn admin authkey --reusable --control vpn.example.com:7443
```

```
参加させるマシンで実行してください:
  esdn up --control vpn.example.com:7443 --control-key Jff...Ljs= --auth-key esdnkey-e2346...
```

### 3. 各マシンで参加

```sh
esdn up --control vpn.example.com:7443 --control-key Jff...Ljs= --auth-key esdnkey-e2346...
```

2 回目以降は鍵とサーバ情報が保存されるので `esdn up` だけで再接続できます
(保存先: `~/.config/esdn/node.json`、Windows は `%APPDATA%\esdn\node.json`)。

```console
$ esdn status
100.64.0.2       laptop               linux    connected (userspace)
100.64.0.1       server               windows  direct 203.0.113.7:41641, tx 1.2MB rx 48.0MB
100.64.0.3       nas                  linux    relay
100.64.0.4       phone-test           linux    offline

$ esdn ping server
pong from server (100.64.0.1) via relay in 24.11ms
pong from server (100.64.0.1) via direct 203.0.113.7:41641 in 8.02ms
pong from server (100.64.0.1) via direct 203.0.113.7:41641 in 7.85ms
```

最初はリレーで届き、ホールパンチングに成功すると直接経路に切り替わります。

## 使い方

### ユーザ空間モード (既定・権限不要・Windows 可)

OS にインターフェースを作らず、プロセス内の TCP/IP スタック (netsim-core) で通信します。

```sh
# このノードのポートをネットワークに公開 (ピアからは http://<このノード名>/ で届く)
esdn up --serve 80=8080 --serve 22          # 80→localhost:8080, 22→localhost:22

# ピアへのポート転送 (ssh -L 相当)
esdn up --forward 2222=server:22            # ssh -p 2222 localhost で server の 22 へ

# SOCKS5 プロキシ (既定 127.0.0.1:1055)。MagicDNS 名もそのまま使える
curl --socks5-hostname 127.0.0.1:1055 http://server/
```

SOCKS5 はオーバーレイ以外の宛先には普通に直接接続するので、ブラウザのプロキシに設定したままで使えます。
ピアからの ping (ICMP echo) にはスタックが応答します。

### TUN モード (Linux / Windows, 管理者権限)

OS に仮想ネットワークインターフェース `esdn0` を作り、OS 自身の TCP/IP スタックで通信します。
ブラウザ・SSH・リモートデスクトップ・ファイル共有など、全てのアプリがそのまま使えます。

```sh
# Linux (root)
sudo esdn up --tun
ping pc2.esdn
ssh user@100.64.0.1
```

```powershell
# Windows (管理者として実行したターミナルで)
esdn.exe up --tun
ping pc2.esdn
mstsc /v:pc2.esdn
```

* ピアのサブネット経路も自動で `esdn0` に向けられます。
* **MagicDNS が OS の名前解決に組み込まれます。** オーバーレイアドレスの 53 番で DNS を待ち受け、
  Windows では NRPT (名前解決ポリシーテーブル)、Linux では systemd-resolved (`resolvectl`) に
  「`*.esdn` だけをここへ問い合わせる」よう登録します。それ以外の名前は今まで通りの DNS で解決されます
  (不要なら `--no-os-dns`)。
* **Windows では [Wintun](https://www.wintun.net/) ドライバを使います。** WireGuard 公式と同じドライバで、インストールは不要です。
  CI の成果物 `esdn-windows-x64` には `wintun.dll` が同梱されています。自分でビルドした場合は wintun.net の zip から
  `bin/amd64/wintun.dll` (ARM64 なら `bin/arm64/`) を `esdn.exe` と同じフォルダに置いてください。
  `wintun.dll` は `esdn.exe` と同じフォルダか `System32` からだけ読み込みます (カレントディレクトリや PATH は探しません)。
* Windows の新しいアダプタは「パブリック ネットワーク」に分類されるため、ピアから自分の PC のサービス (RDP・共有フォルダなど) へ
  接続させたい場合は、そのアダプタをプライベートにするか、ファイアウォールで許可してください
  (`Set-NetConnectionProfile -InterfaceAlias esdn0 -NetworkCategory Private`)。自分からピアへの接続は設定不要です。

### MagicDNS

各ノードは `127.0.0.1:53535` で DNS に応答します (`--dns` で変更、`--dns-upstream 1.1.1.1:53` で他の名前を転送)。

```sh
nslookup -port=53535 server 127.0.0.1        # → 100.64.0.1
nslookup -port=53535 100.64.0.1 127.0.0.1    # → server.esdn
```

ドメインは `esdn control --domain` で変更できます (既定 `esdn`)。

ノード名の A / AAAA と、IPv4 / IPv6 の PTR を扱います。IPv6 はユーザ空間と TUN で利用できます。
IPv6 で直接接続できる環境では、IPv6 の候補を探索して UDP 経路として選べます。制御サーバも
IPv6 から待ち受けるには `esdn control --listen '[::]:7443'` と指定します。
制御サーバと参加ノードを更新すると IPv6 アドレスが割り当てられます。`esdn status --json` の `ip6` で確認できます。

### ユーザ空間の UDP

```sh
# 提供ノード gateway。オーバーレイの UDP 5353 から実 DNS へ中継
esdn up --hostname gateway --serve-udp 5353=192.168.1.10:53

# クライアント。既存の UDP アプリは localhost の転送ポートに接続
esdn up --forward-udp 15353=gateway:5353
dig @127.0.0.1 -p 15353 example.com A
```

SOCKS5 対応アプリは UDP ASSOCIATE も利用できます。UDP の公開やサブネット中継には既存の ACL が適用されます。
ユーザ空間で中継する UDP データグラムのペイロードは最大1232バイトです。SOCKS5 の UDP フラグメントは破棄します。

### サブネットルータ

```sh
# 192.168.1.0/24 の LAN にいるマシンで
esdn up --advertise-routes 192.168.1.0/24
# サーバで承認 (ポリシーの autoApprovers に該当すれば自動承認)
esdn admin approve <ノード名> 192.168.1.0/24
```

他のノードからは `192.168.1.x` がそのノード経由で届きます。
ユーザ空間モードの経路ノードは TCP を実際の宛先へ中継します。経路に含まれていても、経路ノード自身の
ループバック (`127.0.0.0/8`) とリンクローカル (`169.254.0.0/16`、クラウドのメタデータを含む) には中継しません。
TUN モードの経路ノードでは IP 転送 (`sysctl net.ipv4.ip_forward=1`) と、必要に応じて
`iptables -t nat -A POSTROUTING -s 100.64.0.0/10 -o eth0 -j MASQUERADE` を設定してください。

### プライベートエンドポイント

提供ノードの OS から到達できるサービスを、他のピアが専用のオーバーレイ IP で利用できます。サービス側にエージェントを置く必要はありません。提供ノードはユーザ空間モードで起動します。

```sh
# 提供ノード「gateway」。HTTP サービスはここから 192.168.1.10:8000 で到達できる
esdn up --hostname gateway --private-endpoint 100.127.255.10:8080=192.168.1.10:8000

# 管理者が /32 経路を承認。承認済みの他の経路がある場合は併記する
esdn admin approve gateway 100.127.255.10/32

# ユーザ空間モードのクライアントで HTTP サービスに接続
curl --socks5 127.0.0.1:1055 http://100.127.255.10:8080/
```

TUN モードのクライアントは `100.127.255.10:8080` へ直接接続できます。アドレスは `100.127.255.1` から `100.127.255.254` の範囲で、提供ノード間で重複しないものを指定します。`--private-endpoint` は繰り返し指定でき、同じ専用 IP の別ポートにも個別の実宛先を割り当てられます。

アクセス元を絞るには ACL の宛先に `100.127.255.10:8080` を指定します。ポリシーを設定していない場合は全ピアから接続できます。実サービスが受け取る接続の発信元は提供ノードです。TLS を使う場合は、クライアントからサービスの証明書に対応するホスト名で接続できるように名前解決を設定してください。

#### ノードの既存 IP を使う

`--private-endpoint :ポート=実IP:ポート` と指定すると、提供ノードに割り当て済みのオーバーレイ IP の TCP ポートを使います。追加 IP と経路承認は不要です。アクセス元を制限するには ACL の宛先に `gateway:8080` のようにノード名とポートを指定します。同じノードの同じポートを `--serve` と重複指定すると起動時にエラーになります。

```sh
# 提供ノード gateway で、既存オーバーレイ IP の TCP 8080 を中継
esdn up --hostname gateway --private-endpoint :8080=192.168.1.10:8000

# クライアントは SOCKS5 対応アプリから接続
curl --socks5-hostname 127.0.0.1:1055 http://gateway:8080/

# SOCKS5 非対応のアプリは、指定したローカルポートを使う
esdn up --forward 18080=gateway:8080
curl http://127.0.0.1:18080/
```

以上の使い方では提供側・クライアント側ともに TUN は不要です。ユーザ空間モードで中継できるアプリ通信は TCP です。クライアント側は SOCKS5 またはローカルポート転送を使います。

### ACL ポリシー

```sh
esdn control --policy policy.json
```

```jsonc
{
  "groups": { "group:admins": ["alice-laptop", "tag:ops"] },
  "acls": [
    { "action": "accept", "src": ["group:admins"], "dst": ["*:*"] },
    { "action": "accept", "src": ["*"], "dst": ["tag:web:80,443"] },
    { "action": "accept", "src": ["tag:web"], "proto": "tcp", "dst": ["tag:db:5432"] }
  ],
  "autoApprovers": { "routes": { "192.168.0.0/16": ["tag:router"] } }
}
```

* ポリシー上どちらの向きにも許可がないノード同士は、互いのネットワークマップに載らず (名前解決もできず)、リレーも使えません
* セレクタ: `*` / ノード名 / `tag:xxx` / `group:xxx` / IP アドレス・CIDR。宛先は `セレクタ:ポート` (`*`, `22`, `80,443`, `8000-8099`)。IPv6 のリテラルは `[fd31:6573:646e:1::/64]:443` のように括弧で囲みます
* 書かれていない通信は拒否 (暗黙の deny)。ポリシーファイルを指定しなければ全許可
* タグは認証キー発行時に付与 (`esdn admin authkey --tag tag:web`) または `esdn admin tag <node> tag:web`
* **ノード名のセレクタ (と autoApprovers) は、管理者が確定させた名前にだけ一致します。** ホスト名はノードが自分で名乗るため、
  そのままでは認証キーを持つ誰でも `alice-laptop` を名乗って権限を引き継げてしまうからです。名前は次のどちらかで確定します。
  * `esdn admin authkey --name alice-laptop` で発行したキー (使い捨て) で参加させる。参加したノードはその名前になります
  * 参加済みのノードを `esdn admin rename <node> <name>` で改名する (同じ名前への改名でも確定します)

  `esdn admin nodes` では未確定の名前に `?` が付きます。権限はなるべくタグで与えてください
* `//` コメントと末尾カンマが使えます。保存すると 2 秒以内に全ノードへ反映されます
* 例: [`examples/policy.json`](examples/policy.json)

### 出口ノード

```sh
esdn up --hostname gateway --advertise-exit-node
esdn admin approve-exit gateway
esdn up --exit-node gateway
curl --socks5-hostname 127.0.0.1:1055 https://example.com/

# 承認の取り消し
esdn admin approve-exit gateway --revoke
```

ノードと承認済みサブネットには既存の経路を使い、それ以外の TCP・UDP の接続先を選択した出口ノードへ中継します。承認前や取り消し後、出口経路へ送る通信は失敗します。
出口ノードはユーザ空間のプロキシとローカルポート転送を対象にします。OS 全体の既定経路は変更しません。外部ホスト名の解決はクライアント OS で行います。
出口ノードが中継するのはインターネットのアドレスだけで、出口ノード側の LAN (プライベートアドレス: `10.0.0.0/8`・`172.16.0.0/12`・`192.168.0.0/16`・`100.64.0.0/10`・`fc00::/7` など) へは中継しません。
LAN も使わせる場合は、出口ノードを `esdn up --advertise-exit-node --exit-node-allow-lan` で起動するか、その LAN をサブネット経路として広告・承認します。

### iPhone / iPad / Mac から (IKEv2)

アプリを入れずに、OS 標準の IKEv2 VPN でオーバーレイに入れます。IKEv2 は strongSwan に任せ、esdn のノード (TUN モード) をゲートウェイにして、iPhone 用のアドレス範囲をサブネット経路として広告します。
暗号は AES-256-GCM / SHA-384 / ECDH P-384 (PFS あり)、認証は双方とも証明書 (CRL で失効) に固定します。iPhone には構成プロファイルを 1 回入れるだけです。
手順と設定例: [docs/ikev2-iphone.md](docs/ikev2-iphone.md)、[`examples/ikev2/`](examples/ikev2)

### ノード鍵の有効期限

制御サーバは登録時から既定90日でノード鍵を失効させます。`esdn control --node-key-hours 2160` で設定します。`0` は新規鍵を無期限にします。
期限を保存していない既存のノードは、期限を有効にしたサーバで読み込んだ時点から設定時間を数えます。参加用認証キーの期限とは別です。

失効したノードを再参加させるには、新しい参加用キーを発行して `esdn up --new-key --auth-key <参加用キー>` を実行します。新しいノードとして登録されるため、以前の承認経路や出口ノードの承認は必要に応じて設定し直します。

### UPnP / NAT-PMP

```sh
esdn up --upnp
esdn up --nat-pmp 192.168.1.1
```

指定時だけ、対応ルータに直接通信の IPv4 UDP ポートを期限付きで登録します。両方指定すると NAT-PMP を先に試します。NAT-PMP では LAN のルータ IPv4 を指定してください。
取得した外部アドレスはピアの接続候補に加わります。リースは更新し、通常終了時には解放します。マッピングできない環境では既存の STUN とリレーを使えます。

### 管理コマンド

| コマンド | 内容 |
|---|---|
| `esdn admin nodes` | ノード一覧 (オンライン状態・タグ・経路) |
| `esdn admin authkey [--reusable] [--tag tag:x] [--expiry 24] [--name <name>]` | 認証キー発行と参加コマンドの表示 (`--name` は名前を確定させる使い捨てキー) |
| `esdn admin authkeys` | 有効な認証キー |
| `esdn admin delete <node>` | ノードを削除 (接続中なら切断) |
| `esdn admin approve <node> <cidr...>` | サブネット経路の承認 |
| `esdn admin tag <node> <tag...>` / `rename <node> <name>` | タグ / 名前の変更 (改名した名前は ACL で使える確定名になる) |
| `esdn admin web` | 管理画面の URL (API トークン付き) を表示 |
| `esdn status` / `esdn ping <peer>` / `esdn logout` | ノード側 (`esdn up` と同じユーザで実行。`--state` を変えた場合は同じ値を指定) |

管理 Web 画面 (`esdn admin web` が表示する URL) でもノード一覧・経路承認・削除・認証キー発行ができます。

管理 API とノードのローカル API (`127.0.0.1:41112`) はループバックでだけ待ち受け、さらに API トークンで認証します。
トークンは状態ファイルの横の `*.api-token` (所有者だけが読めるファイル) で、起動のたびに作り直されます。
ほかのユーザやブラウザで開いたページからは操作できません。Linux の TUN モードを `sudo esdn up` で動かした場合は、`sudo esdn status` のように同じユーザで実行してください。

## NAT 越えの仕組み

1. 各ノードは 1 つの UDP ソケット (既定 41641) で全てを送受信します。サーバの UDP ポートに STUN Binding Request を送り、
   NAT が割り当てた外部アドレスを知ります。LAN 内アドレスと合わせて「エンドポイント」としてサーバに登録し、
   サーバはそれを全ノードに配布します。
2. 最初のパケットが出るとハンドシェイク (Noise IK) を **相手の全エンドポイントとリレーへ同時に** 送ります。最初に返ってきた経路でセッションが確立します。
3. セッション上の暗号化 ping を全候補へ送り、同時にリレー経由で **CallMeMaybe** を送ります。受け取った側も同時にこちらへ ping を送るので、
   双方の NAT に穴が開きます。pong が返った経路が「生きている直接経路」になり、遅延の最も小さいものに通信が移ります。
4. 直接経路が 6.5 秒応答しなくなるとリレーに戻り、探索を続けます。相手が移動 (IP 変更) しても、新しいアドレスから届いた認証済みパケットを候補に加えて追従します。

### NAT ラボ

`scripts/nat-lab.sh` は Linux のネットワーク名前空間で「2 台のホストがそれぞれ別の NAT ルータ (iptables MASQUERADE) の内側にいる」構成を作り、
実際にホールパンチングが成功すること (`SYMMETRIC=1` では対称型 NAT でリレーにフォールバックすること) を確認します。
h1 は TUN モード (カーネルの `ping` / `curl`)、h2 はユーザ空間モード (netsim-core の TCP) で、両者の相互運用も確認します。CI でも毎回実行しています。

```console
$ cargo build && sudo scripts/nat-lab.sh
== esdn ping (path discovery)
pong from h2 (100.64.0.1) via direct 198.51.100.6:41641 in 0.56ms
...
== HTTP from h1 (kernel TCP) to h2 (netsim-core TCP)
HTTP 200, 456 bytes
OK: hole punched through both NATs
```

## ビルド

```sh
cargo build --release          # target/release/esdn (Windows では esdn.exe)
cargo test                     # 単体テスト + 実ソケットでのエンドツーエンドテスト
```

GitHub Actions が Linux / Windows のバイナリをビルドし、NAT ラボ (Linux) と Wintun を使った TUN モードの検証 (`scripts/windows-tun-test.ps1`、Windows) を実行します。

## 構成

```
src/
  main.rs            CLI (control / admin / up / status / ping / logout)
  control.rs         コーディネーションサーバ: 登録・IP 割当・ネットワークマップ・リレー・STUN・管理 API
  web.rs admin.html  管理 Web 画面
  policy.rs          ACL ポリシー → netsim-core AclRule へのコンパイル
  proto.rs           制御プロトコル (JSON) とリレーフレーム
  secure.rs          Noise IK over TCP (制御チャネル)
  keys.rs            Curve25519 鍵
  wire.rs            データプレーンのパケット形式、IPv4 デコーダ
  replay.rs          リプレイ防止ウィンドウ
  stun.rs            STUN (RFC 8489) Binding
  agent/
    engine.rs        セッション・経路探索 (直接/リレー)・ホールパンチング・暗号鍵ルーティング・パケットフィルタ
    netstack.rs      ユーザ空間 TCP/IP (netsim-core の TCP)
    socks.rs         SOCKS5 / ポート転送
    magicdns.rs      MagicDNS (netsim-core の DNS)
    tun.rs           TUN デバイス (Linux: /dev/net/tun, Windows: Wintun) と OS の DNS 連携
    control_client.rs  サーバとの接続・再接続
tests/mesh.rs        サーバ + 3 ノードのエンドツーエンドテスト (直接/リレー/MagicDNS/サブネット/ACL)
scripts/nat-lab.sh   NAT 越えラボ
scripts/windows-tun-test.ps1  Windows TUN (Wintun) の検証
```

## 現時点の制限・注意

* **セキュリティ監査は受けていません。** 暗号は実績ある `snow` (Noise) を使っていますが、プロトコル全体は独自実装です。重要な用途では WireGuard / Tailscale / Headscale を検討してください。
* TUN モードは Linux と Windows のみ。macOS はユーザ空間モード (SOCKS5・ポート転送・`--serve`) で使います。
* サブネットの経路広告と専用 IP のプライベートエンドポイントは IPv4 です。プライベートエンドポイントは TCP を中継します。
* 出口ノードが対象にするのはユーザ空間の TCP・UDP 中継です。ユーザアカウント / SSO 連携は未実装です。
* リレーはコーディネーションサーバに内蔵されています (サーバは通信内容は読めませんが、誰と誰が通信しているかは分かります)。
* 管理 API とローカル API の API トークンは、同じユーザで動くプロセス (と管理者) なら読めます。マシン自体の乗っ取りは防げません。
* IPv4 フラグメントは、先頭フラグメントが ACL を通ったデータグラムの残りだけを受け付けます。先頭より先に届いた後続フラグメントは最大 2 秒待ち、先頭が通れば一緒に渡します。
