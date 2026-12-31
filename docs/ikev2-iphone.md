# iPhone / iPad / Mac から接続する (IKEv2 ゲートウェイ)

iPhone に esdn のアプリを入れなくても、OS 標準の **IKEv2 VPN** でオーバーレイに入れるようにする手順です。

IKEv2 の処理は実績のある [strongSwan](https://www.strongswan.org/) に任せます。esdn はゲートウェイを 1 台のノードとして参加させ、iPhone 用のアドレス範囲をサブネット経路として広告するだけです。esdn のコードは IKEv2 に一切関わりません。2 つの製品は IP 転送と経路だけでつながるので、それぞれ別々に更新できます。

```
iPhone ──IKEv2 (UDP 500/4500)──▶ ゲートウェイ (strongSwan + esdn TUN) ──esdn──▶ 各ノード
10.99.0.x                        IP 転送 + ファイアウォール
```

## 使う暗号

iPhone の標準 VPN が使える方式のうち、最も強い組み合わせに固定します。ゲートウェイはこれ以外を拒否します。

| 項目 | 設定 |
|---|---|
| 鍵交換 | IKEv2、ECDH P-384 (DH グループ 20) |
| 暗号 | AES-256-GCM (IKE と ESP の両方) |
| PRF | HMAC-SHA-384 |
| PFS | 有効 (Child SA の再鍵交換でも P-384) |
| 認証 | 双方とも証明書 (ECDSA P-384)。パスワード認証 (EAP) は使いません |
| 失効 | CRL で確認。CRL が無い、または期限切れなら全員を拒否 |

iPhone 側は構成プロファイル (`.mobileconfig`) を 1 回読み込むだけです。「設定」の VPN 画面で手入力する方法では暗号を指定できないので、使いません。

## 用意するもの

* インターネットから UDP 500 / 4500 が届く Linux マシン (ゲートウェイ)。DNS 名 (例: `vpn.example.com`) を付けておきます
* strongSwan 5.9 以降 (swanctl)。Debian / Ubuntu なら:

  ```sh
  sudo apt install strongswan-swanctl charon-systemd strongswan-pki libstrongswan-standard-plugins
  ```
* 設定例: [`examples/ikev2/`](../examples/ikev2)
  * `pki.sh`: CA と証明書・CRL の作成 (strongSwan の `pki` を呼ぶだけ)
  * `swanctl.conf`: ゲートウェイの IKEv2 設定
  * `firewall.sh`: iPhone ができることを制限する iptables ルール
  * `make-mobileconfig.sh`: iPhone 用の構成プロファイル作成

以下の例では、iPhone 用のアドレス範囲を `10.99.0.0/24` とします。オーバーレイや手元の LAN と重ならない範囲を選んでください。

## 1. ゲートウェイを esdn に参加させる

TUN モードで参加させ、iPhone 用の範囲を経路として広告します。

```sh
sudo esdn up --control vpn.example.com:7443 --control-key <サーバ鍵> --auth-key <キー> \
  --hostname vpngw --tun --advertise-routes 10.99.0.0/24
```

サーバ側で経路を承認します。

```sh
esdn admin approve vpngw 10.99.0.0/24
```

`esdn status` でゲートウェイのオーバーレイアドレス (例: `100.64.0.5`) を確認しておきます。iPhone の DNS (MagicDNS) に使います。

## 2. 証明書を作る

CA の秘密鍵を持つマシン (できればゲートウェイとは別の、ネットワークから切り離せるマシン) で実行します。

```sh
cd examples/ikev2
./pki.sh ca                              # CA と空の CRL
./pki.sh server vpn.example.com          # ゲートウェイの証明書 (名前は接続先の DNS 名)
./pki.sh client iphone-alice             # 端末ごとに 1 枚。PKCS#12 のパスワードを聞かれます
```

ファイルは `./esdn-vpn-pki/` に作られます (所有者だけが読めるファイル)。ゲートウェイには次の 4 つだけをコピーします。

| ファイル | コピー先 |
|---|---|
| `ca/esdn-vpn-ca.crt` | `/etc/swanctl/x509ca/` |
| `server/gateway.crt` | `/etc/swanctl/x509/` |
| `server/gateway.key` | `/etc/swanctl/private/` (権限 600) |
| `crl/esdn-vpn.crl` | `/etc/swanctl/x509crl/` |

CA の秘密鍵 (`ca/esdn-vpn-ca.key`) はゲートウェイに置きません。

## 3. strongSwan を設定する

`examples/ikev2/swanctl.conf` を `/etc/swanctl/conf.d/esdn-iphone.conf` にコピーし、次の値を書き換えます。

* `vpn.example.com`: ゲートウェイの DNS 名 (証明書と同じ名前)
* `10.99.0.0/24`: iPhone 用のアドレス範囲
* `100.64.0.1`: ゲートウェイのオーバーレイアドレス (iPhone に配る DNS)
* `100.64.0.0/10`: オーバーレイのプレフィックス (既定のままなら変更不要)

```sh
sudo systemctl enable --now strongswan     # charon-systemd パッケージのサービス
sudo swanctl --load-all
```

既定はスプリットトンネルです。iPhone はオーバーレイ宛ての通信だけを VPN に流し、それ以外は普段どおり直接インターネットへ出ます。

## 4. ファイアウォール

```sh
sudo POOL=10.99.0.0/24 OVERLAY_IP=100.64.0.5 ESDN_IF=esdn0 examples/ikev2/firewall.sh
```

このスクリプトは、iPhone にできることを次の 2 つに限ります。

* オーバーレイ内のノードへの接続
* ゲートウェイの MagicDNS への問い合わせ

ゲートウェイ自身のほかのサービス、ゲートウェイの LAN、ゲートウェイ経由のインターネットには届きません。オーバーレイ側から iPhone への新規接続も通しません。IPsec で暗号化された通信だけを対象にするので (`-m policy --pol ipsec`)、送信元を偽った暗号化されていないパケットは通りません。

再起動後も残すには、`iptables-persistent` などで保存してください。

## 5. iPhone 用プロファイルを作って入れる

```sh
examples/ikev2/make-mobileconfig.sh vpn.example.com \
  esdn-vpn-pki/clients/iphone-alice.p12 esdn-vpn-pki/ca/esdn-vpn-ca.crt \
  100.64.0.5 esdn > iphone-alice.mobileconfig
```

プロファイルには次の 3 つが入ります。

* CA 証明書
* 端末の証明書と秘密鍵 (PKCS#12、パスワードで暗号化されたまま)
* VPN 設定 (上の暗号と、`*.esdn` の名前解決を MagicDNS に向ける DNS 設定)

PKCS#12 のパスワードはプロファイルに入れていません。インストール時に iPhone が尋ねます。

iPhone での手順:

1. プロファイルを AirDrop、メール、または HTTPS のページで iPhone に送ります。パスワードは別の経路で伝えます。
2. 「設定」→「一般」→「VPN とデバイス管理」でプロファイルをインストールし、PKCS#12 のパスワードを入れます。
3. 「設定」→「VPN」で `esdn` をオンにします。

接続すると、`http://<ノード名>.esdn/` のような名前でオーバーレイのノードに届きます。

macOS でも同じプロファイルを使えます。macOS は、ダブルクリックしてからシステム設定の「プライバシーとセキュリティ」→「プロファイル」でインストールします。

## ACL

esdn から見ると、iPhone の通信は送信元が `10.99.0.0/24` の、ゲートウェイからの通信です。ACL ポリシーを使っている場合は、送信元にこの CIDR を書いて iPhone に許す通信を指定します。書かなければ暗黙の deny で何も届きません。

```jsonc
{ "action": "accept", "src": ["10.99.0.0/24"], "proto": "tcp", "dst": ["tag:web:443", "tag:nas:445"] }
```

ゲートウェイのタグ (例: `tag:vpngw`) を送信元にしたルールは、ゲートウェイ自身の通信にだけ効きます。iPhone の通信には効きません。経路を自動で承認するなら、`"autoApprovers": { "routes": { "10.99.0.0/24": ["tag:vpngw"] } }` を使えます。

## 端末をなくしたとき (失効)

```sh
./pki.sh revoke iphone-alice
sudo cp esdn-vpn-pki/crl/esdn-vpn.crl /etc/swanctl/x509crl/
sudo swanctl --load-creds
sudo swanctl --terminate --ike esdn-iphone --force   # 接続中の SA も切る (全端末が再接続します)
```

CRL の有効期限は 45 日です (`CRL_DAYS` で変更可)。期限が切れるとゲートウェイは全員を拒否します。安全側に倒すためです。月に 1 回は `./pki.sh crl` で作り直してゲートウェイにコピーしてください (cron など)。

## 確認

[`scripts/ikev2-lab.sh`](../scripts/ikev2-lab.sh) は、ネットワーク名前空間の中で iPhone の代わりに strongSwan のクライアントを使い、この手順の設定ファイルをそのまま確かめます。CI でも毎回実行しています。

```sh
cargo build && sudo scripts/ikev2-lab.sh target/debug/esdn
```

確かめる内容:

* 失効した証明書は拒否される
* 弱い暗号 (AES-128 / MODP-2048) は拒否される (`NO_PROPOSAL_CHOSEN`)
* 正しい証明書なら AES-256-GCM / SHA-384 / P-384 で接続できる
* iPhone 役から IKEv2 → ゲートウェイ → esdn を通って、別のノードの HTTP に届く
* esdn の ACL が iPhone 役にも効く (許可したポートだけに届く)
* 配られた DNS (ゲートウェイの MagicDNS) で `srv.esdn` が引ける
* iPhone 役からゲートウェイ自身のサービスには届かず、オーバーレイ側から iPhone 役への新規接続も通らない
* 作ったプロファイルが正しい plist である

ラボのカーネルには IPsec (ESP) が無いことがあるので、ラボの strongSwan はユーザー空間の IPsec (`kernel-libipsec`) を使います。実際のゲートウェイでは、通常どおりカーネルの IPsec を使ってください。

## 注意

* iPhone 実機での接続は CI では確かめられません。プロファイルの値は Apple の構成プロファイルの仕様 (`com.apple.vpn.managed` の IKEv2) に沿っています。
* OpenSSL 3 で作った PKCS#12 は AES-256 で暗号化されます。古い iOS / macOS で読み込めない場合は、`P12_LEGACY=1 ./pki.sh client ...` で作り直してください。この場合は古い暗号 (3DES) になるので、ファイルの受け渡しにはより注意が必要です。
* IPv6 のオーバーレイアドレスは iPhone からは使えません (IPv4 のみ)。
* ゲートウェイはオーバーレイへの入口です。ゲートウェイと CA の秘密鍵は、ほかのノードの鍵と同じように管理してください。
