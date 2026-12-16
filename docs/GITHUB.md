# GitHub 公開メモ（zya2/sabaos）

リポジトリ作成時に貼るテキストと手順です。

## リポジトリ名

`sabaos`（Public）

## About（説明文）

```
Webサーバー完全特化の自作OS「SabaOS（鯖OS）」。自作Rust init（PID 1）+ 本物のPHP（FastCGI）+ HTTPS/ACME + 複数サイト + Web管理画面 + Windows Server風GUI。シェル・systemd・nginx・DBなし、フラットファイル前提。
```

## Topics

```
rust, operating-system, web-server, php, fastcgi, https, acme, lets-encrypt, uefi, qemu, self-hosted, virtual-hosts, from-scratch
```

## Website

（なし。空欄でよい）

## リリース v0.7.0 のアセット

- `sabaos-v0.7.0-qemu-windows.zip` — Windows QEMU スターター（まずこれ）
- `sabaos-v0.7.0.img.gz` — 実機/USB 用ディスクイメージ（gzip）
- `sabaos-v0.7.0.img` — 同上（無圧縮、770MiB）
- `sabaos-v0.7.0-update.zip` — OS アップデートパッケージ
  （v0.7.0 以降の管理画面「アップデート」から適用。v0.6.0 以前からは
  使えないので、イメージ書き換えかインストーラー移行を使うこと）

## リリースノート雛形

```markdown
## SabaOS v0.7.0

Webサーバー完全特化の自作OS「SabaOS（鯖OS）」です。
まず `sabaos-v0.7.0-qemu-windows.zip` を解凍して
`run-qemu-windows.bat` をダブルクリックしてください（QEMU が必要）。

### v0.7.0 の新しいところ
- 表示高速化（gzip / keep-alive / ETag・304 / Range 206）
- 統計とログ（管理画面「統計」「ログ」、GUI 統計ページ）
- 自動バックアップ（毎日03:00、フルバックアップ、復元付き）
- OSアップデート機構（A/Bスロット、管理画面から更新・ロールバック）

### 注意
- 実機は UEFI・Secure Boot オフ・有線LAN が前提です。Wi-Fi/ARM64/
  レガシーBIOS は未対応です。
- 管理画面は LAN 内専用です。ポート転送で公開しないでください。
- 詳しくは README.md を見てください。
```

## CI ワークフロー

`docs/ci-build.yml` の内容を、GitHub Web UI で
`.github/workflows/ci-build.yml` として新規作成してください
（connector 経由では `.github/workflows/` を作れないため）。
Actions の Workflow permissions は Read and write にしておくと
リリース添付で詰まりません。

CI はまだ実地で検証できていません（初回実行で確認してください）。
ビルドにはネットワーク（Alpine パッケージと crates のダウンロード）が
必要です。
