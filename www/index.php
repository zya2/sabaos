<?php
// SabaOS サンプルページ
// 本物の PHP が CGI で動いていることと、データベースなし（フラットファイル）
// で状態を保存できることを確認するためのページです。

declare(strict_types=1);

// --- フラットファイル・アクセスカウンタ（DBなし） ---------------------------
// 書き込み可能なのは /data だけです（PHPは nobody ユーザーで実行されます）。
// v0.2.0 から /data はディスク上の ext4 パーティションなので、
// 再起動してもカウンタは続きます（fsync で電源断にも備えます）。
$counterFile = '/data/counter.txt';
$count = 0;
$fp = @fopen($counterFile, 'c+');
if ($fp !== false) {
    if (flock($fp, LOCK_EX)) {
        $raw = stream_get_contents($fp);
        $count = (int) trim((string) $raw) + 1;
        rewind($fp);
        ftruncate($fp, 0);
        fwrite($fp, (string) $count);
        fflush($fp);
        if (function_exists('fsync')) {
            fsync($fp); // 電源を切られてもカウンタが巻き戻らないように
        }
        flock($fp, LOCK_UN);
    }
    fclose($fp);
}

// --- GET / POST -------------------------------------------------------------
$name = isset($_GET['name']) && is_string($_GET['name']) ? $_GET['name'] : '';
$message = '';
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $message = isset($_POST['message']) && is_string($_POST['message']) ? $_POST['message'] : '';
}

function h(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
}
?>
<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SabaOS（鯖OS）サンプル</title>
<link rel="stylesheet" href="/style.css">
</head>
<body>
<main>
  <h1>SabaOS（鯖OS）</h1>
  <p class="lead">Webサーバー専用OSの上で、本物のPHPが動いています。</p>

  <section>
    <h2>動作確認</h2>
    <table>
      <tr><th>PHPバージョン</th><td><?= h(phpversion()) ?></td></tr>
      <tr><th>サーバー</th><td><?= h($_SERVER['SERVER_SOFTWARE'] ?? '') ?></td></tr>
      <tr><th>現在時刻（JST）</th><td><?= h(date('Y-m-d H:i:s')) ?></td></tr>
      <tr><th>mbstring</th><td><?= extension_loaded('mbstring') ? '有効（' . h(mb_substr('日本語テスト', 0, 3)) . '）' : '無効' ?></td></tr>
      <tr><th>アクセスカウンタ</th><td><?= $count ?> 回目（/data/counter.txt に保存、DBなし）</td></tr>
      <tr><th>PHP実行方式</th><td><?= h($_SERVER['SABAOS_ENGINE'] ?? 'cgi') ?><?= !empty($_SERVER['HTTPS']) ? ' / HTTPS' : '' ?>（モード: <?= h($_SERVER['SABAOS_MODE'] ?? 'custom') ?>）</td></tr>
    </table>
    <p>このページを再読み込みすると、カウンタが増えます。</p>
  </section>

  <section>
    <h2>GETテスト</h2>
    <?php if ($name !== ''): ?>
      <p>こんにちは、<strong><?= h($name) ?></strong> さん！（$_GET['name'] を受け取りました）</p>
    <?php else: ?>
      <p><a href="/?name=ひろむ">/?name=ひろむ</a> を開くと、GETパラメータが表示されます。</p>
    <?php endif; ?>
  </section>

  <section>
    <h2>POSTテスト</h2>
    <?php if ($message !== ''): ?>
      <p>受け取ったメッセージ: <strong><?= h($message) ?></strong></p>
    <?php endif; ?>
    <form method="post" action="/">
      <label>メッセージ <input type="text" name="message" value="<?= h($message) ?>"></label>
      <button type="submit">送信</button>
    </form>
  </section>

  <footer>
    <p>このページは管理画面（https://同じアドレス:8080/ 、PINはSabaOS画面に表示。自己署名証明書のため警告が出ます）から変更できます。複数サイト・Let's Encrypt自動取得・内蔵ディスクへのインストーラーも管理画面/GUIから使えます。</p>
    <p>SabaOS v0.7.0 — 自作Rust init＋HTTP/HTTPSサーバー / 本物のphp-cgi (FastCGI常駐) / 複数サイト・ACME・インストーラー / データベースなし</p>
  </footer>
</main>
</body>
</html>
