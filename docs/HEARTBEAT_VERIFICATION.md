# Heartbeat Hash Log — Proof of Observation (観測記録ハッシュログの検証手順)

[`logs/heartbeat.json`](../logs/heartbeat.json) is a public, append-only log of daily read-only observations of Shibarium Mainnet (chain ID 109). Each entry is linked to the previous one by a SHA-256 hash chain, so changing any past value breaks every later hash and is detectable by anyone.

`logs/heartbeat.json` は、Shibarium メインネット（チェーンID 109）を読み取り専用で毎日観測した記録を公開する追記専用ログです。各記録は前日の記録と SHA-256 ハッシュチェーンでつながっているため、過去の値を1つでも変えると以降のハッシュがすべて合わなくなり、誰でも改ざんを検出できます。

The same file is published at `https://shibarium-observatory.pages.dev/logs/heartbeat.json` (no login required).
同じファイルを `https://shibarium-observatory.pages.dev/logs/heartbeat.json` でも公開します（ログイン不要）。

## What each entry records (記録項目)

| Field | Meaning / 意味 |
|---|---|
| `logNumber` | 1, 2, 3, … sequential, no gaps / 1から連番、欠番なし |
| `date` | Observation date in JST, `YYYY-MM-DD`, one entry per day / 観測日（日本時間）、1日1件 |
| `blockNumber` | `eth_blockNumber` from the public RPC / 公開RPCの最新ブロック番号 |
| `gasGwei` | `eth_gasPrice` converted to gwei, exact decimal **string** (no floating-point rounding) / ガス価格（gwei）、浮動小数の丸めを避けるため**文字列**で厳密に記録 |
| `level` | Observatory weather level: `green` = block and gas price readable; `amber` = block readable, gas price unavailable; `gray` = unreadable (no entry is written) / SHIBARIUM OBSERVATORY の天気表示と同じ区分 |
| `observedAt` | Observation time, UTC ISO-8601 with milliseconds, e.g. `2026-12-24T02:55:18.147Z` |
| `source` | RPC host that answered, e.g. `rpc.shibarium.shib.io` |
| `prevHash` | `entryHash` of the previous entry; `null` for the first entry / 直前の記録の `entryHash`（最初は `null`） |
| `entryHash` | SHA-256 of this entry (see below) / この記録の SHA-256 |

Only values actually returned by the public RPC are recorded. If the RPC cannot be read, no entry is written.
公開RPCが実際に返した値だけを記録します。RPCを読めないときは記録を書きません。

Top-level metadata: `schemaVersion: 1`, `chain: "eip155:109"`, `chainName: "Shibarium Mainnet"`, `canonicalSpec: "sorted-keys-compact-json-utf8-sha256"`, `hashAlgorithm: "SHA-256"`, `entries: [...]`.

## Canonical form and hash (正規化の仕様)

`canonicalSpec = "sorted-keys-compact-json-utf8-sha256"`

1. Take one entry object and **remove** its `entryHash` field. / 記録から `entryHash` を除く。
2. Serialise it as JSON with **keys sorted lexicographically by ASCII code point** (for the current fields: `blockNumber, date, gasGwei, level, logNumber, observedAt, prevHash, source`), **no whitespace**, standard JSON string escaping, `null` written as `null`. / キーをASCII順に並べ、空白・改行なしのJSONにする。
3. Encode as **UTF-8** and compute **SHA-256**; write the digest as 64 lowercase hex characters in `entryHash`. / UTF-8バイト列のSHA-256を小文字16進64桁で記録。
4. `entries[0].prevHash` is `null`; for every later entry `entries[i].prevHash` equals `entries[i-1].entryHash`. / 2件目以降の `prevHash` は直前の `entryHash` と同じ。

Example hash input for entry #1 (exact bytes, no trailing newline):

```
{"blockNumber":20453554,"date":"2026-12-24","gasGwei":"1.500000015","level":"green","logNumber":1,"observedAt":"2026-12-24T02:55:18.147Z","prevHash":null,"source":"rpc.shibarium.shib.io"}
```

SHA-256 of those bytes = `4462d30bc9b30e3c4e28d35eba6240ce743ecfb65012a0f3881063522326e05b`

Because `gasGwei` is a decimal string and all other values are integers, strings or `null`, Node.js, Python and `jq` produce byte-identical canonical JSON.
`gasGwei` を文字列にしているため、Node.js・Python・`jq` のどれでも同じバイト列になります。

## Verify (検証コマンド)

Run from the repository root. / リポジトリのルートで実行します。

**1. Bundled verifier (Node.js >= 18, no dependencies) / 同梱の検証スクリプト**

```bash
node scripts/verify_heartbeat.js logs/heartbeat.json
```

Actual output / 実際の出力:

```
PASS entries=1 headHash=4462d30bc9b30e3c4e28d35eba6240ce743ecfb65012a0f3881063522326e05b
```

Exit code `0` = PASS, non-zero = FAIL. On failure each problem is printed, e.g. `FAIL entry[0] ENTRY_HASH_MISMATCH: entryHash does not match the recomputed SHA-256`.

**2. Independent check with Python 3 (standard library only) / Python 3 による独立検証**

```bash
python3 -c "import json,hashlib,sys;d=json.load(open('logs/heartbeat.json'));p=None;ok=all([(lambda b,h:(h==e['entryHash'] and (e['prevHash'] is None if i==0 else e['prevHash']==p) and e['logNumber']==i+1))({k:v for k,v in e.items() if k!='entryHash'},hashlib.sha256(json.dumps({k:v for k,v in e.items() if k!='entryHash'},sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()) for i,e in enumerate(d['entries']) for p in [d['entries'][i-1]['entryHash'] if i else None]]);print('PASS' if ok else 'FAIL');sys.exit(0 if ok else 1)"
```

Actual output / 実際の出力: `PASS` (exit code 0).

**3. Independent check of a single entry with `jq` + `sha256sum` / jq による1件ずつの照合**

```bash
jq -cSj '.entries[0] | del(.entryHash)' logs/heartbeat.json | sha256sum
jq -r '.entries[0].entryHash' logs/heartbeat.json
```

Actual output / 実際の出力:

```
4462d30bc9b30e3c4e28d35eba6240ce743ecfb65012a0f3881063522326e05b  -
4462d30bc9b30e3c4e28d35eba6240ce743ecfb65012a0f3881063522326e05b
```

(`-j` prevents `jq` from adding a trailing newline, which would change the hash. / `-j` は末尾の改行を付けないための指定です。)

## Limits (限界)

- The hash chain shows that the published log has not been altered **after** it was published and copied elsewhere (for example mirrored here and on the website). It does not by itself prove when an entry was first published; comparing independent copies and their publication history is still needed.
- ハッシュチェーンは、公開後にログが書き換えられていないことを示します。最初にいつ公開されたか自体は、このログだけでは証明できないため、複数の公開先の写しと公開履歴を照らし合わせて確認してください。
- The values describe what the public RPC returned at observation time; they are observations, not a statement about the safety of any contract or transaction.
- 記録は観測時点で公開RPCが返した値であり、コントラクトや取引の安全性を示すものではありません。

## Future note (今後の予定)

Optionally, the head `entryHash` could later be anchored on-chain (for example as calldata of a read-only record transaction) so that publication time becomes independently checkable. This is **not implemented**; today the log is produced and verified with read-only RPC calls only.
将来、先頭の `entryHash` をチェーン上に刻む（アンカーする）ことで公開時刻を独立に確認できるようにする案があります。**現時点では未実装**で、ログの作成・検証は読み取り専用のRPC呼び出しだけで行っています。
