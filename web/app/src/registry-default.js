/* SHIBARIUM OBSERVATORY — bundled copy of config/modules.json, used when the registry cannot be fetched. */
(function (root) {
  root.SODefaultRegistry = {
  "schemaVersion": 1,
  "shellVersion": "0.1.0",
  "brand": "SHIBARIUM OBSERVATORY",
  "modules": [
    {
      "id": "mod-signal",
      "slot": "top",
      "order": 10,
      "version": "1.0.0",
      "status": "live",
      "enabled": true,
      "entry": "modules/mod-signal/v1.0.0/index.js",
      "minShellVersion": "0.1.0",
      "tier": "free",
      "timeoutMs": 5000,
      "dataSchemaVersion": 1
    },
    {
      "id": "mod-weather",
      "slot": "top",
      "order": 20,
      "version": "1.0.0",
      "status": "live",
      "enabled": true,
      "entry": "modules/mod-weather/v1.0.0/index.js",
      "minShellVersion": "0.1.0",
      "tier": "free",
      "timeoutMs": 5000,
      "dataSchemaVersion": 1,
      "external": true
    },
    {
      "id": "mod-tx-simulator",
      "slot": "primary",
      "order": 10,
      "version": "1.0.0",
      "status": "live",
      "enabled": true,
      "entry": "modules/mod-tx-simulator/v1.0.0/index.js",
      "minShellVersion": "0.1.0",
      "tier": "free",
      "timeoutMs": 8000,
      "dataSchemaVersion": 1,
      "hosts": [
        "mod-safety-check"
      ]
    },
    {
      "id": "mod-safety-check",
      "slot": "primary",
      "order": 20,
      "version": "1.0.0",
      "status": "live",
      "enabled": true,
      "entry": null,
      "hosted": true,
      "minShellVersion": "0.1.0",
      "tier": "free",
      "timeoutMs": 5000,
      "dataSchemaVersion": 1
    },
    {
      "id": "mod-rpc-portfolio",
      "slot": "extensions",
      "order": 10,
      "version": "1.0.0",
      "status": "live",
      "enabled": true,
      "entry": "modules/mod-rpc-portfolio/v1.0.0/index.js",
      "minShellVersion": "0.1.0",
      "tier": "free",
      "timeoutMs": 5000,
      "dataSchemaVersion": 1,
      "icon": "wallet"
    },
    {
      "id": "mod-safe-dapps",
      "slot": "extensions",
      "order": 20,
      "version": "0.1.0",
      "status": "coming_soon",
      "enabled": true,
      "entry": null,
      "minShellVersion": "0.1.0",
      "tier": "free",
      "timeoutMs": 5000,
      "dataSchemaVersion": 1,
      "icon": "grid",
      "external": true
    },
    {
      "id": "mod-omamori-radar",
      "slot": "extensions",
      "order": 30,
      "version": "1.0.0",
      "status": "available",
      "enabled": true,
      "entry": "modules/mod-omamori-radar/v1.0.0/index.js",
      "minShellVersion": "0.1.0",
      "tier": "free",
      "timeoutMs": 5000,
      "dataSchemaVersion": 1,
      "icon": "radar"
    },
    {
      "id": "mod-ai-haiku",
      "slot": "extensions",
      "order": 40,
      "version": "0.1.0",
      "status": "coming_soon",
      "enabled": true,
      "entry": null,
      "minShellVersion": "0.1.0",
      "tier": "free",
      "timeoutMs": 5000,
      "dataSchemaVersion": 1,
      "icon": "pen"
    },
    {
      "id": "mod-trade-note",
      "slot": "extensions",
      "order": 50,
      "version": "0.1.0",
      "status": "coming_soon",
      "enabled": true,
      "entry": null,
      "minShellVersion": "0.1.0",
      "tier": "pro",
      "timeoutMs": 5000,
      "dataSchemaVersion": 1,
      "icon": "note",
      "writes": true
    }
  ],
  "labels": {
    "mod-rpc-portfolio": {
      "ja": [
        "残高・履歴データ",
        "BONE・トークン残高と履歴"
      ],
      "en": [
        "Balances & history",
        "BONE and token balances & transfers"
      ]
    },
    "mod-safe-dapps": {
      "ja": [
        "安全なアプリ広場",
        "観測バッジ＋キルスイッチ"
      ],
      "en": [
        "Safe App Plaza",
        "Auto-observation badges + kill switch"
      ]
    },
    "mod-omamori-radar": {
      "ja": [
        "アドレス危険チェック",
        "アドレスを貼るだけで危険サインを確認"
      ],
      "en": [
        "Address risk check",
        "Paste an address to check danger signs"
      ]
    },
    "mod-ai-haiku": {
      "ja": [
        "AI俳句コーナー",
        "今日の1句"
      ],
      "en": [
        "AI Haiku Corner",
        "Today's haiku"
      ]
    },
    "mod-trade-note": {
      "ja": [
        "トレードノート",
        "ブロックチェーンに刻む記録（公開／封印）"
      ],
      "en": [
        "Trade Note",
        "On-chain records (public / sealed)"
      ]
    }
  }
};
})(typeof self !== 'undefined' ? self : this);
