# Changelog

本專案的所有重要變更都記錄在這個檔案。

格式依循 [Keep a Changelog](https://keepachangelog.com/zh-TW/1.1.0/)，
版本號依循 [Semantic Versioning](https://semver.org/lang/zh-TW/)。

## [Unreleased]

## [0.3.2] - 2026-12-28

### Changed
- 不再搬移 `splunk_monitoring_console` 的 lookup（例如 `assets.csv`）：由 Splunk 自己產生，內容只對原本那台主機有意義。

### Fixed
- `import --overwrite` 會把 saved search 的 `action.email.use_tls`、`action.webhook.enable_allowlist` 等欄位清成空值：這些預設值在 `alert_actions.conf`。改為還原成該檔的值；查不到預設值的布林、數字欄位保留原值。`dispatchAs` 還原成 `owner`。
- 沒有要更新既有物件的類別，不再顯示「取不到新主機的 [default]」。

## [0.3.1] - 2026-12-28

### Added
- 匯入報告列出每個預計 / 已執行的動作（類別、物件、建立或更新）。

### Fixed
- `import --overwrite` 會把 10.x 新增的預設欄位（例如 `schedule_as`、`durable.*`、`dispatch.allow_partial_results`）清成空值：Splunk 的物件清單不包含 `[default]`，工具誤判成有人改過。改為另外查詢 `[default]`；查不到時不清空來源不明的欄位，並在報告中標示。
- 舊主機的 `[default]` 同樣改為另外查詢，不再把 8.0.2 的預設值一起搬到新主機。
- 同時搬移的同名物件（例如共用與私人各一份）不再列為「同名但位置不同」。

## [0.3.0] - 2026-12-28

### Added
- `action-map.json` 支援 `drop` 與 `keep_alerts`：不搬移某個 alert action，可指定例外的 alert；移除後沒有任何通知的 alert 列為人工項目。用於舊主機的 `slack` 不搬移、`slack_webhook_alert` 改寫成 `slack`。

### Changed
- README：新主機不再安裝 `TA-slack-webhook-alert`；`abuseipdb_check` 需指定 Python 3.9。

## [0.2.0] - 2026-12-28

### Added
- `import --apply --overwrite` 在第一次寫入前，把將被覆蓋的新主機物件（含 ACL 與 lookup 內容）備份到 `overwritten-<時間>.json`；備份失敗就不寫入。
- 匯入報告新增「覆蓋時還原為新主機預設值的欄位」「同名但位置不同」「維持啟用的 input」。
- `verify` 會比對 conf 類物件的內容，列出和舊主機不同的欄位名稱（不列值）；有差異時視為不一致。
- 轉換報告新增「alert action 改寫結果」：每個 webhook 對應的 alert 數與未改寫數。
- `mm-resolve` 指令（開發機用，只送 GET）：以 Mattermost API 查出草稿中 channel ID 的 team / 頻道名稱，依 `GET /api/v4/hooks/incoming` 的 channel_id 自動填入 hook；沒有或有多個 webhook 的頻道會標示出來，token 缺 `manage_webhooks` 時只標頻道名稱。可用 `MM_PROXY` 指定 proxy（Splunk 連線仍不走 proxy），不需要 Splunk 設定。
- `channels` 指令（只讀舊主機）：列出啟用 mattermost 的 alert 分別送到哪個 `param.channel`，並產生 `action-map.draft-<時間>.json` 草稿。
- `action-map.json` 支援依頻道分送：`route_by`、`routes`、`hooks_file`，每個頻道對應一個 incoming webhook（可寫 webhook 名稱或 URL，`"*"` 為預設路由），樣板以 `{route.url}` 代入；找不到路由的 alert 保留原設定並列為人工項目。
- `DST_TLS_CHECK_HOSTNAME` / `SRC_TLS_CHECK_HOSTNAME`：仍然驗證憑證鏈，只略過主機名稱比對，必須搭配 `*_CA_BUNDLE` 使用。適用於新主機使用 Splunk 預設憑證（沒有 SAN）並以 IP 連線的情況。
- `check` 會顯示每台主機使用的 TLS 設定；憑證驗證失敗時，會提示可以怎麼處理。
- `splunk_migrate.py` 免安裝啟動檔：工作機只要有 Python 3.11 以上，就能用 `python splunk_migrate.py <指令>` 執行。
- `diff-alert "<名稱>"` 指令：比對同名 alert 在新舊主機的設定，只列出不同的項目；URL / token 類的值遮蔽，但以原始值判斷是否相同。
- `apps` 指令：比對新舊主機的 app 版本與 alert action（參數 key、alert 使用次數），參數值一律遮蔽，寫到 `exports/apps-<時間>.md`。
- alert action 對照改寫：`action-map.json`（可用 `ACTION_MAP_FILE` 指定）讓 `transform` 把舊 action 改寫成新 action，例如 mattermost → Better Webhook；附 `action-map.example.json`。
- `SKIP_STEPS=users,auth`：本機帳號與 LDAP / SAML 驗證設定改由人工處理時，`import` 與 `verify` 都會略過，報告也不再列出 LDAP bind 密碼項目。
- `import` 時，擁有者在新主機沒有帳號的物件改由 nobody 擁有（私人物件改為 app 分享），並列在匯入報告中；`verify` 以相同規則比對。
- `sources --target`：列出已經送到新主機的 syslog 送方，方便逐台切換設備時追蹤進度。
- syslog 送方清單：`export` 與 `sources` 會另外產生 `syslog_sources.csv`，依 source、host 列出 udp:/tcp: 網路 input 的送方，以及 host 是否為 IP。

### Changed
- `import --overwrite` 改為真正以舊主機為準：新主機改過、舊主機沒有自訂的 conf 欄位會還原成預設值，不再殘留。
- 新主機上已啟用的 input 匯入後維持啟用（不分 app），避免中斷 syslog 接收；`cutover` 不變更它，`--rollback` 也不會停掉它。
- Splunk API 錯誤（例如登入失敗）改為顯示清楚的訊息，不再印出 traceback。
- 最低 Python 版本從 3.13 降到 3.11（`.python-version` 改為 3.11），讓連不到 Python 下載點的工作機可以直接使用本機已安裝的 Python 3.11。
- 執行期改為**零第三方依賴**：`httpx` 換成標準函式庫的 `urllib` 加 `ssl`，`python-dotenv` 換成內建的 `.env` 解析器。
- 新主機沒有設定 `DST_CA_BUNDLE` 時，改用作業系統的憑證存放區（Windows 憑證存放區）驗證 TLS，原本用的是 certifi 內建的公開 CA。
- 連線失敗（例如 TLS 驗證失敗、連線被拒）時，顯示清楚的錯誤訊息，不再印出 traceback。
- 讀取 JSON 時接受帶 BOM 的檔案。
- `sources` 的輸出改寫到 `EXPORTS_DIR`（檔名帶時間），並移除 `--out` 參數。
- 列出 indexes 時加上 `datatype=all`，metrics index 也會納入匯出與比對。
- `action-map.example.json` 改為實際的參數：舊 mattermost 的 `param.channel` / `param.message`，Better Webhook 的 `param.url` / `param.body_format` / `param.flatten_mv`，body 格式與新主機手動重建的 alert 相同。
- lookup 匯出時略過 Splunk 隨附的 `geo_countries.kmz`、`geo_us_states.kmz`，不再列為人工項目。
- 報告中的「下一步」指令改為 `python splunk_migrate.py`。
- README 的工作機準備改為離線流程：開發機 `git pull` 後整個複製程式資料夾，程式與資料（`.env`、`exports\`）分開放。
- README 的 syslog 說明改為 Windows：新主機開放防火牆 UDP 514，先以新 IP 接收、逐台切換設備，最後再接手舊 IP。

### Fixed
- 舊 alert action 在 alert 裡是停用狀態時，舊的 URL 與 Bearer token 會原樣帶到新主機；改為移除它的參數。

### Removed
- 執行期依賴 `httpx`、`python-dotenv`，以及開發依賴 `respx`。

## [0.1.0] - 2026-12-22

### Added
- `check`：測試新舊主機連線、登入、版本與 `admin_all_objects` 權限。
- `export`：從舊主機（8.0.2）唯讀匯出 indexes、roles、LDAP/SAML 設定、使用者、app 清單、
  props/transforms、macros、eventtypes、tags、workflow actions、fields、KV Store collections 與資料、
  lookup CSV、data models、saved searches、dashboards、nav、panels、inputs、outputs，
  並產生 forwarder 連線來源清單（`sources.csv`）。
- `transform`：只保留本機自訂物件、去除繼承自 `[default]` 的值、index 路徑改用新主機預設、
  孤兒物件改由 `nobody` 擁有、標記 Python 2 / jQuery / HTML dashboard / SHA-1 憑證等相容性問題，
  並產生 `report.md`（UTF-8 with BOM）與 `cutover-confirm.txt`。
- `import`：預設 dry-run；`--apply` 寫入、`--overwrite` 更新已存在物件、`--reset-passwords` 重設已存在帳號的密碼；
  以目標端 `_new` 過濾不接受的欄位；saved searches 與 inputs 一律以停用狀態匯入；
  新帳號產生暫時密碼並強制首次登入時更改；lookup 依雜湊值比對，只有內容變動時才整份取代；
  KV Store 以 `_key` upsert，`--overwrite` 時先清空再寫入。
- `verify`：比對各類別的缺少項目、只存在於目標端的項目，以及 KV Store 資料筆數。
- `sources`：列出近期仍連到舊主機的 forwarder，供切換後追查漏網之魚。
- `cutover` / `cutover --rollback`：在新主機啟用或還原 alerts 與 inputs，每次都寫入紀錄檔；完全不會連線到舊主機。
- 舊主機唯讀保護：用戶端層級會拒絕所有對來源端的寫入請求。
- 依版本自動選擇 Search API：8.x 用 v1，9.x 以上用 v2。

[Unreleased]: https://github.com/anson94175/splunk-migration/compare/v0.3.2...HEAD
[0.3.2]: https://github.com/anson94175/splunk-migration/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/anson94175/splunk-migration/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/anson94175/splunk-migration/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/anson94175/splunk-migration/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/anson94175/splunk-migration/releases/tag/v0.1.0
