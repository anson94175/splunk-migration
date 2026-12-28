# splunk-migration

透過 REST API，把單機（All-in-one）**Splunk 8.0.2** 的設定搬到新主機 **Splunk 10.6.2.5**。

- 只搬設定，不搬已索引的歷史資料（buckets）。
- 舊主機**一律唯讀**：工具只發出 GET 與唯讀搜尋，用戶端在程式層面就會擋下任何寫入。
- 匯入預設 **dry-run**，可以重複執行：同名設定用 `--overwrite` 以舊主機為準覆蓋，覆蓋前會先備份新主機的原內容。
- alerts 匯入時一律停用，到切換日才由 `cutover` 一次開啟；可以用 `--rollback` 退回。inputs 也一樣，但新主機上已經啟用的 input 會維持啟用，避免中斷資料接收。

## 流程總覽

```text
check → export → transform →（人工項目）→ import → verify → … → cutover
            舊主機（唯讀）        離線          新主機        新主機      新主機
```

| 指令 | 連線對象 | 做什麼 |
|---|---|---|
| `check` | 新舊兩台 | 連線、登入、版本、`admin_all_objects` 權限 |
| `export` | 舊主機（唯讀） | 匯出全部設定到 `exports/<時間>/raw/`，並產生 `sources.csv`（forwarder）與 `syslog_sources.csv`（syslog 等網路 input 的送方） |
| `transform` | 不連線 | 篩選、轉換，產生 `report.md` 與 `cutover-confirm.txt` |
| `import` | 新主機 | 預設 dry-run；`--apply` 才寫入 |
| `verify` | 新主機（只讀） | 比對缺少項目、內容和舊主機不同的欄位、只存在目標端的項目、KV 筆數 |
| `sources` | 舊主機（唯讀） | 列出近期仍送資料到舊主機的 forwarder 與 syslog 送方，寫到 `exports/sources-<時間>.csv`、`exports/syslog_sources-<時間>.csv`；加 `--target` 另外列出已送到新主機的 syslog 送方 |
| `cutover` | 新主機 | 啟用 alerts / inputs；`--rollback` 反向停用 |
| `apps` | 新舊兩台（只讀） | 比對兩台的 app 版本與 alert action 參數 key，寫到 `exports/apps-<時間>.md`（參數值已遮蔽） |
| `channels` | 舊主機（只讀） | 列出啟用 mattermost 的 alert 分別送到哪個 `param.channel`，寫到 `exports/channels-<時間>.md`，並產生 `exports/action-map.draft-<時間>.json` 草稿；`--action`、`--param` 可改成別的 action / 參數 |
| `mm-resolve --draft <草稿>` | Mattermost（開發機，只讀） | 用 Mattermost API 查出草稿中每個 channel ID 的 team / 頻道名稱，依 incoming webhook 的 channel 自動填入 `hook`，寫出 `action-map.resolved-<時間>.json` 與 `mm-channels-<時間>.md`；不需要 Splunk 設定，讀 `.env` 的 `MM_URL`、`MM_TOKEN`、`MM_PROXY` |
| `diff-alert "<名稱>"` | 新舊兩台（只讀） | 比對同名 alert / saved search 在兩台的設定差異，寫到 `exports/diff-alert-<時間>.md`（URL / token / 驗證標頭的值已遮蔽）；會先列出名稱相似的候選，同名多筆時用 `--dst-owner`、`--src-owner`、`--app` 指定，新主機名稱不同時用 `--dst-name` |

## 工作機準備（Windows PowerShell）

工作機**只需要 Python 3.11 以上**（不需要 git，也不需要上網）。這個工具只使用 Python 標準函式庫，不需要 uv、虛擬環境或 `pip install`，也不會從網路下載任何套件。工作機要能連到新舊主機的管理埠（預設 8089）。

1. 確認 Python 版本：

   ```powershell
   python --version     # 3.11 以上
   ```

2. 取得程式（工作機不能上網時）：在開發機 `git pull`，再把整個 `splunk-migration` 資料夾複製到工作機。建議把程式和資料分開放，例如：

   ```text
   D:\splunk\splunk-migration\        ← 程式（每次更新整個覆蓋）
   D:\splunk\splunk-migration-data\   ← .env、action-map.json、mattermost-incoming-webhooks\、exports\（只留在工作機）
   ```

3. 在資料資料夾建立設定檔，並依照裡面的說明填寫：

   ```powershell
   cd D:\splunk\splunk-migration-data
   Copy-Item ..\splunk-migration\.env.example .env
   notepad .env
   ```

4. 在資料資料夾定義簡寫，並測試連線：

   ```powershell
   function sm { python ..\splunk-migration\splunk_migrate.py @args }
   sm check
   ```

之後所有指令都在資料資料夾執行（`.env`、`action-map.json`、`exports\` 都以目前資料夾為準）。下文的 `python splunk_migrate.py <指令>` 等同 `sm <指令>`。

**更新程式**：在開發機 `git pull` 後，用新的程式資料夾整個覆蓋工作機上的舊資料夾，例如 `robocopy <來源>\splunk-migration D:\splunk\splunk-migration /MIR /XD .git .venv`。資料資料夾不用動。

**新主機的 TLS 憑證**：沒有設定 `DST_CA_BUNDLE` 時，會用 **Windows 憑證存放區** 驗證新主機的憑證。如果公司 CA 已經安裝在 Windows 上，就不需要另外指定。

如果新主機還在用 Splunk 安裝時產生的預設憑證（`check` 會出現 `CERTIFICATE_VERIFY_FAILED`），請這樣處理：

1. 把新主機的 `$SPLUNK_HOME/etc/auth/cacert.pem` 複製到工作機。
2. 在 `.env` 設定 `DST_CA_BUNDLE=<檔案路徑>`。
3. 預設憑證裡沒有 IP 或主機名稱，所以還要加上 `DST_TLS_CHECK_HOSTNAME=false`。

這樣仍然會驗證「憑證確實是這把 CA 簽發的」，只是不比對名稱。正式上線前，建議改用公司 CA 簽發、SAN 包含 IP 和 FQDN 的憑證，之後就可以拿掉這兩個設定。

> 也可以改用 uv：`uv sync --frozen` 之後用 `uv run splunk-migrate <指令>` 執行，效果相同。

> `exports/` 裡有使用者暫時密碼與 lookup / KV 資料，只能留在工作機上。`.gitignore` 已經排除這個目錄。搬移完成後，請依照公司規定封存或刪除。

## 執行步驟

### 1. 匯出與轉換

```powershell
python splunk_migrate.py export
python splunk_migrate.py transform
```

打開 `exports\<時間>\report.md`，依序處理：

- **App / TA**：工具不會搬 app。請先到 Splunkbase 下載相容 10.6 的版本，裝到新主機；自行開發的 app 要先改成 Python 3。新主機上沒有的 app，它底下的物件在 import 時會被略過。
- **Slack 告警**：新主機不安裝 `TA-slack-webhook-alert`，一律用 `slack` app。對照檔（見 `action-map.example.json`）的規則：
  - `slack_webhook_alert` 改寫成 `slack`，沿用原本的訊息。
  - 舊主機原有的 `slack` 設定不搬移（`"drop": true`），`keep_alerts` 列出的 alert 例外。
  - 移除後完全沒有通知的 alert 會列為人工項目。
  - webhook 名稱與 URL 的對應不在 alert 裡。先執行 `python splunk_migrate.py channels --action slack_webhook_alert --param param.slack_webhook_name`，看這些 alert 用了哪幾個 webhook，再把對應的 URL 設定到新主機的 `slack` app。
  - 轉過來的 alert 沒有頻道設定，所以新主機的 `slack` app 要設定 **webhook URL**，不要設定 OAuth token（app 會優先用 token，而 token 模式需要頻道）。用了多個 webhook 時，全域設定只能放一個，其他的要在 alert 裡個別覆寫。
- **沿用 `abuseipdb_check`**：
  1. 從舊主機複製 `etc\apps\abuseipdb_check`（只複製，不修改舊主機），放到新主機的 `etc\apps\`。
  2. 內附的函式庫不相容 Python 3.13，請在新主機 `local\commands.conf` 的 `[abuseip]` 設定 `python.required = 3.9`。Splunk 10.9 已移除 Python 3.9，升級前要先更新這個 app。
  3. 建立 `local\config.json`（格式同 `default\config.json`）並填入 API key，再重新啟動新主機。
- **`slack` app 的全域設定**（webhook URL 或 token）工具不會搬，請在新主機的 app 設定頁設定。
- **app 比對**：執行 `python splunk_migrate.py apps`，確認 alert 用到的 action 在新主機都有。
- **alert action 換成別的 app**（例如 mattermost 改用 Better Webhook）：依 `apps-*.md` 的參數 key，把程式資料夾的 `action-map.example.json` 複製成 `action-map.json` 並修改，再重跑 `transform`。報告的「alert action 改寫結果」會列出每個 webhook 對應幾個 alert、有幾個未改寫。
- **mattermost 依頻道改用 incoming webhook**：舊 alert 以 Mattermost API 加 `param.channel` 指定頻道，新主機每個頻道要用各自的 incoming webhook。
  1. 把 webhook 清單 `mattermost-incoming-webhooks\webhooks.json` 放到資料資料夾（URL 等同密碼，這個檔案不進 git、也不在壓縮檔裡，要另外複製）。格式：`{"_base": "https://<mattermost>/hooks/", "webhooks": [{"name": "Security-Alert", "id": "<hook id>"}]}`。
  2. 執行 `python splunk_migrate.py channels`，看 `channels-*.md` 每個頻道有哪些 alert。
  3. （選用，開發機）把草稿複製到開發機的 `data\`，在 `.env` 設定 `MM_URL`、`MM_TOKEN`、`MM_PROXY` 後執行 `uv run splunk-migrate mm-resolve --draft data\action-map.draft-<時間>.json`：每個頻道會標上名稱，只有一個 incoming webhook 的頻道自動填入 `hook`，其他的看 `mm-channels-*.md` 的狀態欄。token 沒有 `manage_webhooks` 權限時只會標頻道名稱。
  4. 在 `action-map.draft-*.json`（或 `action-map.resolved-*.json`）每個 routes 的 `hook` 填上 webhook 名稱（不分大小寫），另存成 `action-map.json`。沒列到的頻道可以加一個 `"*"` 路由當預設；沒有預設時，那些 alert 保留原設定並列為人工項目。
  5. 重跑 `transform`。改寫後的 body 與新主機手動重建的 alert 相同（`username`、`icon_url`、`text` = 舊的 message），舊的 API URL 與 Bearer token 不會帶到新主機。
- **帳號與 LDAP**：在 `.env` 設定 `SKIP_STEPS=users,auth`，工具就不碰本機帳號和 LDAP / SAML 設定，改由人工處理。沒有設定時，LDAP bind 密碼匯不出來，請在 `.env` 設定 `LDAP_BIND_PASSWORD_<STRATEGY>`。
- **SAML**：IdP 端的 ACS URL 會跟著新主機改變，請手動設定。
- **警告**：Python 2 腳本、自訂 JavaScript、HTML dashboard、自訂 alert action、SHA-1 憑證等。

### 2. 演練（匯入正式新主機）

```powershell
python splunk_migrate.py import --overwrite            # dry-run：確認預計的動作
python splunk_migrate.py import --apply --overwrite
# 在「新主機」上重新啟動 Splunk（例如 $SPLUNK_HOME/bin/splunk restart），讓 conf 類設定完整生效
python splunk_migrate.py verify
```

新主機已經有人手動建立部分設定時，第一次匯入就要加 `--overwrite`，否則同名的設定會被略過。先看 dry-run 報告的這幾節：

- **覆蓋時還原為新主機預設值的欄位**：新主機改過、但舊主機沒有自訂的欄位。
- **同名但位置不同**：新主機在其他 app 或私人物件裡另有同名的物件。工具不會動它們，請人工判斷，避免切換後重複告警。
- **維持啟用的 input**：新主機已經在使用，匯入後不會停用。

`--apply --overwrite` 會在第一次寫入前，把將被覆蓋的物件原內容寫到 `exports\<時間>\overwritten-<時間>.json`；備份失敗就不寫入。這個檔案可能含有 webhook URL 等機密，只能留在工作機。備份供人工還原使用，不包含帳號、LDAP / SAML 設定與 KV Store 資料。

- 擁有者在新主機上沒有帳號的物件，會改由 `nobody` 擁有（私人物件改為 app 分享），並列在匯入報告的「擁有者改為 nobody」。帳號建好後如需還原，請手動調整。
- 新建立的使用者帳號會拿到隨機的暫時密碼，第一次登入時必須更改。暫時密碼只會寫進 `exports\<時間>\users-temp-passwords.csv`，發送給使用者後請刪除這個檔案。
- 可以用 `--only savedsearches,views` 只處理指定的類別。
- 演練完不需要清空新主機。

### 3. 正式匯入（切換前）

```powershell
python splunk_migrate.py export
python splunk_migrate.py transform
python splunk_migrate.py import --apply --overwrite
python splunk_migrate.py verify
```

再次匯入時的行為：

| 類別 | 預設 | `--overwrite` |
|---|---|---|
| 一般物件 | 已存在就略過 | 以舊主機為準覆蓋。conf 類物件（alert、props、inputs 等）在新主機多改的欄位會還原成預設值；app 內建的物件只更新舊主機有自訂的欄位 |
| 使用者 | 已存在就略過 | 只更新 roles、email 等屬性，**不重設密碼**；要重設時加 `--reset-passwords` |
| lookup CSV | 內容相同就略過，不同就略過並提示 | 內容相同就略過，不同就整份取代 |
| KV Store | 以 `_key` upsert | 先清空該 collection，再完整寫入 |

`verify` 會列出「只存在目標端」的物件，例如演練之後才在舊主機上刪除的物件。工具**不會刪除**這些物件，請人工判斷是否刪除。「內容不同」只列出欄位名稱，alert 可以再用 `diff-alert` 看細節。

> **`cutover` 之後不要再執行 `import --apply --overwrite`**，否則 alert 會再次被停用。

### 4. 切換日

1. 編輯 `exports\<時間>\cutover-confirm.txt`：確認新主機上的路徑或腳本沒問題後，把要啟用的 monitor / script input 那一行開頭的 `# ` 刪掉。
2. 把 DNS 別名改指向新主機。
3. 啟用新主機上的 alerts 和 inputs（包含 `udp://514` 這類網路 input）：

   ```powershell
   python splunk_migrate.py cutover            # dry-run
   python splunk_migrate.py cutover --apply
   ```

   只有來源端原本就是啟用的物件才會被啟用；新主機原本就已啟用的 input 不會變更，`--rollback` 也不會停掉它。執行紀錄會寫進 `cutover-<時間>-enable.json`。

4. 一段時間後，找出還在送資料到舊主機的 forwarder 和 syslog 設備（多半是直接用 IP 連線，或 DNS 快取還沒更新）：

   ```powershell
   python splunk_migrate.py sources --hours 1
   ```

### syslog 設備（UDP 514）

網路設備的 syslog 目的地通常直接設成 IP，DNS 切換不會讓它們改送。做法是先用新主機自己的 IP 接收，順利後再接手舊 IP：

1. 新主機（Windows）開放防火牆 UDP 514 入站（以系統管理員執行）：

   ```powershell
   New-NetFirewallRule -DisplayName "Splunk syslog UDP 514" -Direction Inbound -Protocol UDP -LocalPort 514 -Action Allow
   ```

2. `cutover --apply` 之後，新主機開始監聽 `udp://514`。
3. 依 `syslog_sources.csv` 的設備清單，逐台把 syslog 目的地改成新主機 IP。
4. 追蹤進度：

   ```powershell
   python splunk_migrate.py sources --hours 1 --target
   ```

   `syslog_sources-<時間>.csv` 是還在送到舊主機的設備，`syslog_sources-target-<時間>.csv` 是已經送到新主機的設備。

5. 全部確認後，舊主機下線，再把舊 IP 接手到新主機（人工作業）。

> 舊主機的 alerts **不會被停用**（工具不修改舊主機）。所以在舊主機下線之前，同一個 alert 可能會在兩台主機上重複觸發。

### 退回

```powershell
python splunk_migrate.py cutover --rollback            # dry-run
python splunk_migrate.py cutover --rollback --apply
```

`--rollback` 依照最新一份 cutover 紀錄，把新主機上被啟用的物件停用回去。DNS 請手動改回舊主機。

## 搬移範圍與規則

| 類別 | 規則 |
|---|---|
| indexes | 路徑改用新主機預設（`$SPLUNK_DB/<index>/...`），保存期限與容量上限照搬；不搬內建 index |
| roles | 不搬內建角色 |
| LDAP / SAML | 自動偵測；LDAP 搬 strategy 與 roleMap；SAML 只列在報告中 |
| users | 只建立本機（Splunk）帳號，不動 admin；LDAP / SAML 帳號會在使用者登入時自動建立 |
| props、transforms、macros、eventtypes、tags、workflow actions、fields | 以 conf stanza 搬移，只保留和 `[default]` 不同的值 |
| KV Store | 先搬 collection 定義，再搬資料 |
| lookup CSV | 用搜尋匯出；匯入時以 `makeresults format=csv` 分批寫入 |
| data models、dashboards、nav、panels | 以目標端 `_new` 定義的欄位過濾，被丟掉的欄位列在匯入報告中 |
| saved searches / alerts | 一律以停用狀態匯入 |
| inputs | 以停用狀態匯入，但新主機上已啟用的同名 input 維持啟用（不分 app）；HEC token 值保留不變 |
| ACL | 還原 owner、sharing、讀寫權限；擁有者在舊主機已不存在，或在新主機沒有帳號的物件，改由 `nobody` 擁有 |
| alert action | 依 `action-map.json` 把舊 action 改寫成新 action（例如 mattermost → Better Webhook）；沒有對照檔就原樣搬移。舊 action 在 alert 裡是停用狀態時，只移除它的參數，不帶出舊 token |

「自訂物件」的判斷方式：REST 回應中 `eai:acl.removable = true` 的物件，也就是在 local 層定義的物件。index 和 role 則以名稱排除內建項目。

## 已知限制

- **在 local 覆寫 app 預設值的物件**（例如修改某個 TA 內建 sourcetype 的設定）：REST 回應中這類物件的 `removable` 會是 false，所以會被當成內建物件略過。請對照 `report.md` 的 app 清單，人工確認。
- **lookup 寫入**用的是 `makeresults format=csv`。單批大小由 `LOOKUP_CHUNK_BYTES` 控制，請在演練時確認大型 lookup 的筆數正確（`verify` 只比對檔案是否存在）。`.gz` / `.kmz` 這類 lookup 請人工複製。Splunk 隨附的 `geo_countries.kmz`、`geo_us_states.kmz` 會自動略過。
- **forwarder 連線來源**：接收端只看得到「誰連進來」，看不到 forwarder 設定的目的地是 FQDN 還是 IP。所以要在切換後執行 `sources` 找出漏網的 forwarder。
- **syslog（udp/tcp 網路 input）**：網路設備的 syslog 目的地通常直接設成 IP，DNS 切換不會讓它們改送到新主機。請依「syslog 設備（UDP 514）」一節逐台切換。Windows 上的 Splunk 可以直接監聽 UDP 514，但要記得開放防火牆。
- **conf 類設定**（props、transforms、inputs）透過 REST 寫入後，有些需要重新啟動 Splunk 才會完整生效。

## 開發

開發機需要 uv（只有 pytest 一個開發依賴）：

```powershell
uv sync
uv run pytest
uvx ruff check src tests splunk_migrate.py
```

測試用 `tests/fake_http.py` 的假 transport 模擬 Splunk REST API；`test_transport_live.py` 會在本機 127.0.0.1 起一個 HTTP 伺服器，實際走一次 urllib。測試不會連到任何外部主機。專案結構：

```text
splunk_migrate.py   免安裝啟動檔（工作機用）
src/splunk_migration/
  transport.py  HTTP 層（urllib + ssl，不走 proxy）
  client.py     REST 用戶端（唯讀保護、搜尋 API 版本選擇）
  config.py     .env 解析與設定
  catalog.py    搬移的類別與順序
  exporter.py   export
  transform.py  轉換規則
  importer.py   import（_new schema 過濾、衝突處理、ACL）
  handlers/     users、auth、lookups、kvstore
  overwrite.py  覆蓋規則與覆蓋前備份
  verify.py  cutover.py  sources.py  report.py  cli.py
```
