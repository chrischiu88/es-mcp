# Elasticsearch 唯讀 MCP Server

讓 AI Agent 以唯讀方式查詢 Elasticsearch 事件日誌（例如 SIEM／CEF 資料）的 MCP Server。目標版本：Elasticsearch 9.x（Basic 授權即可）。獨立 Python 服務，以 Docker Compose 部署；不依賴付費的 Agent Builder。

授權：Apache-2.0，見 `LICENSE`。

## 1. 建立 ES API Key

在 Kibana Dev Tools 使用具備建立 API Key 權限的帳號執行；把 siem-events-* 改成實際授權的索引。MCP 索引白名單要與此範圍一致。

```http
POST /_security/api_key
{
  "name": "es-mcp-readonly",
  "expiration": "30d",
  "role_descriptors": {
    "mcp_reader": {
      "cluster": [],
      "indices": [{"names": ["siem-events-*"], "privileges": ["read", "view_index_metadata"]}]
    }
  }
}
```

使用回傳的 `encoded` 值作為 ES_API_KEY，勿使用 id 或 api_key 單一欄位。到期前需更換。

## 2. 填設定並啟動

需求：Docker Engine 與 Docker Compose v2。解壓後進入 es-mcp 目錄：

```bash
cp .env.example .env
chmod 600 .env
openssl rand -hex 32
```

編輯 `.env`：填 ES_URL、ES_API_KEY、ES_INDEX_PATTERNS，將產生的隨機值填入 MCP_TOKEN。Token 至少 32 字元；程式會拒絕未替換的 `REPLACE_` 占位值（不分大小寫），長度檢查不能取代隨機產生。ES_URL 必須能從容器內連到；容器內的 localhost 不是宿主機。

若 ES 使用自簽／私有 CA，把 HTTP CA 憑證放入 `certs/http_ca.crt`，並啟用 `ES_CA_CERT=/certs/http_ca.crt`。容器使用 UID 10001，憑證需可讀、`certs/` 目錄需允許該使用者進入；不要放入私鑰。Dockerfile 使用普通 `COPY`，再以 `RUN chmod` 固定映像內的程式權限，最後才切換 UID 10001；不需要 BuildKit，也不受來源檔案權限影響。程式保留 TLS 驗證，沒有跳過驗證開關。

```bash
docker compose up -d --build
docker compose logs --tail=50 es-mcp
```

預設僅綁定宿主機 127.0.0.1:8000，適合本機驗證。若要讓內網其他主機存取：

```dotenv
MCP_BIND_IP=192.0.2.10
MCP_ALLOWED_HOSTS=192.0.2.10:8000,localhost:*,127.0.0.1:*
```

改成實際的 MCP 主機 IP，然後重新執行 `docker compose up -d`。外部 Client 使用 `http://192.0.2.10:8000/mcp`。若 n8n 與此服務同 Docker network，使用容器服務名稱，並把 `es-mcp:8000` 加入 allowed hosts。

HTTP 範例適用本機測試／受信任內網；跨不可信網路請在前方加 HTTPS reverse proxy 或使用加密 VPN。不要直接把 ES 的 9200 port 公開到 Internet。HTTPS proxy 保留的 Host 也要列入 MCP_ALLOWED_HOSTS。這版沒有瀏覽器跨來源存取設定。

## 3. 設定 Agent

Codex、Claude Code、n8n 等 MCP Client 各自新增支援 Streamable HTTP 的 MCP 連線，連到同一端點：

- URL：`http://MCP主機:8000/mcp`
- Header：`Authorization: Bearer <MCP_TOKEN>`
- 工具：list_indices、get_mapping、search_events、describe_sources、describe_authorization

MCP_TOKEN 給 Agent；ES_API_KEY 只留在 Server。此版本使用預先配置 Bearer Token，沒有 OAuth 登入流程。各 Client 的設定格式與支援能力依安裝版本而定；請以你使用的 Client 實測。

## 4. 驗收

請 Agent：

> 列出允許的索引，取得其中一個索引的欄位，再以實際時間欄位查詢最近 15 分鐘的 10 筆事件。列出查詢時間與是否有逾時／分片失敗。

search_events 使用有時區的 ISO8601 start/end，範圍為 [start,end)，最多 7 天（見下方「search_events 進階查詢」）。filters 是精確比對，字串通常需 keyword 欄位；aggregate_field 為可聚合欄位，回傳 top 20 terms。fields 可選擇回傳欄位；空白代表完整 _source，未內建敏感資料遮罩。

索引接受 list_indices 回傳的完整名稱，或授權範圍內的萬用字元。Server 限制 100 筆、20 個 filters、30 個 fields、搜尋 timeout 60 秒、HTTP timeout 75 秒與未壓縮回應上限 1 MiB。聚合是有界的 terms 統計；不接受任意 DSL、scripts 或管理 API。受權限限制的 ES Key 仍是存取控制基礎，請避免授權會涵蓋其他資料的 alias/data stream。

ES 請求固定使用 `Accept-Encoding: identity`；若 ES 或中間代理仍回傳 gzip、deflate、br 等壓縮格式，程式會在讀取內容前拒絕。未壓縮資料以 64 KiB 分塊讀取，加入回應緩衝區前檢查累計大小，超過 1 MiB 即中止。這是回應資料的大小限制，不代表整個 Python 程序只占用 1 MiB 記憶體。

401：檢查 MCP_TOKEN。421：檢查 MCP_ALLOWED_HOSTS。ES 401/403：檢查唯讀 Key 與索引權限。憑證錯誤：確認 HTTP CA 與 ES_URL 的主機名稱。大型回應：指定 fields、縮小 limit 與時間範圍。`Unsupported Elasticsearch Content-Encoding`：確認 ES／代理遵守 `Accept-Encoding: identity`，不要強制壓縮回應。

Log 一律視為不可信資料；MCP 的唯讀功能不保證 Client 不會受文字內容影響。ES 端仍是單一唯讀 API Key 身分；MCP 端可用 `MCP_TOKENS` 設定多個具名呼叫者，各有稽核紀錄與速率限制（見下方）。沒有多租戶分權。

## search_events 進階查詢

所有進階參數都有預設值，只傳 `index`、`start`、`end` 也能查。預設：`track_total_hits` 計數到 100000；搜尋 timeout 60 秒（`ES_MCP_SEARCH_TIMEOUT_SECONDS`）、HTTP timeout 75 秒；排序加上 `unmapped_type: date`（沒有該時間欄位的索引不會讓分片失敗）；回應帶 `meta`；工具錯誤訊息開頭有 `[CODE]`；ES 回 400／404 時，訊息會附最多 200 字元的 ES `type` 與 `reason`（401／403／5xx 不讀、不轉傳 ES 內容）；連線與 TLS 失敗只回固定的通用訊息，不含主機名稱；時間窗上限 7 天。

| 參數 | 預設 | 上限／說明 |
|---|---|---|
| `index` | 必填 | 完整名稱，或萬用字元（如 `logstash-arc-radware-*`）。萬用字元只在服務端和已授權清單比對，**不會**傳給 ES；alias 與隱藏索引（`.` 開頭）不展開（避免 alias 與實體索引重複計算）。名稱帶日期後綴（`-20261204`、`-2026.12.04`、`-2026-12-04`、`-2026-12`）的索引，會先依查詢時間窗（前後各留 1 天緩衝）篩選，**再**套用「最多 50 個」的上限；沒有日期的名稱（如 data stream）一律保留。`meta.indices.excluded_by_window` 回報被排除的數量。若索引是依寫入時間而非事件時間命名，緩衝可能不夠，請放寬時間窗。回 0 筆時，若搜尋的索引裡沒有任何索引對應到時間欄位（例如 `logstash-error-*` 有文件但沒有 `@timestamp`），`meta` 會多帶 `warning`、`time_field_unmapped: true` 與 `documents_without_time_field`，提醒「0 筆不代表沒發生」。無符合索引回 `NO_MATCHING_INDEX`、全在時間窗外回 `NO_INDEX_IN_WINDOW`，都不是 0 筆事件。 |
| `query` | 無 | KQL（與 Kibana、ES\|QL `KQL()` 同一套語法），與 `filters` 以 AND 並用。長度 ≤1024、括號深度 ≤10、萬用字元 ≤5；禁止開頭萬用字元（`*abc`、`?abc`），允許 `abc*`、`field:*`、單獨 `*`。由 ES 解析成一般 Query DSL，沒有 script。 |
| `sort` | `desc` | `asc`（最早優先）或 `desc`（最新優先）。 |
| `track_total_hits` | `true` | `true` = 計數到伺服器上限（預設 100000）；整數 = 較小的上限；`false` = 不計數。 |
| `start`/`end` | 必填 | 最長 7 天。範圍內事件很多本身不是拒絕的理由（ES 用索引回答有條件的查詢）。可選的預先檢查：設定 `ES_MCP_MAX_SCAN_DOCS`（預設 0＝關閉）後，多索引或超過 24 小時的搜尋若時間範圍內筆數超過該值，回 `TOO_BROAD`。搜尋逾時由 `ES_MCP_SEARCH_TIMEOUT_SECONDS`（預設 60 秒）控制；逾時時回應標示 `partial: true`，絕不回報成 0 筆。 |
| `paginate` | `false` | `true` 時用 PIT（point in time，查詢快照）取得 `meta.next_cursor`。 |
| `cursor` | 無 | 下一頁游標；其餘參數必須與第一頁相同，否則 `CURSOR_MISMATCH`。游標是服務端產生的隨機代碼（不含 ES 的 PIT id），單次使用，下一頁會換新代碼；約 2 分鐘內有效；同時最多 20 個未結束游標，超過會淘汰最舊的並關閉其 PIT；服務重啟後全部失效。聚合只在第一頁回傳。每頁最多 100 筆，不適合逐頁取回大量事件：先用 `meta.total` 與聚合判斷規模，翻頁只用於取得明細。 |

回應保留原有的 `hits`、`shards`、`timed_out`、`aggregations`，並新增 `meta`：`total`（`value`、`relation`、`cap`、`exceeds_cap`）、`returned`、`offset`、`truncated`（還有更多符合的事件沒有回傳）、`partial`（逾時或分片失敗，此時 0 筆**不能**視為不存在）、`indices`（實際搜尋的索引）、`next_cursor`。

錯誤訊息開頭有固定代碼：`BAD_QUERY`、`BAD_WINDOW`、`BAD_INDEX_PATTERN`、`NO_MATCHING_INDEX`、`INDEX_NOT_AUTHORIZED`、`TOO_BROAD`、`QUERY_TOO_BROAD`、`QUERY_SYNTAX`、`KQL_UNSUPPORTED`、`CURSOR_EXPIRED`、`BAD_CURSOR`、`CURSOR_MISMATCH`、`BAD_ARGUMENT`、`FEATURE_DISABLED`、`TIMEOUT`、`UPSTREAM_AUTH`（MCP 服務自己的 ES 憑證或索引權限被拒，屬服務端設定問題）、`UPSTREAM_UNREACHABLE`、`UPSTREAM_ERROR`。

可用 `ES_MCP_DISABLED_FEATURES`（`query,wildcard,long_window,cursor,exact_total`）關閉個別功能；上限變數見 `.env.example`。

### P1：篩選、聚合、輸出控制

| 參數 | 說明 |
|---|---|
| `filters` | `{"欄位": "值"}` 或 `{"欄位": ["a","b"]}`（任一值，最多 100 個）；全部以 AND 組合。IP 欄位可直接用 CIDR，例如 `{"source.ip": "10.0.0.0/8"}`。 |
| `exclude` | 形狀同 `filters`，符合者被排除（must_not）。 |
| `exists` / `not_exists` | 欄位名稱清單；必須／不得有值。 |
| `text_match` | `{"message": "connection refused"}`：詞彙比對，每個詞都要出現（順序不拘，經分析器）。 |
| `text_phrase` | `{"message": "port scan"}`：片語比對，詞要相鄰且順序一致。 |
| `aggs` | 最多 5 個：`{"type":"terms","field":"event.action","size":50}`（size 1–100）、`{"type":"date_histogram","interval":"5m"}`（欄位預設為 time_field；bucket 數上限 1000）、`{"type":"cardinality","field":"source.ip"}`（近似值）。可加 `name`。舊的 `aggregate_field`（前 20 名）保留。`meta.aggregations` 回報 `sum_other_doc_count`、`doc_count_error_upper_bound`、`other_values_not_shown`。 |
| `max_field_length` | 16–100000；沒設定就不截斷。被截斷的值結尾加 `…`，該筆事件有 `_truncated_fields`，`meta.field_truncation` 彙總。截斷發生在收到 ES 回應之後，無法避開 1 MiB 上限；要縮小回應請用 `fields`。 |

欄位檢查（避免「查不到被誤判成不存在」）：只要用到 `filters`／`exclude`／`exists`／`text_*`／`aggs`，伺服器會先用 `_field_caps`（快取 60 秒）確認欄位。欄位在所有搜尋的索引都不存在 → `UNKNOWN_FIELD`；對 text 欄位做精確比對或 terms／cardinality 聚合 → `FIELD_IS_TEXT`，訊息會建議 `<欄位>.keyword`（若存在）或 `text_match`／`text_phrase`；`date_histogram` 用在非日期欄位，或用在搜尋時間欄位以外的欄位 → `BAD_AGG`（只有搜尋時間欄位受時間窗約束，其他日期欄位的桶數無法保證）；`text_match`／`text_phrase` 用在非 text 欄位 → `FIELD_NOT_TEXT`；自訂 `time_field` 不是日期型別 → `BAD_ARGUMENT`。用游標翻頁的後續頁不重複檢查。`.keyword` 子欄位不會索引超過 `ignore_above`（預設 256 字元）的值，所以對它做精確條件（`filters`／`exclude`／`exists`／`not_exists`）可能漏掉長值事件；使用時 `meta.keyword_note` 會提醒。

哪些欄位是 text、哪些是 keyword，以實際 mapping 為準：`get_mapping(index, type="text")`、`get_mapping(index, type="keyword")`。本文件不提供靜態欄位清單，請以你自己的 mapping 為準。

**get_mapping**：預設回精簡的 `{"欄位": "型別"}`，不含中繼欄位與 object 容器；型別以 `|` 連接表示索引之間不一致。參數：`name_prefix`（例如 `source.`，會下推給 ES）、`type`、`only_names`（只回名稱清單）、`offset`／`limit`（預設 200，最多 1000）。輸出以約 4500 字元為上限（用 indent=2 的 JSON 計算），超過時 `next_offset` 與 `note` 指示下一頁。`index` 也接受萬用字元。`verbose=true` 回到舊的原始 `_field_caps` 格式（可能很大，仍受 1 MiB 限制）。

### P2：索引資訊、說明、授權、稽核

- **list_indices**：預設仍只回名稱陣列。`detail=true`（另有 `name_prefix`、`offset`、`limit` 1–50）回每個實體索引／data stream（不含 alias）的 `docs`、`min_timestamp`、`max_timestamp`、`family`（去掉 `logstash-` 前綴與日期後綴）、`observed_vendor`／`observed_product`、`content_mismatch`、`empty_or_no_timestamp`。統計以一次聚合取得並快取 10 分鐘；大型索引仍有成本，所以每頁最多 50 個。vendor／product 欄位預設為 CEF 標準的 `deviceVendor`／`deviceProduct`（可用 `ES_MCP_VENDOR_FIELD`／`ES_MCP_PRODUCT_FIELD` 改；設成單一空白即關閉）；要讓 `content_mismatch` 有判斷，須在 `sources.json` 填入各家族預期的 vendor／product（沒有預期值的家族為 `null`，並在 `content_check` 說明原因）。
- **describe_sources**：回 `sources.json` 的內容（家族、已知限制、狀態），並列出已授權但尚無說明的家族（`undocumented_families`）。隨附的 `sources.json` 只是範例：一個示意家族加幾條通則（例如「設備只記錄命中規則的事件」「NAT 欄位語意因設備而異」），請用你自己的資料核對後改寫。
- **describe_authorization**：說明 MCP 能看到哪些索引。傳入 `kibana_indices`（在 Kibana Dev Tools 執行 `GET _resolve/index/logstash-*` 取得的名稱，最多 2000 個），會回 `only_visible_in_kibana`／`only_visible_to_mcp` 差異清單。MCP 的範圍 = 設定的索引前綴 ∩ MCP 服務自己的 ES Key 權限，與 Kibana 使用者是不同身分，兩邊可能不同；回應不包含服務端設定值。
- **稽核**：每次工具呼叫在標準輸出寫一行 JSON（`docker compose logs es-mcp`）：時間、呼叫者、工具、參數（每個值最多 300 字元；游標只記 `set`；另有 `args_sha256` 涵蓋完整參數，查詢尾端被截斷時仍可比對）、狀態與錯誤代碼、回傳筆數、total、partial、耗時。不記錄事件內容、Token 或 ES 憑證。查詢內容（IP、KQL）會被記錄，這是稽核的目的。認證失敗另寫一行 `auth_failed`（時間、來源位址、路徑；不含任何標頭值）。
- **具名呼叫者與速率限制**：`MCP_TOKEN` 對應呼叫者 `default`；`MCP_TOKENS=name:token,name2:token2` 新增具名呼叫者（名稱 `[a-z0-9_-]`，Token 需唯一、隨機、至少 32 字元）。每個呼叫者每分鐘最多 `ES_MCP_RATE_PER_MINUTE`（預設 60）次工具呼叫，超過回 `RATE_LIMITED` 與建議等待秒數。限流狀態在記憶體中，容器重啟會歸零。**注意**：所有共用同一個 `MCP_TOKEN` 的既有呼叫端（各 Agent）都算同一個呼叫者 `default`，共用每分鐘 60 次的額度；要分開計算就為各自設定 `MCP_TOKENS`，或調高 `ES_MCP_RATE_PER_MINUTE`。
- **驗證失敗**：HTTP 401 的內容為 `{"error":"unauthorized","code":"MCP_AUTH_FAILED"}`，與工具錯誤的 `[UPSTREAM_AUTH]`（MCP 服務自己的 ES 憑證被拒，屬服務端設定問題）可以區分。

## 查詢陷阱（2026-12-08 實測，唯讀）

以下用 `example.com` 代稱實測的網站。標示「事實」＝本次實測或讀程式確認；「推論」＝由事實推出、未直接驗證；「未確認」＝不知道。

**1. `requestUrl` 這類 keyword 欄位不能做子字串搜尋（事實，刻意設計）**
- 禁止開頭萬用字元（`*abc`、`?abc`），所以無法搜「路徑含 `%2f`」這類子字串。這是對效能的保護（開頭萬用字元會掃整個詞典），**不要放寬**。
- 可用「前綴＋中間萬用字元」：`requestUrl:https*example.com*`。萬用字元總數上限 5。

**2. 含 `\:` 的萬用字元查詢可能回 0 筆，而且只回「No event matched」（事實；原因未確認）**
同一批資料、同一時間窗，實測（Cloudflare 資料，`requestUrl` 是 keyword）：

| query | 結果 |
|---|---|
| `requestUrl:https\://example.com/*` | 0 筆 |
| `requestUrl:https\://*` | 0 筆 |
| `requestUrl:https\:*` | 0 筆 |
| `requestUrl:"https://example.com/*"`（引號內的 `*` 是字面字元） | 0 筆（符合文件） |
| `requestUrl:https*example.com*` | 命中 1000 筆以上 |
| `requestUrl:https*example.com/*` | 命中 1000 筆以上 |
| `requestUrl:https*\://example.com*` | 命中 1000 筆以上 |
| `requestUrl:http*s\://example.com*` | 命中 |
| `requestUrl:https*\:*` | 命中 |
| `requestUrl:https://example.com/*`（冒號未跳脫） | 回 `ES_BAD_REQUEST`（語法錯誤） |
| `requestUrl:https*example.com\/*`（`\/`） | 回 `ES_BAD_REQUEST`（語法錯誤） |

- 事實：`\:` 前面**沒有任何萬用字元**、後面又有萬用字元時，查詢回 0 筆且不報錯；只要 `\:` 之前出現過 `*`，就正常命中。
- 事實：es-mcp 的 `check_kql` 只做字元檢查（長度、控制字元、括號深度、萬用字元數、開頭萬用字元），通過後把字串**原樣**放進 `{"kql": {"query": ...}}` 交給 Elasticsearch；語法錯誤訊息（`kql_parsing_exception`）也是 Elasticsearch 回的。
- 事實：Elasticsearch 的 KQL 文件把 `\:` 列為合法跳脫（例如 `https\://example.com`），`/` 不是特殊字元，所以 `\/` 本來就不合法。
- 推論：問題出在 Elasticsearch 的 KQL 對「前綴＋跳脫字元＋萬用字元」的處理，不是 es-mcp 改寫查詢。
- **未確認**：為什麼會這樣、其他 Elasticsearch 版本是否相同。我沒有查 Elasticsearch 原始碼，也沒有在別的版本重現。

**3. 規則：萬用字元查詢回 0 筆時，先對照再下結論（事實）**
先用「已知存在」的值（例如單純的 `requestUrl:https*`，或已知的完整 URL）在同一索引、同一時間窗查一次；對照有結果、原查詢沒有，才表示查詢寫法有問題，不是沒發生。工具對 0 筆只會回「No event matched」，不會說明是寫法還是沒資料。

**4. 要查 URL 內容（`%2f`、`%5c`、`/up/manage/` 等）的做法（事實＋建議）**
- 目前：縮小時間窗與條件（例如先用 `filters` 限定 host、來源、動作），用 `paginate` 分頁取回 `requestUrl` 等必要欄位，在本機比對。每頁最多 100 筆，只適合範圍已縮小的情況。
- 根本解法：匯入端（Logstash）把 URL 拆成 host、path（以及 query）欄位，之後就能用精確比對或前綴查詢。這要由負責匯入的人處理，不在 es-mcp 範圍。

## 測試

附帶的 203 項測試使用假 ES，不需要真實叢集。實機驗收腳本見 `acceptance/live_check.py`：它用 MCP Token 經 HTTP 呼叫已部署的端點，ES Key 不需離開伺服器（使用方式在檔案開頭）。修改 `sources.json` 後 Dockerfile 會一併複製，需要重新建置映像。

```bash
pip install -r requirements.txt pytest
python -m pytest -q --basetemp=.pytest-tmp
```

SDK 固定使用官方 MCP Python SDK 1.30.0（v1）；更新 SDK 時應重新驗證傳輸與驗證流程。
