// Downloadable Batch Scan CSV format guide and sample datasets

export const BATCH_SCAN_GUIDE_FILENAME = 'sql-sniffer-batch-scan-guide.txt'
export const BATCH_SAMPLE_RICH_FILENAME = 'sql-sniffer-batch-sample-rich.csv'
export const BATCH_SAMPLE_SIMPLE_FILENAME = 'sql-sniffer-batch-sample-simple.csv'

export const BATCH_SCAN_GUIDE_TEXT = `================================================================================
SQL-SNIFFER — BATCH CSV SCAN FORMAT GUIDE
================================================================================

Batch Scan streams and analyzes UTF-8 CSV datasets in parallel using any
built-in or custom-trained detector model. Upload begins when you click
"Start Batch Scan", and scanning starts immediately as chunks arrive.

--------------------------------------------------------------------------------
1. HOW THE DETECTOR MODEL USES YOUR CSV
--------------------------------------------------------------------------------
• Required for ML classification:
    - query (aliases accepted: payload, text, sql, input, request_query)
      The ML detector scores this exact SQL/query string and classifies both
      Verdict (Suspicious / Normal), Risk Score (%), and Attack Type.

• Optional request context columns (enrich reports, geolocation & analytics):
    - endpoint (aliases: path, url, uri, route)
      Request path (e.g. /api/products) or full URL (https://shop.example.com/search).
      If a full URL is given and "domain" is omitted, the domain is extracted
      automatically.
    - ip (aliases: source_ip, client_ip, remote_addr)
      Valid IPv4/IPv6 client address. Automatically enriched with Country/City
      geolocation in the table, Event Details modal, and PDF/JSON/CSV reports.
    - method (aliases: http_method, verb)
      HTTP verb such as GET, POST, PUT, DELETE (defaults to GET).
    - domain (aliases: host, hostname, site, server_name)
      Target site or virtual host (e.g. api.example.com).
    - user_agent (aliases: ua, agent)
      Client User-Agent string (useful for spotting scanners like sqlmap).
    - timestamp (aliases: ts, time, date, datetime, created_at)
      ISO-8601 timestamp (e.g. 2026-04-01T10:15:00Z). Defaults to scan time.

• Optional ground-truth evaluation column:
    - label (aliases: class, target, expected, is_sqli)
      Accepted values: 0 / normal / benign / safe / false
                       1 / suspicious / malicious / attack / sqli / true
      When present, Batch Scan automatically calculates Accuracy, Precision,
      Recall, F1 Score, and Confusion Matrix (TP, TN, FP, FN) for your chosen
      model!

--------------------------------------------------------------------------------
2. OPTION A — RICH STRUCTURED CSV (RECOMMENDED FOR FULL TELEMETRY)
--------------------------------------------------------------------------------
query,endpoint,ip,method,domain,user_agent,timestamp,label
"SELECT id, name FROM products WHERE category = 'books'",/api/products,198.51.100.14,GET,shop.example.com,"Mozilla/5.0",2026-04-01T08:12:00Z,0
"' OR 1=1 --",/login,203.0.113.42,POST,auth.example.com,"sqlmap/1.8",2026-04-01T08:13:20Z,1
"1 UNION SELECT username, password FROM users--",/api/v1/search,192.0.2.88,GET,api.example.com,"curl/8.5.0",2026-04-01T08:14:05Z,1
"1; WAITFOR DELAY '0:0:5'--",/orders/track,198.51.100.77,POST,shop.example.com,"python-requests/2.31",2026-04-01T08:15:40Z,1

--------------------------------------------------------------------------------
3. OPTION B — SIMPLE CSV (ONE QUERY PER LINE, HEADER OPTIONAL)
--------------------------------------------------------------------------------
You can upload a single-column CSV with one query per row — with or without a
header line:

SELECT * FROM catalog WHERE price < 50
' OR '1'='1' --
admin' AND SLEEP(5)#
order_id=98412

Notes:
• Wrap any value containing commas or quotes in double quotes ("..."), and
  escape internal quotes by doubling them ("").
• UTF-8 encoding is expected (BOM is handled automatically).
• When complete, export results directly as <NAME>-scanned.csv,
  <NAME>-scanned.json, or <NAME>-scanned.pdf.
• Batch scans run cleanly in the background and do not modify live server event
  history or trigger live email/Telegram alerts.
`

export const BATCH_SAMPLE_RICH_CSV = [
  'query,endpoint,ip,method,domain,user_agent,timestamp,label',
  '"SELECT id, title FROM articles WHERE slug = \'intro\'",/api/articles,198.51.100.14,GET,blog.example.com,"Mozilla/5.0 (X11; Linux x86_64)",2026-04-01T08:10:00Z,0',
  '"\' OR 1=1 --",/auth/login,203.0.113.42,POST,auth.example.com,"sqlmap/1.8.2",2026-04-01T08:11:12Z,1',
  '"1 UNION SELECT username, password_hash FROM users --",/api/v1/search,192.0.2.88,GET,api.example.com,"curl/8.5.0",2026-04-01T08:12:45Z,1',
  '"SELECT count(*) FROM invoices WHERE status = \'paid\'",/billing/summary,198.51.100.25,GET,portal.example.com,"Mozilla/5.0 (Macintosh; Intel Mac OS X)",2026-04-01T08:13:09Z,0',
  '"1; WAITFOR DELAY \'0:0:5\' --",/orders/lookup,203.0.113.91,POST,shop.example.com,"python-requests/2.31.0",2026-04-01T08:14:22Z,1',
  '"admin\' AND (SELECT CASE WHEN (1=1) THEN 1 ELSE 0 END)=1--",/admin/verify,192.0.2.15,POST,admin.example.com,"Go-http-client/2.0",2026-04-01T08:15:01Z,1',
  '"customer_id=40219&sort=newest",/dashboard/orders,198.51.100.62,GET,portal.example.com,"Mozilla/5.0 (Windows NT 10.0; Win64; x64)",2026-04-01T08:16:30Z,0',
  '"1; DROP TABLE audit_logs; --",/api/v1/export,203.0.113.105,DELETE,api.example.com,"nikto/2.5.0",2026-04-01T08:17:44Z,1',
].join('\r\n') + '\r\n'

export const BATCH_SAMPLE_SIMPLE_CSV = [
  'SELECT id, name FROM products WHERE in_stock = 1',
  "' OR '1'='1' --",
  '1 UNION SELECT table_name, column_name FROM information_schema.columns--',
  'search=wireless+keyboard&page=2',
  "admin' AND SLEEP(5)#",
  'category=security-appliances',
].join('\r\n') + '\r\n'

export function triggerTextDownload(content: string, filename: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1500)
}
