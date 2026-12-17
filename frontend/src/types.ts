// Shared API types for SQL-Sniffer. Shapes mirror the live Flask backend.

export type PreferencesSection = 'telemetry-scope' | 'manual-backup' | 'scheduled-backup' | 'clear-history'
export type NotificationsSection = 'notifications' | 'connections'

export interface TelemetrySourceOption {
  id: string
  label: string
  sublabel?: string
  kind: 'query_scan' | 'log'
  count: number
}

export interface TelemetrySourcesResponse {
  scope: string[] | null
  sources: TelemetrySourceOption[]
  scoped_sources: TelemetrySourceOption[]
}

export interface HealthResponse {
  status: string
  version: string
  model_loaded: boolean
  active_model_id?: string
  active_model_name?: string
  active_model_algorithm?: string
  active_model_kind?: 'built-in' | 'custom'
  custom_models_count?: number
  events_count?: number
  alerts_enabled: boolean
  event_storage?: 'server'
  db_engine?: 'sqlite' | 'memory'
  persistent_storage?: boolean
}

export interface TelegramRecipient {
  chat_id: string
  name: string
}

export type AlertChannelStatus = 'sending' | 'sent' | 'failed' | 'cooldown'

export interface AlertChannelDelivery {
  channel: 'email' | 'telegram'
  label: string
  status: AlertChannelStatus
  error?: string
}

export interface AlertDeliveryJob {
  id: string
  event_id?: number | string
  created_at: string
  done: boolean
  channels: AlertChannelDelivery[]
}

export interface ScanEvent {
  id: number | string
  record_key?: string
  detector?: string | null
  query: string
  prediction: 0 | 1
  confidence: number
  verdict: 'Suspicious' | 'Normal' | string
  attack_type: string | null
  source_ip: string | null
  country: string | null
  region: string | null
  city: string | null
  lat: number | null
  lon: number | null
  ts: string
  method: string | null
  path: string | null
  source: string | null
  alerted: 0 | 1
  user_agent?: string | null
  log_line?: string | null
  log_source?: string | null
  log_path?: string | null
  domain?: string | null
  alert_delivery?: AlertDeliveryJob | null
}

export interface EventsResponse {
  events: ScanEvent[]
}

export interface ConfusionMatrix {
  tn: number
  fp: number
  fn: number
  tp: number
}

export interface ExperimentMetrics {
  accuracy: number
  precision: number
  recall: number
  f1: number
  confusion_matrix: ConfusionMatrix
  samples: number
  train_size?: number
  test_size?: number
}

export interface Headline {
  accuracy: number
  precision: number
  recall: number
  f1: number
}

export interface ModelResponse {
  headline: Headline
  experiment_1: ExperimentMetrics
  experiment_2_full: ExperimentMetrics
  experiment_2_unseen: ExperimentMetrics
  model: string
  model_params?: Record<string, unknown>
  features: { n_features: number; vectorizer?: string }
  datasets?: Record<string, unknown>
  sklearn_version?: string
  generated_at?: string
}

export interface TimeseriesBucket {
  bucket: string
  hour: string
  attacks: number
  normal: number
}

export interface ByType {
  type: string
  count: number
}

export interface ByCountry {
  country: string
  count: number
}

export interface TopIp {
  ip: string
  count: number
  country: string
}

export interface StatsResponse {
  totals: {
    requests: number
    attacks: number
    normal: number
    alerts: number
    attack_rate: number
  }
  last_24h: { attacks: number }
  timeseries: TimeseriesBucket[]
  by_type: ByType[]
  by_country: ByCountry[]
  top_ips: TopIp[]
  model: {
    accuracy: number
    precision: number
    recall: number
    f1: number
    generalisation: {
      accuracy: number
      precision: number
      recall: number
      f1: number
      samples: number
      confusion_matrix: ConfusionMatrix
    }
  }
}

export type BatchCsvMode = 'rich' | 'simple-header' | 'simple-raw'

export interface BatchScanEvent extends ScanEvent {
  row_number: number
  expected_label?: 0 | 1 | null
}

export interface BatchScanEvaluation {
  rows: number
  accuracy: number
  precision: number
  recall: number
  f1: number
  confusion: ConfusionMatrix
}

export interface BatchScanSummary {
  total: number
  suspicious: number
  normal: number
  attack_rate: number
  peak_risk: number
  avg_risk: number
  skipped_rows: number
  mode: BatchCsvMode
  detected_columns: string[]
  by_type: ByType[]
  top_ips: Array<{ ip: string; count: number; country: string | null }>
  by_domain: Array<{ domain: string; count: number }>
  evaluation: BatchScanEvaluation | null
  warnings: string[]
}

export interface BatchScanResponse {
  model_id: string
  model_name: string
  file: string
  scanned_at: string
  duration_ms: number
  summary: BatchScanSummary
  events: BatchScanEvent[]
}

export type BatchJobStatus = 'uploading' | 'scanning' | 'completed' | 'failed' | 'canceled'

export interface BatchScanJob {
  id: string
  owner_id: string
  file: string
  output_base_name: string
  model_id: string
  model_name: string
  status: BatchJobStatus
  stage: 'uploading' | 'scanning' | 'finalizing' | 'completed' | 'failed' | 'canceled'
  detail: string
  preempted_by: string | null
  total_bytes: number
  bytes_uploaded: number
  bytes_scanned: number
  upload_complete: boolean
  upload_progress: number
  progress: number
  rows_scanned: number
  suspicious_count: number
  normal_count: number
  created_at: string
  updated_at: string
  scanned_at: string | null
  duration_ms: number
  error: string | null
  summary: BatchScanSummary | null
  preview_events: BatchScanEvent[]
  preview_truncated: boolean
}

export interface ActiveJobsSummary {
  batch: {
    active: boolean
    uploading: boolean
    scanning: boolean
    job: {
      id: string
      file: string
      status: BatchJobStatus
      upload_complete: boolean
      progress: number
      upload_progress: number
    } | null
  }
  training: {
    active: boolean
    count: number
    jobs: Array<{
      id: string
      name: string
      status: string
      stage: string
      progress: number
    }>
  }
}


