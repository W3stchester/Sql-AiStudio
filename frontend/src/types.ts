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
  attack_type_method?: string
  normalized_query?: string
  normalization_changed?: boolean
  explainability?: QueryExplanation | null
  source_ip_blocked?: boolean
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

export interface TokenContribution {
  token: string
  weight: number
  direction: 'suspicious' | 'benign'
}

export interface QueryExplanation {
  method: string
  note: string
  attack_type_method: string
  normalized_query: string
  normalization_changed: boolean
  obfuscation_flags: string[]
  matched_rules: string[]
  contributions: TokenContribution[]
}

export interface ThresholdMetrics {
  threshold: number
  accuracy: number
  precision: number
  recall: number
  f1: number
  fpr: number
  fnr: number
  confusion: ConfusionMatrix
}

export interface ResearchModelMetrics {
  id: string
  name: string
  kind: 'rule-based' | 'ml'
  accuracy: number
  precision: number
  recall: number
  f1: number
  fpr: number
  fnr: number
  roc_auc: number
  pr_auc: number
  confusion: ConfusionMatrix
  latency_ms: number
  model_size_kb: number
  cv_5fold: {
    mean_accuracy: number
    std_accuracy: number
    mean_f1: number
    std_f1: number
    mean_roc_auc: number
    std_roc_auc: number
  } | null
  roc_curve: Array<{ fpr: number; tpr: number; threshold: number }>
  pr_curve: Array<{ recall: number; precision: number; threshold: number }>
  thresholds: ThresholdMetrics[]
  recommended_threshold: ThresholdMetrics
}

export interface ResearchBenchmark {
  generated_at: string
  backend: string
  sklearn_version: string | null
  python_version: string | null
  runtime?: {
    engine: string
    python_version: string | null
    backend: string
    sklearn_available: boolean
    sklearn_version?: string | null
    attack_type_method?: string
  }
  dataset: {
    file: string
    raw_rows: number
    unique_rows: number
    duplicates_removed: number
    train_rows: number
    test_rows: number
    split: string
  }
  models: ResearchModelMetrics[]
  obfuscation: {
    suite_size: number
    attack_samples: number
    benign_samples: number
    clean_test_raw: ThresholdMetrics
    clean_test_normalized: ThresholdMetrics
    suite_regex_raw: ThresholdMetrics
    suite_regex_normalized: ThresholdMetrics
    suite_ml_raw: ThresholdMetrics
    suite_ml_normalized: ThresholdMetrics
    by_category: Array<{
      category: string
      label: 0 | 1
      samples: number
      regex_raw: number
      regex_normalized: number
      ml_raw: number
      ml_normalized: number
    }>
    samples: Array<{
      query: string
      normalized: string
      label: 0 | 1
      category: string
      regex_raw: number
      ml_raw: number
      ml_normalized: number
    }>
  }
  attack_type_disclosure: {
    method: string
    summary: string
    distribution: ByType[]
    rule_count: number
  }
  prevention_note: string
}

export interface BlockedIpEntry {
  ip: string
  reason: string
  created_at: string
  expires_at: string
  ttl_minutes: number
  blocked_hits: number
  created_by: string
}

export interface WafRuleBundle {
  generated_at: string
  active_blocks: number
  nginx: string
  modsecurity: string
  prevention_note: string
}

export interface LabCaseResult {
  id: string
  label: string
  category: string
  method: string
  path: string
  source_ip: string
  input: string
  expected_prediction: 0 | 1
  prediction: 0 | 1
  confidence: number
  verdict: string
  attack_type: string | null
  attack_type_method: string
  normalized_query: string
  action_taken: 'allowed' | 'flagged' | 'blocked_by_ip_rule'
  parameterized_rows_returned: number
  matched_expected: boolean
  top_tokens: TokenContribution[]
  latency_ms: number
}

export interface LabRunReport {
  executed_at: string
  sandbox_engine: string
  prevention_mode: string
  total_cases: number
  passed_cases: number
  attack_cases: number
  attacks_caught: number
  benign_cases: number
  false_positives: number
  blocked_repeat_hits: number
  cases: LabCaseResult[]
  summary_note: string
}



