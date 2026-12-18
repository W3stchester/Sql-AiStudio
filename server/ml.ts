import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'

export const FEATURES = 4096
export const MAX_ROWS = 35_000
export const MAX_FILE = 2 * 1024 * 1024
export const MAX_QUERY = 4096
export const DEFAULT_MODEL_ID = 'default-logistic'

export type AlgorithmId = 'logistic' | 'svm' | 'forest' | 'bayes'

export const ALGORITHMS: Record<AlgorithmId, { name: string; description: string }> = {
  logistic: {
    name: 'Logistic Regression',
    description: 'Linear classifier with a probability output.',
  },
  svm: {
    name: 'Linear SVM',
    description: 'Margin classifier. The displayed score maps the margin to 0–100%; it is not a calibrated probability.',
  },
  forest: {
    name: 'Random Forest',
    description: '24 bounded trees. Risk is the mean positive class probability from the trees.',
  },
  bayes: {
    name: 'Complement Naive Bayes',
    description: 'Classifies character patterns with a model designed for imbalanced text data.',
  },
}

export const CSV_LABELS: Record<string, 0 | 1> = {
  '0': 0,
  benign: 0,
  normal: 0,
  safe: 0,
  '1': 1,
  malicious: 1,
  suspicious: 1,
  attack: 1,
  sqli: 1,
}

export interface LinearPortableModel {
  kind: 'logistic' | 'svm' | 'bayes'
  version: 1
  coef: number[]
  bias: number
}

export type TreeNode = [number] | [number, number, number, number]

export interface ForestPortableModel {
  kind: 'forest'
  version: 1
  trees: TreeNode[][]
}

export type PortableModel = LinearPortableModel | ForestPortableModel

export interface BuiltInArtifact {
  id: string
  name: string
  description: string
  algorithm: AlgorithmId
  benchmark: EvaluationMetrics
  benchmark_label: string
  training_rows?: number
  model: PortableModel
}

export interface ConfusionMatrix {
  tn: number
  fp: number
  fn: number
  tp: number
}

export interface EvaluationMetrics {
  rows: number
  accuracy: number
  precision: number
  recall: number
  f1: number
  confusion: ConfusionMatrix
}

export interface DetectionResult {
  query: string
  prediction: 0 | 1
  confidence: number
  verdict: 'Suspicious' | 'Normal'
  attack_type: string | null
  attack_type_method?: string
  normalized_query?: string
  normalization_changed?: boolean
  detector: string
}

export type DatasetRow = [string, 0 | 1]

const ATTACK_PATTERNS: Array<[string, RegExp]> = [
  ['Tautology / Auth Bypass', /(\bor\b|\band\b)\s+['"]?\d+['"]?\s*=\s*['"]?\d+/i],
  ['Tautology / Auth Bypass', /['"]\s*(or|and)\s*['"]?\w+['"]?\s*=\s*['"]?\w+/i],
  ['Union-based', /\bunion\b(\s+all)?\s+select\b/i],
  ['Stacked Queries', /;\s*(drop|insert|update|delete|create|alter|exec)\b/i],
  ['Time-based Blind', /\b(sleep|pg_sleep|waitfor\s+delay|benchmark)\b/i],
  ['Error-based', /\b(extractvalue|updatexml|utl_inaddr|convert\s*\(|cast\s*\()/i],
  ['Command Execution', /\b(xp_cmdshell|exec\s*\(|sp_executesql)\b/i],
  ['Comment Injection', /(--|#|\/\*)/i],
  ['Schema Enumeration', /\b(information_schema|sys\.|all_tables|table_name|version\s*\()/i],
]

export function classifyAttackType(query: string): string {
  for (const [label, pattern] of ATTACK_PATTERNS) {
    if (pattern.test(query)) return label
  }
  return 'Generic / Obfuscated'
}

export function nowIso(): string {
  return new Date().toISOString()
}

export function fingerprint(query: string): string {
  return createHash('sha256').update(query.trim().toLowerCase(), 'utf8').digest('hex').slice(0, 20)
}

/**
 * Exact MurmurHash3_x86_32 matching sklearn.utils.murmurhash.murmurhash3_32(token, seed=0, positive=False).
 */
export function murmurhash3_32(input: string, seed = 0): number {
  const bytes = Buffer.from(input, 'utf8')
  const len = bytes.length
  const nblocks = len >> 2
  let h1 = seed | 0
  const c1 = 0xcc9e2d51 | 0
  const c2 = 0x1b873593 | 0

  for (let i = 0; i < nblocks; i++) {
    const offset = i << 2
    let k1 =
      (bytes[offset] & 0xff) |
      ((bytes[offset + 1] & 0xff) << 8) |
      ((bytes[offset + 2] & 0xff) << 16) |
      ((bytes[offset + 3] & 0xff) << 24)

    k1 = Math.imul(k1, c1)
    k1 = (k1 << 15) | (k1 >>> 17)
    k1 = Math.imul(k1, c2)

    h1 ^= k1
    h1 = (h1 << 13) | (h1 >>> 19)
    h1 = (Math.imul(h1, 5) + 0xe6546b64) | 0
  }

  const tail = nblocks << 2
  let k1 = 0
  switch (len & 3) {
    case 3:
      k1 ^= (bytes[tail + 2] & 0xff) << 16
    // fallthrough
    case 2:
      k1 ^= (bytes[tail + 1] & 0xff) << 8
    // fallthrough
    case 1:
      k1 ^= bytes[tail] & 0xff
      k1 = Math.imul(k1, c1)
      k1 = (k1 << 15) | (k1 >>> 17)
      k1 = Math.imul(k1, c2)
      h1 ^= k1
  }

  h1 ^= len
  h1 ^= h1 >>> 16
  h1 = Math.imul(h1, 0x85ebca6b)
  h1 ^= h1 >>> 13
  h1 = Math.imul(h1, 0xc2b2ae35)
  h1 ^= h1 >>> 16

  return h1 | 0
}

/**
 * Exact scikit-learn HashingVectorizer(analyzer="char", ngram_range=(2, 4), n_features=4096, alternate_sign=False, norm="l2").
 */
export function vectorizeQuery(query: string): Map<number, number> {
  const normalized = query.toLowerCase().replace(/\s\s+/g, ' ')
  const counts = new Map<number, number>()
  const textLen = normalized.length
  const maxN = Math.min(4, textLen)

  for (let n = 2; n <= maxN; n++) {
    for (let i = 0; i <= textLen - n; i++) {
      const gram = normalized.slice(i, i + n)
      let h = murmurhash3_32(gram, 0)
      if (h === -2147483648) {
        h = 2147483647 - (FEATURES - 1)
      }
      const index = Math.abs(h) % FEATURES
      counts.set(index, (counts.get(index) ?? 0) + 1)
    }
  }

  let sumSq = 0
  for (const val of counts.values()) {
    sumSq += val * val
  }
  if (sumSq > 0) {
    const invNorm = 1 / Math.sqrt(sumSq)
    for (const [idx, val] of counts.entries()) {
      counts.set(idx, val * invNorm)
    }
  }
  return counts
}

let cachedDefaults: Record<string, BuiltInArtifact> | null = null

export function loadDefaultArtifacts(baseDir = process.cwd()): Record<string, BuiltInArtifact> {
  if (cachedDefaults) return cachedDefaults
  const artifactPath = resolve(baseDir, 'ml', 'artifacts', 'model_lab.json')
  if (!existsSync(artifactPath)) {
    cachedDefaults = {}
    return cachedDefaults
  }
  cachedDefaults = JSON.parse(readFileSync(artifactPath, 'utf8')) as Record<string, BuiltInArtifact>
  return cachedDefaults
}

export function loadMetricsJson(baseDir = process.cwd()): Record<string, unknown> | null {
  const metricsPath = resolve(baseDir, 'ml', 'artifacts', 'metrics.json')
  if (!existsSync(metricsPath)) return null
  return JSON.parse(readFileSync(metricsPath, 'utf8')) as Record<string, unknown>
}

export function scoreQueries(model: PortableModel, queries: string[]): number[] {
  if (model.kind === 'forest') {
    return queries.map((query) => {
      const features = vectorizeQuery(query)
      let total = 0
      for (const tree of model.trees) {
        let node = tree[0]
        while (node.length === 4) {
          const [feature, threshold, left, right] = node
          const val = features.get(feature) ?? 0
          node = tree[val <= threshold ? left : right]
        }
        total += node[0]
      }
      return total / model.trees.length
    })
  }

  const coef = model.coef
  const bias = model.bias
  return queries.map((query) => {
    const features = vectorizeQuery(query)
    let raw = bias
    for (const [idx, val] of features.entries()) {
      raw += val * coef[idx]
    }
    const clipped = Math.max(-60, Math.min(60, raw))
    return 1 / (1 + Math.exp(-clipped))
  })
}

export function detectionResult(
  query: string,
  probability: number,
  modelId: string,
  inclusive = false,
): DetectionResult {
  const prediction: 0 | 1 = (inclusive ? probability >= 0.5 : probability > 0.5) ? 1 : 0
  return {
    query,
    prediction,
    confidence: Math.round(probability * 10000) / 10000,
    verdict: prediction === 1 ? 'Suspicious' : 'Normal',
    attack_type: prediction === 1 ? classifyAttackType(query) : null,
    detector: modelId,
  }
}

export function detectWithDefault(query: string, baseDir = process.cwd()): DetectionResult {
  const clean = query ?? ''
  const defaults = loadDefaultArtifacts(baseDir)
  // Use the pre-trained linear SVM artifact (99.56% held-out accuracy on Modified_SQL_Dataset)
  // as the scoring engine for the default detector in Node.js.
  const backbone = defaults['default-svm']?.model ?? defaults['default-bayes']?.model ?? defaults['default-forest']?.model
  if (backbone) {
    const prob = scoreQueries(backbone, [clean])[0]
    return detectionResult(clean, prob, DEFAULT_MODEL_ID, true)
  }
  const matched = classifyAttackType(clean) !== 'Generic / Obfuscated'
  return detectionResult(clean, matched ? 0.92 : 0.08, DEFAULT_MODEL_ID, true)
}

function isValidNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= -100000 && value <= 100000
}

export function validateModel(model: unknown): PortableModel {
  if (!model || typeof model !== 'object' || Array.isArray(model)) {
    throw new Error('Invalid trained model.')
  }
  const m = model as Record<string, unknown>
  if (m.version !== 1 || typeof m.kind !== 'string' || !Object.hasOwn(ALGORITHMS, m.kind)) {
    throw new Error('Invalid trained model.')
  }
  if (m.kind === 'forest') {
    const trees = m.trees
    if (!Array.isArray(trees) || trees.length < 1 || trees.length > 24) {
      throw new Error('Invalid forest.')
    }
    const cleanTrees: TreeNode[][] = []
    for (const tree of trees) {
      if (!Array.isArray(tree) || tree.length < 1 || tree.length > 2047) {
        throw new Error('Invalid forest tree.')
      }
      const depths = new Array<number>(tree.length).fill(0)
      const cleanNodes: TreeNode[] = []
      for (let index = 0; index < tree.length; index++) {
        const node = tree[index]
        const isLeaf = Array.isArray(node) && node.length === 1 && isValidNumber(node[0]) && node[0] >= 0 && node[0] <= 1
        const isBranch =
          Array.isArray(node) &&
          node.length === 4 &&
          Number.isInteger(node[0]) &&
          node[0] >= 0 &&
          node[0] < FEATURES &&
          isValidNumber(node[1]) &&
          Number.isInteger(node[2]) &&
          Number.isInteger(node[3]) &&
          node[2] > index &&
          node[2] < tree.length &&
          node[3] > index &&
          node[3] < tree.length
        if ((!isLeaf && !isBranch) || depths[index] > 10) {
          throw new Error('Invalid forest node.')
        }
        if (isBranch) {
          depths[node[2]] = Math.max(depths[node[2]], depths[index] + 1)
          depths[node[3]] = Math.max(depths[node[3]], depths[index] + 1)
          cleanNodes.push([node[0], node[1], node[2], node[3]])
        } else {
          cleanNodes.push([node[0]])
        }
      }
      cleanTrees.push(cleanNodes)
    }
    return { kind: 'forest', version: 1, trees: cleanTrees }
  }

  const coef = m.coef
  if (!Array.isArray(coef) || coef.length !== FEATURES || !coef.every(isValidNumber) || !isValidNumber(m.bias)) {
    throw new Error('Invalid linear coefficients.')
  }
  return {
    kind: m.kind as LinearPortableModel['kind'],
    version: 1,
    coef: [...coef],
    bias: m.bias,
  }
}

function parseCsvRecords(text: string): string[][] {
  const records: string[][] = []
  let row: string[] = []
  let field = ''
  let inQuotes = false
  let i = 0
  const n = text.length

  while (i < n) {
    const ch = text[i]
    if (inQuotes) {
      if (ch === '"') {
        if (i + 1 < n && text[i + 1] === '"') {
          field += '"'
          i += 2
        } else {
          inQuotes = false
          i++
        }
      } else {
        field += ch
        i++
      }
    } else if (ch === '"') {
      if (field.length > 0) {
        throw new Error('Could not read the UTF-8 CSV file.')
      }
      inQuotes = true
      i++
    } else if (ch === ',') {
      row.push(field)
      field = ''
      i++
    } else if (ch === '\r' || ch === '\n') {
      row.push(field)
      field = ''
      if (row.length > 1 || row[0] !== '') {
        records.push(row)
      }
      row = []
      if (ch === '\r' && i + 1 < n && text[i + 1] === '\n') i += 2
      else i++
    } else {
      field += ch
      i++
    }
  }
  if (inQuotes) {
    throw new Error('Could not read the UTF-8 CSV file.')
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field)
    if (row.length > 1 || row[0] !== '') {
      records.push(row)
    }
  }
  return records
}

export function readCsvBuffer(raw: Buffer, maxFile = MAX_FILE, maxRows = MAX_ROWS): DatasetRow[] {
  if (raw.length > maxFile) {
    throw new Error(`CSV files must be no larger than ${Math.floor(maxFile / (1024 * 1024))} MiB.`)
  }
  let text = raw.toString('utf8')
  if (text.charCodeAt(0) === 0xfeff) {
    text = text.slice(1)
  }
  const records = parseCsvRecords(text)
  if (records.length < 2) {
    throw new Error('CSV has no records.')
  }
  const header = records[0].map((col) => col.trim().toLowerCase())
  const queryIdx = header.findIndex((col) => col === 'query' || col === 'text' || col === 'payload')
  const labelIdx = header.findIndex((col) => col === 'label' || col === 'class' || col === 'target')
  if (queryIdx < 0 || labelIdx < 0) {
    throw new Error('CSV needs Query and Label columns.')
  }

  const rows: DatasetRow[] = []
  for (let idx = 1; idx < records.length; idx++) {
    const rec = records[idx]
    const value = (rec[queryIdx] ?? '').trim()
    const category = (rec[labelIdx] ?? '').trim().toLowerCase()
    if (!value || value.length > MAX_QUERY || !Object.hasOwn(CSV_LABELS, category)) {
      throw new Error(
        `CSV row ${idx + 1}: expected a nonempty query of at most ${MAX_QUERY} characters and a binary label.`,
      )
    }
    rows.push([value, CSV_LABELS[category]])
    if (rows.length > maxRows) {
      throw new Error(`CSV cannot exceed ${maxRows.toLocaleString('en-US')} records.`)
    }
  }
  if (!rows.length) {
    throw new Error('CSV has no records.')
  }
  return rows
}

export function mulberry32(seed: number): () => number {
  let state = seed >>> 0
  return () => {
    state = (state + 0x6d2b79f5) | 0
    let t = Math.imul(state ^ (state >>> 15), 1 | state)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

export function splitRows(
  rows: DatasetRow[],
  percent: number,
  strategy: string,
  seed: number,
): [DatasetRow[], DatasetRow[]] {
  if (!Number.isInteger(percent) || percent < 1 || percent > 100 || !['first', 'last', 'random'].includes(strategy)) {
    throw new Error('Choose a training percentage from 1 to 100 and a valid split.')
  }
  const count = percent === 100 ? rows.length : Math.min(rows.length - 1, Math.max(1, Math.floor((rows.length * percent) / 100)))
  const indices = Array.from({ length: rows.length }, (_, i) => i)
  if (strategy === 'last') {
    indices.reverse()
  } else if (strategy === 'random') {
    const rand = mulberry32(seed)
    for (let i = indices.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1))
      const tmp = indices[i]
      indices[i] = indices[j]
      indices[j] = tmp
    }
  }
  const selected = new Set(indices.slice(0, count))
  const training: DatasetRow[] = []
  const remaining: DatasetRow[] = []
  for (let i = 0; i < rows.length; i++) {
    if (selected.has(i)) training.push(rows[i])
    else remaining.push(rows[i])
  }
  return [training, remaining]
}

function trainLinear(
  kind: 'logistic' | 'svm',
  vectors: Map<number, number>[],
  labels: (0 | 1)[],
): LinearPortableModel {
  const coef = new Float64Array(FEATURES)
  let bias = 0
  const n = vectors.length
  let posCount = 0
  for (const y of labels) if (y === 1) posCount++
  const negCount = n - posCount
  const wPos = n / (2 * posCount)
  const wNeg = n / (2 * negCount)

  const epochs = Math.min(25, Math.max(8, Math.floor(40000 / Math.max(1, n))))
  const lambda = kind === 'logistic' ? 0.0005 : 0.0008
  const rand = mulberry32(42)
  const order = Array.from({ length: n }, (_, i) => i)

  for (let epoch = 0; epoch < epochs; epoch++) {
    for (let i = order.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1))
      const tmp = order[i]
      order[i] = order[j]
      order[j] = tmp
    }
    const lr = 0.6 / (1 + 0.15 * epoch)
    for (const idx of order) {
      const vec = vectors[idx]
      const y = labels[idx]
      const sampleWeight = y === 1 ? wPos : wNeg
      let margin = bias
      for (const [f, v] of vec.entries()) margin += coef[f] * v

      if (kind === 'logistic') {
        const prob = 1 / (1 + Math.exp(-Math.max(-30, Math.min(30, margin))))
        const err = (y - prob) * sampleWeight
        bias += lr * err * 0.25
        for (const [f, v] of vec.entries()) {
          coef[f] += lr * (err * v - lambda * coef[f])
        }
      } else {
        const signedY = y === 1 ? 1 : -1
        if (signedY * margin < 1) {
          const step = lr * signedY * sampleWeight
          bias += step * 0.25
          for (const [f, v] of vec.entries()) {
            coef[f] += step * v - lr * lambda * coef[f]
          }
        } else {
          for (const [f] of vec.entries()) {
            coef[f] *= 1 - lr * lambda
          }
        }
      }
    }
  }

  return {
    kind,
    version: 1,
    coef: Array.from(coef, (v) => Math.round(v * 1e8) / 1e8),
    bias: Math.round(bias * 1e8) / 1e8,
  }
}

function trainBayes(vectors: Map<number, number>[], labels: (0 | 1)[]): LinearPortableModel {
  const sumPos = new Float64Array(FEATURES).fill(1)
  const sumNeg = new Float64Array(FEATURES).fill(1)
  let totalPos = FEATURES
  let totalNeg = FEATURES

  for (let i = 0; i < vectors.length; i++) {
    const isPos = labels[i] === 1
    const target = isPos ? sumPos : sumNeg
    for (const [f, v] of vectors[i].entries()) {
      target[f] += v
      if (isPos) totalPos += v
      else totalNeg += v
    }
  }

  const coef = new Array<number>(FEATURES)
  for (let f = 0; f < FEATURES; f++) {
    const logPos = Math.log(sumPos[f] / totalPos)
    const logNeg = Math.log(sumNeg[f] / totalNeg)
    coef[f] = Math.round((logPos - logNeg) * 1e8) / 1e8
  }
  return { kind: 'bayes', version: 1, coef, bias: 0 }
}

function trainForest(vectors: Map<number, number>[], labels: (0 | 1)[]): ForestPortableModel {
  const rand = mulberry32(42)
  const n = vectors.length
  const numTrees = 24
  const maxDepth = 6
  const maxFeatures = 48
  const trees: TreeNode[][] = []

  const buildNode = (indices: number[], depth: number, nodes: TreeNode[]): number => {
    let pos = 0
    for (const i of indices) if (labels[i] === 1) pos++
    const prob = indices.length > 0 ? pos / indices.length : 0.5

    if (depth >= maxDepth || indices.length < 4 || pos === 0 || pos === indices.length) {
      const leafIdx = nodes.length
      nodes.push([Math.round(prob * 1e6) / 1e6])
      return leafIdx
    }

    const activeFeatures = new Set<number>()
    const sampleSize = Math.min(indices.length, 32)
    for (let s = 0; s < sampleSize; s++) {
      const v = vectors[indices[Math.floor(rand() * indices.length)]]
      for (const f of v.keys()) activeFeatures.add(f)
    }
    const candidates = Array.from(activeFeatures)
    for (let i = candidates.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1))
      const tmp = candidates[i]
      candidates[i] = candidates[j]
      candidates[j] = tmp
    }
    const tried = candidates.slice(0, maxFeatures)

    let bestFeature = -1
    let bestThreshold = 0
    let bestGini = Infinity
    let bestLeft: number[] = []
    let bestRight: number[] = []

    for (const f of tried) {
      let leftPos = 0
      let leftTot = 0
      let rightPos = 0
      let rightTot = 0
      const thresh = 0.0001
      for (const idx of indices) {
        const val = vectors[idx].get(f) ?? 0
        if (val <= thresh) {
          leftTot++
          if (labels[idx] === 1) leftPos++
        } else {
          rightTot++
          if (labels[idx] === 1) rightPos++
        }
      }
      if (leftTot < 2 || rightTot < 2) continue
      const pL = leftPos / leftTot
      const pR = rightPos / rightTot
      const gini = (leftTot * (1 - pL * pL - (1 - pL) * (1 - pL)) + rightTot * (1 - pR * pR - (1 - pR) * (1 - pR))) / indices.length
      if (gini < bestGini) {
        bestGini = gini
        bestFeature = f
        bestThreshold = thresh
      }
    }

    if (bestFeature === -1) {
      const leafIdx = nodes.length
      nodes.push([Math.round(prob * 1e6) / 1e6])
      return leafIdx
    }

    bestLeft = []
    bestRight = []
    for (const idx of indices) {
      if ((vectors[idx].get(bestFeature) ?? 0) <= bestThreshold) bestLeft.push(idx)
      else bestRight.push(idx)
    }

    const myIdx = nodes.length
    nodes.push([bestFeature, bestThreshold, 0, 0])
    const leftChild = buildNode(bestLeft, depth + 1, nodes)
    const rightChild = buildNode(bestRight, depth + 1, nodes)
    nodes[myIdx] = [bestFeature, bestThreshold, leftChild, rightChild]
    return myIdx
  }

  for (let t = 0; t < numTrees; t++) {
    const sample: number[] = []
    for (let i = 0; i < n; i++) sample.push(Math.floor(rand() * n))
    const nodes: TreeNode[] = []
    buildNode(sample, 0, nodes)
    trees.push(nodes)
  }

  return { kind: 'forest', version: 1, trees }
}

export function trainModel(algorithm: string, rows: DatasetRow[]): PortableModel {
  if (!Object.hasOwn(ALGORITHMS, algorithm)) {
    throw new Error('Choose a supported model.')
  }
  const labels = rows.map((r) => r[1])
  const hasZero = labels.includes(0)
  const hasOne = labels.includes(1)
  if (!hasZero || !hasOne) {
    throw new Error('The training selection must include both normal and suspicious rows.')
  }
  const vectors = rows.map((r) => vectorizeQuery(r[0]))
  if (algorithm === 'forest') return trainForest(vectors, labels)
  if (algorithm === 'bayes') return trainBayes(vectors, labels)
  return trainLinear(algorithm as 'logistic' | 'svm', vectors, labels)
}

export function evaluatePredictions(rows: DatasetRow[], probabilities: number[]): EvaluationMetrics {
  let tp = 0
  let tn = 0
  let fp = 0
  let fn = 0
  for (let i = 0; i < rows.length; i++) {
    const expected = rows[i][1]
    const predicted = probabilities[i] > 0.5 ? 1 : 0
    if (expected === 1 && predicted === 1) tp++
    else if (expected === 0 && predicted === 0) tn++
    else if (expected === 0 && predicted === 1) fp++
    else fn++
  }
  const total = rows.length || 1
  const accuracy = (tp + tn) / total
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0
  return {
    rows: rows.length,
    accuracy: Math.round(accuracy * 10000) / 100,
    precision: Math.round(precision * 10000) / 100,
    recall: Math.round(recall * 10000) / 100,
    f1: Math.round(f1 * 10000) / 100,
    confusion: { tn, fp, fn, tp },
  }
}
