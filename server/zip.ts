import { deflateRawSync, inflateRawSync } from 'node:zlib'

export interface ZipEntryInput {
  name: string
  data: Buffer | string
}

export interface ZipEntryOutput {
  name: string
  data: Buffer
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256)
  for (let n = 0; n < 256; n++) {
    let c = n
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    }
    table[n] = c >>> 0
  }
  return table
})()

function crc32(buf: Buffer): number {
  let c = 0xffffffff
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8)
  }
  return (c ^ 0xffffffff) >>> 0
}

function dosDateTime(date = new Date()): { time: number; date: number } {
  const year = Math.max(1980, date.getUTCFullYear())
  const dosTime = ((date.getUTCHours() & 0x1f) << 11) | ((date.getUTCMinutes() & 0x3f) << 5) | ((date.getUTCSeconds() >> 1) & 0x1f)
  const dosDate = (((year - 1980) & 0x7f) << 9) | (((date.getUTCMonth() + 1) & 0x0f) << 5) | (date.getUTCDate() & 0x1f)
  return { time: dosTime, date: dosDate }
}

function sanitizeZipName(raw: string): string {
  const cleaned = raw
    .replace(/\\/g, '/')
    .replace(/^\/+/, '')
    .split('/')
    .filter((seg) => seg && seg !== '.' && seg !== '..')
    .join('/')
  return cleaned || 'file.dat'
}

export function createZipBuffer(entries: ZipEntryInput[], now = new Date()): Buffer {
  const localParts: Buffer[] = []
  const centralParts: Buffer[] = []
  let offset = 0
  const { time, date } = dosDateTime(now)

  for (const entry of entries) {
    const safeName = sanitizeZipName(entry.name)
    const nameBuf = Buffer.from(safeName, 'utf8')
    const rawBuf = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data, 'utf8')
    const crc = crc32(rawBuf)
    const compressed = deflateRawSync(rawBuf, { level: 6 })
    const useDeflate = compressed.length < rawBuf.length
    const body = useDeflate ? compressed : rawBuf
    const method = useDeflate ? 8 : 0

    // Local file header (30 bytes + name)
    const localHeader = Buffer.alloc(30)
    localHeader.writeUInt32LE(0x04034b50, 0)
    localHeader.writeUInt16LE(20, 4) // version needed
    localHeader.writeUInt16LE(0x0800, 6) // UTF-8 filename flag
    localHeader.writeUInt16LE(method, 8)
    localHeader.writeUInt16LE(time, 10)
    localHeader.writeUInt16LE(date, 12)
    localHeader.writeUInt32LE(crc, 14)
    localHeader.writeUInt32LE(body.length, 18)
    localHeader.writeUInt32LE(rawBuf.length, 22)
    localHeader.writeUInt16LE(nameBuf.length, 26)
    localHeader.writeUInt16LE(0, 28)

    localParts.push(localHeader, nameBuf, body)

    // Central directory header (46 bytes + name)
    const centralHeader = Buffer.alloc(46)
    centralHeader.writeUInt32LE(0x02014b50, 0)
    centralHeader.writeUInt16LE(20, 4) // version made by
    centralHeader.writeUInt16LE(20, 6) // version needed
    centralHeader.writeUInt16LE(0x0800, 8) // UTF-8 flag
    centralHeader.writeUInt16LE(method, 10)
    centralHeader.writeUInt16LE(time, 12)
    centralHeader.writeUInt16LE(date, 14)
    centralHeader.writeUInt32LE(crc, 16)
    centralHeader.writeUInt32LE(body.length, 20)
    centralHeader.writeUInt32LE(rawBuf.length, 24)
    centralHeader.writeUInt16LE(nameBuf.length, 28)
    centralHeader.writeUInt16LE(0, 30)
    centralHeader.writeUInt16LE(0, 32)
    centralHeader.writeUInt16LE(0, 34)
    centralHeader.writeUInt16LE(0, 36)
    centralHeader.writeUInt32LE(0, 38)
    centralHeader.writeUInt32LE(offset, 42)

    centralParts.push(centralHeader, nameBuf)
    offset += localHeader.length + nameBuf.length + body.length
  }

  const centralDirSize = centralParts.reduce((sum, b) => sum + b.length, 0)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(0, 4)
  eocd.writeUInt16LE(0, 6)
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(centralDirSize, 12)
  eocd.writeUInt32LE(offset, 16)
  eocd.writeUInt16LE(0, 20)

  return Buffer.concat([...localParts, ...centralParts, eocd])
}

const MAX_ZIP_ENTRIES = 64
const MAX_ZIP_UNCOMPRESSED_BYTES = 80 * 1024 * 1024 // 80 MiB decompression cap

export function isZipBuffer(buf: Buffer): boolean {
  return buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 0x03 || buf[2] === 0x05) && (buf[3] === 0x04 || buf[3] === 0x06)
}

export function extractZipEntries(buf: Buffer): ZipEntryOutput[] {
  if (!isZipBuffer(buf)) {
    throw new Error('File is not a valid ZIP archive.')
  }

  // Locate End of Central Directory record scanning backwards (max comment 65535)
  const minPos = Math.max(0, buf.length - 65557)
  let eocdPos = -1
  for (let i = buf.length - 22; i >= minPos; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdPos = i
      break
    }
  }
  if (eocdPos < 0) {
    throw new Error('Corrupt ZIP archive (missing end of central directory).')
  }

  const totalEntries = buf.readUInt16LE(eocdPos + 10)
  const cdSize = buf.readUInt32LE(eocdPos + 12)
  const cdOffset = buf.readUInt32LE(eocdPos + 16)

  if (totalEntries > MAX_ZIP_ENTRIES) {
    throw new Error(`ZIP archive contains too many entries (max ${MAX_ZIP_ENTRIES}).`)
  }
  if (cdOffset + cdSize > buf.length) {
    throw new Error('Corrupt ZIP archive (central directory out of bounds).')
  }

  const outputs: ZipEntryOutput[] = []
  let totalUncompressed = 0
  let cursor = cdOffset

  for (let i = 0; i < totalEntries; i++) {
    if (cursor + 46 > buf.length || buf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error('Corrupt ZIP archive (invalid central directory entry).')
    }
    const method = buf.readUInt16LE(cursor + 10)
    const expectedCrc = buf.readUInt32LE(cursor + 16)
    const compressedSize = buf.readUInt32LE(cursor + 20)
    const uncompressedSize = buf.readUInt32LE(cursor + 24)
    const nameLen = buf.readUInt16LE(cursor + 28)
    const extraLen = buf.readUInt16LE(cursor + 30)
    const commentLen = buf.readUInt16LE(cursor + 32)
    const localOffset = buf.readUInt32LE(cursor + 42)

    const rawName = buf.subarray(cursor + 46, cursor + 46 + nameLen).toString('utf8')
    cursor += 46 + nameLen + extraLen + commentLen

    if (rawName.endsWith('/')) continue
    if (uncompressedSize > MAX_ZIP_UNCOMPRESSED_BYTES || totalUncompressed + uncompressedSize > MAX_ZIP_UNCOMPRESSED_BYTES) {
      throw new Error('ZIP archive exceeds maximum allowed uncompressed size.')
    }

    if (localOffset + 30 > buf.length || buf.readUInt32LE(localOffset) !== 0x04034b50) {
      throw new Error('Corrupt ZIP archive (invalid local file header).')
    }
    const localNameLen = buf.readUInt16LE(localOffset + 26)
    const localExtraLen = buf.readUInt16LE(localOffset + 28)
    const dataStart = localOffset + 30 + localNameLen + localExtraLen
    const dataEnd = dataStart + compressedSize
    if (dataEnd > buf.length) {
      throw new Error('Corrupt ZIP archive (entry payload truncated).')
    }

    const compressedSlice = buf.subarray(dataStart, dataEnd)
    let raw: Buffer
    if (method === 0) {
      raw = Buffer.from(compressedSlice)
    } else if (method === 8) {
      raw = inflateRawSync(compressedSlice, { maxOutputLength: MAX_ZIP_UNCOMPRESSED_BYTES - totalUncompressed })
    } else {
      throw new Error(`Unsupported ZIP compression method (${method}).`)
    }

    totalUncompressed += raw.length
    if (totalUncompressed > MAX_ZIP_UNCOMPRESSED_BYTES) {
      throw new Error('ZIP archive exceeds maximum allowed uncompressed size.')
    }
    if (crc32(raw) !== expectedCrc) {
      throw new Error(`ZIP integrity check failed for ${sanitizeZipName(rawName)}.`)
    }

    outputs.push({ name: sanitizeZipName(rawName), data: raw })
  }

  return outputs
}
