import jsQR from 'jsqr';

interface BarcodeDetectorLike {
  detect(source: ImageBitmapSource): Promise<Array<{ rawValue?: string }>>;
}

declare const BarcodeDetector:
  | {
      new (options?: { formats?: string[] }): BarcodeDetectorLike;
    }
  | undefined;

function createNativeDetector(): BarcodeDetectorLike | null {
  try {
    if (typeof BarcodeDetector !== 'undefined') {
      return new BarcodeDetector({ formats: ['qr_code'] });
    }
  } catch {
    // unsupported platform
  }
  return null;
}

export async function decodeQrFromCanvasSource(
  source: HTMLImageElement | HTMLVideoElement | ImageBitmap,
  width: number,
  height: number
): Promise<string | null> {
  if (width <= 0 || height <= 0) return null;

  const detector = createNativeDetector();
  if (detector) {
    try {
      const hits = await detector.detect(source);
      const val = hits.find((h) => h.rawValue && h.rawValue.trim())?.rawValue?.trim();
      if (val) return val;
    } catch {
      // fall through to bundled jsQR
    }
  }

  // Multi-scale passes help decode both dense phone screenshots and small cropped QRs
  const maxDims = [1024, 640, 1600];
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) return null;

  for (const maxDim of maxDims) {
    const scale = Math.min(1, maxDim / Math.max(width, height));
    const w = Math.max(64, Math.round(width * scale));
    const h = Math.max(64, Math.round(height * scale));
    canvas.width = w;
    canvas.height = h;
    ctx.clearRect(0, 0, w, h);
    ctx.drawImage(source, 0, 0, w, h);

    const imgData = ctx.getImageData(0, 0, w, h);
    const code = jsQR(imgData.data, w, h, { inversionAttempts: 'attemptBoth' });
    if (code?.data && code.data.trim()) {
      return code.data.trim();
    }
  }

  return null;
}

export async function decodeQrFromFile(file: File): Promise<string | null> {
  const objectUrl = URL.createObjectURL(file);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('Failed to load image'));
      el.src = objectUrl;
    });
    return await decodeQrFromCanvasSource(img, img.naturalWidth, img.naturalHeight);
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

export function formatBytes(bytes?: number): string {
  if (bytes === undefined || bytes === null || Number.isNaN(bytes)) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function utf8ByteLength(str: string): number {
  return new TextEncoder().encode(str).byteLength;
}

export function formatUptime(sec: number): string {
  const s = Math.max(0, Math.floor(sec));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m ${rem}s`;
  if (m > 0) return `${m}m ${rem}s`;
  return `${rem}s`;
}

export function parseTimestampMs(val: string | number | null | undefined): number {
  if (val === null || val === undefined) return 0;
  if (typeof val === 'number') {
    // Convert epoch seconds to ms if needed
    return val < 1e11 ? val * 1000 : val;
  }
  const parsed = Date.parse(val);
  return Number.isNaN(parsed) ? 0 : parsed;
}

export function formatDateTime(val: string | number | null | undefined): string {
  const ms = parseTimestampMs(val);
  if (!ms) return '—';
  return new Date(ms).toLocaleString(undefined, {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatCallDuration(sec: number): string {
  const total = Math.max(0, Math.floor(sec));
  const m = Math.floor(total / 60);
  const s = total % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}
