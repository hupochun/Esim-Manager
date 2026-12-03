import { buildWsUrl } from '../api/client';

/**
 * Binary WebSocket Audio Framing Contract (PROJECT.md §2 & internal/domain/call.go):
 * Header (9 bytes, little-endian):
 *   byte  0    : type (0x01 = downlink server->browser, 0x02 = uplink browser->server, 0x03 = control)
 *   bytes 1..4 : seq (uint32 LE)
 *   bytes 5..8 : timestamp (uint32 LE)
 *   bytes 9..N : signed 16-bit little-endian mono PCM (16000 Hz, 20 ms = 320 samples = 640 bytes)
 */
export const AUDIO_HEADER_SIZE = 9;
export const AUDIO_TYPE_DOWNLINK = 0x01;
export const AUDIO_TYPE_UPLINK = 0x02;
export const TARGET_SAMPLE_RATE = 16000;
export const FRAME_SAMPLES = 320; // 20ms @ 16kHz

export interface AudioBridgeStats {
  connected: boolean;
  micLevel: number; // 0..100
  speakerLevel: number; // 0..100
  txFrames: number;
  rxFrames: number;
  error?: string;
}

export function encodePcmFrame(
  type: number,
  seq: number,
  timestamp: number,
  pcm16Samples: Int16Array
): ArrayBuffer {
  const payloadBytes = pcm16Samples.byteLength;
  const buf = new ArrayBuffer(AUDIO_HEADER_SIZE + payloadBytes);
  const view = new DataView(buf);
  view.setUint8(0, type & 0xff);
  view.setUint32(1, seq >>> 0, true);
  view.setUint32(5, timestamp >>> 0, true);

  for (let i = 0; i < pcm16Samples.length; i++) {
    view.setInt16(AUDIO_HEADER_SIZE + i * 2, pcm16Samples[i], true);
  }
  return buf;
}

export function decodePcmFrame(buf: ArrayBuffer): {
  type: number;
  seq: number;
  timestamp: number;
  samples: Float32Array;
  rms: number;
} | null {
  if (buf.byteLength < AUDIO_HEADER_SIZE) return null;
  const view = new DataView(buf);
  const type = view.getUint8(0);
  const seq = view.getUint32(1, true);
  const timestamp = view.getUint32(5, true);
  const payloadLen = buf.byteLength - AUDIO_HEADER_SIZE;
  const sampleCount = Math.floor(payloadLen / 2);
  const samples = new Float32Array(sampleCount);

  let sumSq = 0;
  for (let i = 0; i < sampleCount; i++) {
    const s16 = view.getInt16(AUDIO_HEADER_SIZE + i * 2, true);
    const f = s16 / 32768;
    samples[i] = f;
    sumSq += f * f;
  }
  const rms = sampleCount > 0 ? Math.sqrt(sumSq / sampleCount) : 0;
  return { type, seq, timestamp, samples, rms };
}

function downsampleTo16k(input: Float32Array, inputRate: number, targetRate: number): Float32Array {
  if (inputRate === targetRate) return input;
  const ratio = inputRate / targetRate;
  const outLength = Math.round(input.length / ratio);
  const result = new Float32Array(outLength);
  let offsetResult = 0;
  let offsetBuffer = 0;
  while (offsetResult < result.length) {
    const nextOffsetBuffer = Math.round((offsetResult + 1) * ratio);
    let accum = 0;
    let count = 0;
    for (let i = offsetBuffer; i < nextOffsetBuffer && i < input.length; i++) {
      accum += input[i];
      count++;
    }
    result[offsetResult] = count > 0 ? accum / count : 0;
    offsetResult++;
    offsetBuffer = nextOffsetBuffer;
  }
  return result;
}

export class CallVoiceSession {
  private ws: WebSocket | null = null;
  private audioCtx: AudioContext | null = null;
  private mediaStream: MediaStream | null = null;
  private sourceNode: MediaStreamAudioSourceNode | null = null;
  private processorNode: ScriptProcessorNode | null = null;
  private muteGainNode: GainNode | null = null;

  private sampleRateHz: number;
  private localMuted = false;
  private txSeq = 0;
  private txTimestamp = 0;
  private rxFrames = 0;
  private micLevel = 0;
  private speakerLevel = 0;
  private nextPlayTime = 0;
  private pendingPcm: number[] = [];
  private decayTimer: number | null = null;
  private onStats: (stats: AudioBridgeStats) => void;

  constructor(onStats: (stats: AudioBridgeStats) => void, sampleRateHz = TARGET_SAMPLE_RATE) {
    this.onStats = onStats;
    this.sampleRateHz = sampleRateHz > 0 ? sampleRateHz : TARGET_SAMPLE_RATE;
  }

  setLocalMuted(muted: boolean): void {
    this.localMuted = muted;
  }

  async start(callId: string): Promise<void> {
    this.stop();

    const AudioCtx =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
    if (!AudioCtx) {
      throw new Error('WebAudio API is not supported in this browser');
    }

    const ctx = new AudioCtx();
    if (ctx.state === 'suspended') {
      await ctx.resume();
    }
    this.audioCtx = ctx;
    this.nextPlayTime = ctx.currentTime;

    // Open WebSocket binary audio stream
    const wsUrl = buildWsUrl(`/api/v1/calls/${encodeURIComponent(callId)}/audio`);
    const sock = new WebSocket(wsUrl);
    sock.binaryType = 'arraybuffer';
    this.ws = sock;

    await new Promise<void>((resolve, reject) => {
      let settled = false;
      sock.onopen = () => {
        settled = true;
        resolve();
      };
      sock.onerror = () => {
        if (!settled) {
          settled = true;
          reject(new Error('Voice audio WebSocket handshake failed'));
        }
      };
      sock.onclose = (ev) => {
        if (!settled) {
          settled = true;
          reject(new Error(`Voice audio WebSocket closed (${ev.code})`));
        } else if (this.ws === sock) {
          this.stop('Voice audio stream closed');
        }
      };
    });

    sock.onmessage = (ev) => {
      if (!(ev.data instanceof ArrayBuffer)) return;
      const frame = decodePcmFrame(ev.data);
      if (!frame || frame.type !== AUDIO_TYPE_DOWNLINK || !this.audioCtx) return;

      this.rxFrames += 1;
      this.speakerLevel = Math.min(100, Math.round(frame.rms * 280));
      this.schedulePlayback(frame.samples);
      this.emitStats(true);
    };

    // Start microphone capture if available (gracefully allow listen-only if mic denied/absent)
    if (navigator.mediaDevices?.getUserMedia) {
      try {
        const stream = await navigator.mediaDevices.getUserMedia({
          audio: {
            channelCount: 1,
            echoCancellation: true,
            noiseSuppression: true,
            autoGainControl: true,
          },
          video: false,
        });
        this.mediaStream = stream;
        const source = ctx.createMediaStreamSource(stream);
        const proc = ctx.createScriptProcessor(2048, 1, 1);
        const zeroGain = ctx.createGain();
        zeroGain.gain.value = 0;

        this.sourceNode = source;
        this.processorNode = proc;
        this.muteGainNode = zeroGain;

        const frameSize = Math.round((this.sampleRateHz * 20) / 1000) || FRAME_SAMPLES;

        proc.onaudioprocess = (audioEvent) => {
          if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
          const input = audioEvent.inputBuffer.getChannelData(0);
          const downsampled = downsampleTo16k(input, ctx.sampleRate, this.sampleRateHz);

          let sumSq = 0;
          for (let i = 0; i < downsampled.length; i++) {
            const v = this.localMuted ? 0 : downsampled[i];
            sumSq += v * v;
            const clamped = Math.max(-1, Math.min(1, v));
            this.pendingPcm.push(clamped < 0 ? Math.round(clamped * 32768) : Math.round(clamped * 32767));
          }

          const rms = downsampled.length > 0 ? Math.sqrt(sumSq / downsampled.length) : 0;
          this.micLevel = Math.min(100, Math.round(rms * 300));

          while (this.pendingPcm.length >= frameSize) {
            const slice = this.pendingPcm.splice(0, frameSize);
            const pcm16 = Int16Array.from(slice);
            this.txSeq += 1;
            this.txTimestamp += 20;
            const packet = encodePcmFrame(AUDIO_TYPE_UPLINK, this.txSeq, this.txTimestamp, pcm16);
            try {
              this.ws.send(packet);
            } catch {
              break;
            }
          }
          this.emitStats(true);
        };

        source.connect(proc);
        proc.connect(zeroGain);
        zeroGain.connect(ctx.destination);
      } catch {
        // Microphone denied or headless browser: keep downlink speaker stream alive
      }
    }

    this.decayTimer = window.setInterval(() => {
      this.micLevel = Math.max(0, Math.floor(this.micLevel * 0.7));
      this.speakerLevel = Math.max(0, Math.floor(this.speakerLevel * 0.7));
      this.emitStats(this.ws !== null && this.ws.readyState === WebSocket.OPEN);
    }, 150);

    this.emitStats(true);
  }

  private schedulePlayback(samples: Float32Array): void {
    const ctx = this.audioCtx;
    if (!ctx || samples.length === 0) return;

    const buffer = ctx.createBuffer(1, samples.length, this.sampleRateHz);
    buffer.getChannelData(0).set(samples);

    const src = ctx.createBufferSource();
    src.buffer = buffer;
    src.connect(ctx.destination);

    const now = ctx.currentTime;
    // Keep small jitter cushion (30ms) and avoid drift if delayed
    if (this.nextPlayTime < now || this.nextPlayTime > now + 0.35) {
      this.nextPlayTime = now + 0.03;
    }
    src.start(this.nextPlayTime);
    this.nextPlayTime += buffer.duration;
  }

  private emitStats(connected: boolean, error?: string): void {
    this.onStats({
      connected,
      micLevel: connected ? this.micLevel : 0,
      speakerLevel: connected ? this.speakerLevel : 0,
      txFrames: this.txSeq,
      rxFrames: this.rxFrames,
      error,
    });
  }

  stop(errorMessage?: string): void {
    if (this.decayTimer !== null) {
      window.clearInterval(this.decayTimer);
      this.decayTimer = null;
    }
    if (this.processorNode) {
      this.processorNode.onaudioprocess = null;
      try {
        this.processorNode.disconnect();
      } catch {
        // ignore
      }
      this.processorNode = null;
    }
    if (this.sourceNode) {
      try {
        this.sourceNode.disconnect();
      } catch {
        // ignore
      }
      this.sourceNode = null;
    }
    if (this.muteGainNode) {
      try {
        this.muteGainNode.disconnect();
      } catch {
        // ignore
      }
      this.muteGainNode = null;
    }
    if (this.mediaStream) {
      for (const track of this.mediaStream.getTracks()) {
        track.stop();
      }
      this.mediaStream = null;
    }
    if (this.ws) {
      this.ws.onopen = null;
      this.ws.onmessage = null;
      this.ws.onerror = null;
      this.ws.onclose = null;
      try {
        this.ws.close();
      } catch {
        // ignore
      }
      this.ws = null;
    }
    if (this.audioCtx) {
      try {
        void this.audioCtx.close();
      } catch {
        // ignore
      }
      this.audioCtx = null;
    }
    this.pendingPcm = [];
    this.micLevel = 0;
    this.speakerLevel = 0;
    this.emitStats(false, errorMessage);
  }
}
