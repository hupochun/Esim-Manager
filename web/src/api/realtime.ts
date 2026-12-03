import type { RealtimeEvent } from '../types/domain';
import { buildSseUrl, buildWsUrl } from './client';

export type RealtimeStatus = 'connected-ws' | 'connected-sse' | 'connecting' | 'disconnected';
export type EventListenerFn = (event: RealtimeEvent) => void;
export type StatusListenerFn = (status: RealtimeStatus) => void;

const KNOWN_TOPICS = [
  'euicc.download.progress',
  'euicc.profiles.changed',
  'euicc.notifications.changed',
  'sms.received',
  'sms.status',
  'call.state',
  'call.incoming',
  'call.history.changed',
  'system.status',
];

export class RealtimeManager {
  private ws: WebSocket | null = null;
  private sse: EventSource | null = null;
  private reconnectTimer: number | null = null;
  private active = false;
  private wsFailCount = 0;
  private status: RealtimeStatus = 'disconnected';

  private eventListeners = new Set<EventListenerFn>();
  private statusListeners = new Set<StatusListenerFn>();

  start(): void {
    if (this.active) return;
    this.active = true;
    this.wsFailCount = 0;
    this.connectWebSocket();
  }

  stop(): void {
    this.active = false;
    if (this.reconnectTimer !== null) {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.closeTransports();
    this.setStatus('disconnected');
  }

  getStatus(): RealtimeStatus {
    return this.status;
  }

  onEvent(fn: EventListenerFn): () => void {
    this.eventListeners.add(fn);
    return () => {
      this.eventListeners.delete(fn);
    };
  }

  onStatus(fn: StatusListenerFn): () => void {
    this.statusListeners.add(fn);
    fn(this.status);
    return () => {
      this.statusListeners.delete(fn);
    };
  }

  private setStatus(next: RealtimeStatus): void {
    if (this.status === next) return;
    this.status = next;
    for (const fn of this.statusListeners) {
      fn(next);
    }
  }

  private emitEvent(raw: unknown, fallbackTopic?: string): void {
    if (!raw || typeof raw !== 'object') return;
    const obj = raw as Record<string, unknown>;
    const topic = String(obj.topic ?? fallbackTopic ?? '');
    if (!topic) return;

    const evt: RealtimeEvent = {
      id: String(obj.id ?? `evt-${Date.now()}`),
      topic,
      timestamp: String(obj.timestamp ?? new Date().toISOString()),
      data: obj.data !== undefined ? obj.data : obj,
    };

    for (const fn of this.eventListeners) {
      try {
        fn(evt);
      } catch {
        // isolate listener error
      }
    }
  }

  private closeTransports(): void {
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
    if (this.sse) {
      this.sse.onopen = null;
      this.sse.onmessage = null;
      this.sse.onerror = null;
      try {
        this.sse.close();
      } catch {
        // ignore
      }
      this.sse = null;
    }
  }

  private scheduleReconnect(): void {
    if (!this.active || this.reconnectTimer !== null) return;
    const delay = Math.min(1000 * Math.pow(1.8, Math.min(this.wsFailCount, 5)), 12000);
    this.setStatus('connecting');
    this.reconnectTimer = window.setTimeout(() => {
      this.reconnectTimer = null;
      if (!this.active) return;
      if (this.wsFailCount >= 2 && typeof EventSource !== 'undefined') {
        this.connectSseFallback();
      } else {
        this.connectWebSocket();
      }
    }, delay);
  }

  private connectWebSocket(): void {
    this.closeTransports();
    this.setStatus('connecting');

    let sock: WebSocket;
    try {
      sock = new WebSocket(buildWsUrl('/api/v1/ws'));
    } catch {
      this.wsFailCount += 1;
      this.scheduleReconnect();
      return;
    }

    this.ws = sock;

    sock.onopen = () => {
      if (!this.active || this.ws !== sock) return;
      this.wsFailCount = 0;
      this.setStatus('connected-ws');
    };

    sock.onmessage = (msg) => {
      if (typeof msg.data !== 'string') return;
      try {
        const parsed = JSON.parse(msg.data);
        this.emitEvent(parsed);
      } catch {
        // ignore malformed frame
      }
    };

    sock.onerror = () => {
      // handled in onclose
    };

    sock.onclose = (ev) => {
      if (!this.active || this.ws !== sock) return;
      this.ws = null;
      if (ev.code === 1008) {
        // Session revoked or rotated by server
        this.setStatus('disconnected');
        return;
      }
      this.wsFailCount += 1;
      this.scheduleReconnect();
    };
  }

  private connectSseFallback(): void {
    this.closeTransports();
    this.setStatus('connecting');

    let es: EventSource;
    try {
      es = new EventSource(buildSseUrl('/api/v1/events'), { withCredentials: true });
    } catch {
      this.wsFailCount = 0;
      this.scheduleReconnect();
      return;
    }

    this.sse = es;

    es.onopen = () => {
      if (!this.active || this.sse !== es) return;
      this.setStatus('connected-sse');
    };

    es.onmessage = (ev) => {
      try {
        this.emitEvent(JSON.parse(ev.data));
      } catch {
        // ignore
      }
    };

    for (const topic of KNOWN_TOPICS) {
      es.addEventListener(topic, (ev) => {
        const me = ev as MessageEvent<string>;
        try {
          this.emitEvent(JSON.parse(me.data), topic);
        } catch {
          // ignore
        }
      });
    }

    es.onerror = () => {
      if (!this.active || this.sse !== es) return;
      es.close();
      this.sse = null;
      // Next retry switches back to probing WebSocket first
      this.wsFailCount = 0;
      this.scheduleReconnect();
    };
  }
}

export const realtime = new RealtimeManager();
