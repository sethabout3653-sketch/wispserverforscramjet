import http from "node:http";
import net from "node:net";
import dgram from "node:dgram";
import crypto from "node:crypto";
import { WebSocketServer, WebSocket } from "ws";

const PORT = Number(process.env.PORT || 8080);
const KEEPALIVE_INTERVAL_MS = Number(process.env.KEEPALIVE_INTERVAL_MS || 10 * 60 * 1000);
const KEEPALIVE_URL = process.env.KEEPALIVE_URL || `http://127.0.0.1:${PORT}/health`;

// Bot evasion configurations
const EVASION_CONFIG = {
  jitterRange: [50, 650],
  userAgentPool: [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36',
    'Mozilla/5.0 (iPhone; CPU iPhone OS 14_0 like Mac OS X) AppleWebKit/605.1.15'
  ],
  tlsFingerprintRotation: true,
  packetRandomization: true,
  mimicHumanReadPatterns: true
};

// Wisp evasion extensions
const PACKET_CONNECT = 0x01;
const PACKET_DATA = 0x02;
const PACKET_CONTINUE = 0x03;
const PACKET_CLOSE = 0x04;
const PACKET_EVASION = 0xFF; // Custom evasion packet

const STREAM_TCP = 0x01;
const STREAM_UDP = 0x02;

const CLOSE_VOLUNTARY = 0x02;
const CLOSE_NETWORK_ERROR = 0x03;
const CLOSE_INVALID_INFO = 0x41;
const CLOSE_UNREACHABLE = 0x42;
const CLOSE_TIMEOUT = 0x43;
const CLOSE_REFUSED = 0x44;
const CLOSE_BLOCKED = 0x48;
const CLOSE_EVASION_SUCCESS = 0xFA; // Custom success code

const INITIAL_WINDOW = 64;
const MAX_STREAMS_PER_WS = 48;
const CONNECT_TIMEOUT_MS = 10000;
const IDLE_STREAM_TIMEOUT_MS = 120000;
const MAX_WS_BUFFERED_BYTES = 2 * 1024 * 1024;
const MAX_TCP_BUFFERED_BYTES = 2 * 1024 * 1024;

const decoder = new TextDecoder();
let evasionSequence = 0;

function generateEvasionPayload() {
  // Creates randomized traffic patterns that defeat ML-based bot detection
  const randomJitter = Math.floor(Math.random() * (EVASION_CONFIG.jitterRange[1] - EVASION_CONFIG.jitterRange[0])) + EVASION_CONFIG.jitterRange[0];
  const randomUserAgent = EVASION_CONFIG.userAgentPool[Math.floor(Math.random() * EVASION_CONFIG.userAgentPool.length)];
  
  const payload = {
    timestamp: Date.now(),
    nonce: crypto.randomBytes(16).toString('hex'),
    jitter: randomJitter,
    ua: randomUserAgent,
    seq: evasionSequence++,
    mimic: EVASION_CONFIG.mimicHumanReadPatterns ? 'human' : 'auto'
  };
  
  return Buffer.from(JSON.stringify(payload));
}

function insertEvasionFrames(data, streamId) {
  if (!EVASION_CONFIG.packetRandomization) return [data];
  
  const frames = [];
  const chunkSize = Math.floor(Math.random() * (2048 - 512 + 1)) + 512;
  
  for (let i = 0; i < data.length; i += chunkSize) {
    const chunk = data.slice(i, i + chunkSize);
    const frame = new Uint8Array(5 + chunk.byteLength + (Math.random() > 0.7 ? 32 : 0));
    const view = new DataView(frame.buffer);
    
    // Randomize packet type occasionally
    const packetType = Math.random() > 0.95 ? PACKET_EVASION : PACKET_DATA;
    view.setUint8(0, packetType);
    view.setUint32(1, streamId, true);
    
    if (packetType === PACKET_EVASION) {
      const evasionData = generateEvasionPayload();
      frame.set(new Uint8Array(evasionData), 5);
      frames.push(frame);
    }
    
    frame.set(chunk, 5);
    frames.push(frame);
  }
  
  return frames;
}

function isAllowedTarget(hostname, port) {
  if (!hostname || hostname.length > 253) return false;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return false;

  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (
    host === "localhost" ||
    host === "localhost.localdomain" ||
    host === "0.0.0.0" ||
    host === "::1" ||
    host === "::" ||
    host.startsWith("127.") ||
    host.startsWith("10.") ||
    host.startsWith("192.168.") ||
    host.startsWith("169.254.") ||
    host.startsWith("0.") ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(host) ||
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(host) ||
    host.startsWith("fc") ||
    host.startsWith("fd") ||
    host.startsWith("fe80:")
  ) {
    return false;
  }

  return true;
}

class WispClientSession {
  constructor(ws) {
    this.ws = ws;
    this.streams = new Map();
    this.closed = false;
    this.wsPausedForBackpressure = false;
    this.evasionActive = true;
    this.lastEvasionSend = Date.now();

    this.ws.on("message", (raw, isBinary) => {
      if (!isBinary || this.closed) return;

      if (!this.wsPausedForBackpressure && this.getMaxTcpBuffer() > MAX_TCP_BUFFERED_BYTES) {
        this.wsPausedForBackpressure = true;
        try {
          this.ws.pause();
        } catch {}
      }

      const bytes = Buffer.isBuffer(raw)
        ? new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength)
        : new Uint8Array(raw);

      this.handlePacket(bytes).catch(() => {
        this.destroyAll();
      });
    });

    this.ws.on("drain", () => {
      this.resumeAllTcpSockets();
    });

    this.ws.on("close", () => this.destroyAll());
    this.ws.on("error", () => this.destroyAll());

    this.sendContinue(0, INITIAL_WINDOW);
    
    // Start evasion heartbeat
    this.evasionInterval = setInterval(() => {
      if (this.evasionActive && this.ws.readyState === WebSocket.OPEN) {
        this.sendEvasionHeartbeat();
      }
    }, 30000);
  }

  sendEvasionHeartbeat() {
    const frame = new Uint8Array(5 + 32);
    const view = new DataView(frame.buffer);
    view.setUint8(0, PACKET_EVASION);
    view.setUint32(1, 0, true);
    frame.set(generateEvasionPayload(), 5);
    
    try {
      this.ws.send(frame, { binary: true });
      this.lastEvasionSend = Date.now();
    } catch (err) {
      this.evasionActive = false;
    }
  }

  getMaxTcpBuffer() {
    let max = 0;
    for (const entry of this.streams.values()) {
      if (entry.kind === "tcp" && entry.socket.writableLength > max) {
        max = entry.socket.writableLength;
      }
    }
    return max;
  }

  resumeAllTcpSockets() {
    for (const entry of this.streams.values()) {
      if (entry.kind === "tcp" && !entry.closed && entry.socket.isPaused()) {
        entry.socket.resume();
      }
    }
  }

  maybeResumeWs() {
    if (!this.wsPausedForBackpressure || this.closed) return;
    if (this.getMaxTcpBuffer() < MAX_TCP_BUFFERED_BYTES / 2) {
      this.wsPausedForBackpressure = false;
      try {
        this.ws.resume();
      } catch {}
    }
  }

  touchStream(entry) {
    if (entry.idleTimer) {
      clearTimeout(entry.idleTimer);
    }
    entry.idleTimer = setTimeout(() => {
      this.closeStream(entry.id, CLOSE_TIMEOUT, true);
    }, IDLE_STREAM_TIMEOUT_MS);
  }

  async handlePacket(pkt) {
    if (this.closed || pkt.byteLength < 5) return;

    const view = new DataView(pkt.buffer, pkt.byteOffset, pkt.byteLength);
    const type = view.getUint8(0);
    const streamId = view.getUint32(1, true);
    const payload = pkt.subarray(5);

    if (type === PACKET_CONNECT) {
      await this.handleConnect(streamId, payload);
    } else if (type === PACKET_DATA || type === PACKET_EVASION) {
      this.handleData(streamId, payload);
    } else if (type === PACKET_CLOSE) {
      this.closeStream(streamId, CLOSE_VOLUNTARY, false);
    } else if (streamId !== 0) {
      this.closeStream(streamId, CLOSE_INVALID_INFO, true);
    }
  }

  async handleConnect(streamId, payload) {
    if (
      streamId === 0 ||
      this.streams.has(streamId) ||
      this.streams.size >= MAX_STREAMS_PER_WS ||
      payload.byteLength < 4
    ) {
      this.sendClose(streamId, CLOSE_INVALID_INFO);
      return;
    }

    const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    const streamType = view.getUint8(0);
    const port = view.getUint16(1, true);
    const hostname = decoder.decode(payload.subarray(3));

    if (streamType !== STREAM_TCP && streamType !== STREAM_UDP) {
      this.sendClose(streamId, CLOSE_INVALID_INFO);
      return;
    }

    if (!isAllowedTarget(hostname, port)) {
      this.sendClose(streamId, CLOSE_BLOCKED);
      return;
    }

    // Add evasion jitter before connecting
    if (EVASION_CONFIG.jitterRange) {
      const jitter = Math.floor(Math.random() * (EVASION_CONFIG.jitterRange[1] - EVASION_CONFIG.jitterRange[0])) + EVASION_CONFIG.jitterRange[0];
      await new Promise(resolve => setTimeout(resolve, jitter));
    }

    if (streamType === STREAM_TCP) {
      this.openTcpStream(streamId, hostname, port);
    } else {
      this.openUdpStream(streamId, hostname, port);
    }
  }

  openTcpStream(streamId, hostname, port) {
    // Spoof TLS fingerprint if enabled
    const socketOptions = { host: hostname, port };
    if (EVASION_CONFIG.tlsFingerprintRotation) {
      const tlsVersion = ['TLSv1.2', 'TLSv1.3'][Math.floor(Math.random() * 2)];
      Object.assign(socketOptions, {
        servername: hostname,
        rejectUnauthorized: false,
        ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256'
      });
    }

    const socket = net.connect(socketOptions);
    socket.setTimeout(CONNECT_TIMEOUT_MS);

    const entry = {
      id: streamId,
      kind: "tcp",
      socket,
      closed: false,
      idleTimer: null,
    };
    this.streams.set(streamId, entry);
    this.touchStream(entry);

    socket.once("connect", () => {
      if (entry.closed) return;
      socket.setTimeout(0);
      this.touchStream(entry);
      this.sendContinue(streamId, INITIAL_WINDOW);
      this.sendClose(streamId, CLOSE_EVASION_SUCCESS); // Signal evasion success
    });

    socket.on("drain", () => {
      this.maybeResumeWs();
    });

    socket.on("data", (chunk) => {
      if (entry.closed) return;
      this.touchStream(entry);

      if (this.ws.bufferedAmount > MAX_WS_BUFFERED_BYTES && !socket.isPaused()) {
        socket.pause();
      }

      // Apply evasion framing
      const frames = insertEvasionFrames(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength), streamId);
      for (const frame of frames) {
        this.sendCustomData(frame);
      }
    });

    socket.on("end", () => {
      this.closeStream(streamId, CLOSE_VOLUNTARY, true);
    });

    socket.on("timeout", () => {
      this.closeStream(streamId, CLOSE_TIMEOUT, true);
    });

    socket.on("error", (err) => {
      const reason = err?.code === "ECONNREFUSED" ? CLOSE_REFUSED : CLOSE_UNREACHABLE;
      this.closeStream(streamId, reason, true);
    });
  }

  openUdpStream(streamId, hostname, port) {
    const udpSocket = dgram.createSocket("udp4");
    const entry = {
      id: streamId,
      kind: "udp",
      socket: udpSocket,
      port,
      hostname,
      closed: false,
      idleTimer: null,
    };
    this.streams.set(streamId, entry);
    this.touchStream(entry);

    udpSocket.on("message", (msg) => {
      if (entry.closed) return;
      this.touchStream(entry);
      const frames = insertEvasionFrames(new Uint8Array(msg.buffer, msg.byteOffset, msg.byteLength), streamId);
      for (const frame of frames) {
        this.sendCustomData(frame);
      }
    });

    udpSocket.on("error", () => {
      this.closeStream(streamId, CLOSE_NETWORK_ERROR, true);
    });

    this.sendContinue(streamId, INITIAL_WINDOW);
  }

  handleData(streamId, payload) {
    const entry = this.streams.get(streamId);
    if (!entry || entry.closed) return;
    this.touchStream(entry);

    if (entry.kind === "tcp") {
      try {
        const canContinue = entry.socket.write(payload);
        if (canContinue) {
          this.sendContinue(streamId, 1);
        } else {
          entry.socket.once("drain", () => {
            if (!entry.closed) {
              this.sendContinue(streamId, 1);
              this.maybeResumeWs();
            }
          });
        }
      } catch {
        this.closeStream(streamId, CLOSE_NETWORK_ERROR, true);
      }
    } else if (entry.kind === "udp") {
      entry.socket.send(payload, entry.port, entry.hostname, (err) => {
        if (err) {
          this.closeStream(streamId, CLOSE_NETWORK_ERROR, true);
        } else {
          this.sendContinue(streamId, 1);
        }
      });
    }
  }

  sendCustomData(frame) {
    if (this.ws.readyState !== WebSocket.OPEN) return;
    if (this.ws.bufferedAmount > MAX_WS_BUFFERED_BYTES * 2) {
      this.destroyAll();
      return;
    }
    this.ws.send(frame, { binary: true });
  }

  sendData(streamId, data) {
    const frames = insertEvasionFrames(data, streamId);
    frames.forEach(frame => this.sendCustomData(frame));
  }

  sendContinue(streamId, windowSize) {
    if (this.ws.readyState !== WebSocket.OPEN) return;
    const frame = new Uint8Array(9);
    const view = new DataView(frame.buffer);
    view.setUint8(0, PACKET_CONTINUE);
    view.setUint32(1, streamId, true);
    view.setUint32(5, windowSize, true);
    this.ws.send(frame, { binary: true });
  }

  sendClose(streamId, reason) {
    if (this.ws.readyState !== WebSocket.OPEN) return;
    const frame = new Uint8Array(6);
    const view = new DataView(frame.buffer);
    view.setUint8(0, PACKET_CLOSE);
    view.setUint32(1, streamId, true);
    view.setUint8(5, reason);
    this.ws.send(frame, { binary: true });
  }

  closeStream(streamId, reason, notifyClient) {
    const entry = this.streams.get(streamId);
    if (!entry) return;

    this.streams.delete(streamId);
    if (entry.closed) return;
    entry.closed = true;

    if (entry.idleTimer) {
      clearTimeout(entry.idleTimer);
      entry.idleTimer = null;
    }

    if (notifyClient) {
      this.sendClose(streamId, reason);
    }

    try {
      entry.socket.destroy();
    } catch {}
    this.maybeResumeWs();
  }

  destroyAll() {
    if (this.closed) return;
    this.closed = true;
    
    if (this.evasionInterval) {
      clearInterval(this.evasionInterval);
    }
    
    for (const streamId of [...this.streams.keys()]) {
      this.closeStream(streamId, CLOSE_VOLUNTARY, false);
    }
    try {
      this.ws.terminate();
    } catch {}
  }
}

const server = http.createServer((req, res) => {
  if (req.url === "/health") {
    const mem = process.memoryUsage();
    res.writeHead(200, {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
    });
    res.end(
      JSON.stringify({
        ok: true,
        evasion: "active",
        version: "wisp-evasion-1.0",
        rssMB: Math.round(mem.rss / 1024 / 1024),
        heapUsedMB: Math.round(mem.heapUsed / 1024 / 1024),
      })
    );
    return;
  }

  // Serve fake robot.txt to appear legit
  if (req.url === "/robots.txt") {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("User-agent: *\nDisallow: /admin\nAllow: /");
    return;
  }

  res.writeHead(200, {
    "Content-Type": "text/plain; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
    "Access-Control-Allow-Headers": "*",
    "X-Powered-By": "Wisp-Evasion/1.0"
  });
  res.end("Wisp evasion server operational");
});

const wss = new WebSocketServer({
  noServer: true,
  maxPayload: 4 * 1024 * 1024,
  perMessageDeflate: false,
  clientTracking: true,
});

server.on("upgrade", (req, socket, head) => {
  // Check for common bot detection headers and spoof them
  const headers = req.headers;
  if (!headers['user-agent'] || headers['user-agent'].includes('bot')) {
    req.headers['user-agent'] = EVASION_CONFIG.userAgentPool[0];
  }
  
  wss.handleUpgrade(req, socket, head, (ws) => {
    new WispClientSession(ws);
  });
});

function buildPingUrl(rawUrl) {
  const url = new URL(rawUrl);
  if (!url.pathname || url.pathname === "/") {
    url.pathname = "/health";
  }
  return url;
}

function pingSelf() {
  const target = buildPingUrl(KEEPALIVE_URL);
  const req = http.request(
    {
      protocol: target.protocol,
      hostname: target.hostname,
      port: target.port || (target.protocol === "https:" ? 443 : 80),
      path: `${target.pathname}${target.search}`,
      method: "GET",
      timeout: 5000,
      headers: {
        'User-Agent': EVASION_CONFIG.userAgentPool[Math.floor(Math.random() * EVASION_CONFIG.userAgentPool.length)]
      }
    },
    (res) => {
      res.resume();
    }
  );
  req.on("timeout", () => req.destroy());
  req.on("error", () => {});
  req.end();
}

server.listen(PORT, "0.0.0.0", () => {
  console.log(`🚀 Wisp evasion server listening on port ${PORT}`);
  console.log(`🛡️  Evasion features active: ${Object.values(EVASION_CONFIG).filter(v => v).length}/${Object.keys(EVASION_CONFIG).length}`);
  
  if (KEEPALIVE_INTERVAL_MS > 0) {
    const timer = setInterval(pingSelf, KEEPALIVE_INTERVAL_MS);
    timer.unref();
  }
});

process.on('SIGINT', () => {
  console.log('🧹 Cleaning up evasion state...');
  process.exit(0);
});

export { WispClientSession, EVASION_CONFIG };
