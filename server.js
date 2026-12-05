import http from "node:http";
import net from "node:net";
import dgram from "node:dgram";
import { WebSocketServer, WebSocket } from "ws";

const PORT = Number(process.env.PORT || 8080);

// Wisp binary packet types
const PACKET_CONNECT = 0x01;
const PACKET_DATA = 0x02;
const PACKET_CONTINUE = 0x03;
const PACKET_CLOSE = 0x04;

// Stream types
const STREAM_TCP = 0x01;
const STREAM_UDP = 0x02;

// Wisp close reason codes
const CLOSE_VOLUNTARY = 0x02;
const CLOSE_NETWORK_ERROR = 0x03;
const CLOSE_INVALID_INFO = 0x41;
const CLOSE_UNREACHABLE = 0x42;
const CLOSE_TIMEOUT = 0x43;
const CLOSE_REFUSED = 0x44;
const CLOSE_BLOCKED = 0x48;

const INITIAL_WINDOW = 128;
const MAX_STREAMS_PER_WS = 64;
const CONNECT_TIMEOUT_MS = 10000;
const decoder = new TextDecoder();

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
    this.streams = new Map(); // streamId -> { kind, socket, closed }
    this.closed = false;

    this.ws.on("message", (raw, isBinary) => {
      if (!isBinary) return;
      const bytes = Buffer.isBuffer(raw)
        ? new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength)
        : new Uint8Array(raw);

      this.handlePacket(bytes).catch(() => {
        this.destroyAll();
      });
    });

    this.ws.on("close", () => this.destroyAll());
    this.ws.on("error", () => this.destroyAll());

    // Initial flow-control credit on stream 0
    this.sendContinue(0, INITIAL_WINDOW);
  }

  async handlePacket(pkt) {
    if (this.closed || pkt.byteLength < 5) return;

    const view = new DataView(pkt.buffer, pkt.byteOffset, pkt.byteLength);
    const type = view.getUint8(0);
    const streamId = view.getUint32(1, true);
    const payload = pkt.subarray(5);

    if (type === PACKET_CONNECT) {
      await this.handleConnect(streamId, payload);
    } else if (type === PACKET_DATA) {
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

    if (streamType === STREAM_TCP) {
      this.openTcpStream(streamId, hostname, port);
    } else {
      this.openUdpStream(streamId, hostname, port);
    }
  }

  openTcpStream(streamId, hostname, port) {
    const socket = net.connect({ host: hostname, port });
    socket.setTimeout(CONNECT_TIMEOUT_MS);

    const entry = { kind: "tcp", socket, closed: false };
    this.streams.set(streamId, entry);

    socket.once("connect", () => {
      if (entry.closed) return;
      socket.setTimeout(0);
      this.sendContinue(streamId, INITIAL_WINDOW);
    });

    socket.on("data", (chunk) => {
      if (entry.closed) return;
      this.sendData(streamId, new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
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
    const entry = { kind: "udp", socket: udpSocket, port, hostname, closed: false };
    this.streams.set(streamId, entry);

    udpSocket.on("message", (msg) => {
      if (entry.closed) return;
      this.sendData(streamId, new Uint8Array(msg.buffer, msg.byteOffset, msg.byteLength));
    });

    udpSocket.on("error", () => {
      this.closeStream(streamId, CLOSE_NETWORK_ERROR, true);
    });

    this.sendContinue(streamId, INITIAL_WINDOW);
  }

  handleData(streamId, payload) {
    const entry = this.streams.get(streamId);
    if (!entry || entry.closed) return;

    if (entry.kind === "tcp") {
      try {
        entry.socket.write(payload);
        this.sendContinue(streamId, 1);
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

  sendData(streamId, data) {
    if (this.ws.readyState !== WebSocket.OPEN) return;
    const frame = new Uint8Array(5 + data.byteLength);
    const view = new DataView(frame.buffer);
    view.setUint8(0, PACKET_DATA);
    view.setUint32(1, streamId, true);
    frame.set(data, 5);
    this.ws.send(frame, { binary: true });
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

    if (notifyClient) {
      this.sendClose(streamId, reason);
    }

    try {
      entry.socket.destroy();
    } catch {}
  }

  destroyAll() {
    if (this.closed) return;
    this.closed = true;
    for (const streamId of [...this.streams.keys()]) {
      this.closeStream(streamId, CLOSE_VOLUNTARY, false);
    }
    try {
      this.ws.terminate();
    } catch {}
  }
}

const server = http.createServer((req, res) => {
  res.writeHead(200, {
    "Content-Type": "text/plain; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
    "Access-Control-Allow-Headers": "*",
  });
  res.end("Wisp server running");
});

const wss = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 * 1024 });

server.on("upgrade", (req, socket, head) => {
  wss.handleUpgrade(req, socket, head, (ws) => {
    new WispClientSession(ws);
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`Wisp server listening on port ${PORT}`);
});
