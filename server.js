'use strict';

const http = require('node:http');
const net = require('node:net');
const dgram = require('node:dgram');
const dns = require('node:dns');
const crypto = require('node:crypto');

const PORT = (() => {
  const n = Number.parseInt(process.env.PORT || '8080', 10);
  return Number.isInteger(n) && n > 0 && n <= 65535 ? n : 8080;
})();

function parseUuid(value) {
  const hex = String(value || '').trim().toLowerCase().replace(/-/g, '');
  if (!/^[0-9a-f]{32}$/.test(hex)) return null;
  return Buffer.from(hex, 'hex');
}

const UUID_BYTES = parseUuid(process.env.UUID);
let WS_PATH = String(process.env.WS_PATH || '').trim();
if (WS_PATH && !WS_PATH.startsWith('/')) WS_PATH = '/' + WS_PATH;
WS_PATH = WS_PATH.split('?')[0];
const VLESS_ENABLED = Boolean(
  UUID_BYTES && WS_PATH && WS_PATH !== '/' && WS_PATH !== '/exit' && WS_PATH !== '/healthz'
);

const EXIT_SOURCES = [
  'https://api.ipify.org?format=json',
  'https://api64.ipify.org?format=json',
  'https://ifconfig.me/ip',
  'https://icanhazip.com/',
  'https://checkip.amazonaws.com/',
  'https://ipinfo.io/ip',
];

async function fetchExitSource(url) {
  try {
    const res = await fetch(url, {
      headers: { 'User-Agent': 'runway-exit-check/2.0' },
      signal: AbortSignal.timeout(6000),
      redirect: 'follow',
    });
    const body = (await res.text()).trim();
    try {
      const parsed = JSON.parse(body);
      return parsed.ip || body;
    } catch {
      return body ? body.split(/\s+/)[0] : '';
    }
  } catch (err) {
    return 'error: ' + err.name + ': ' + err.message;
  }
}

function isBlockedIpv4(host) {
  const p = host.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = p;
  return (
    a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19))
  );
}

function isBlockedHost(rawHost) {
  let host = String(rawHost || '').trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (!host) return true;
  // Block mainland-China domains, including the Chinese IDN TLDs.
  if (
    host === 'cn' || host.endsWith('.cn') ||
    host.endsWith('.xn--fiqs8s') || host.endsWith('.xn--fiqz9s')
  ) return true;
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) return true;
  const ipVersion = net.isIP(host);
  if (ipVersion === 4) return isBlockedIpv4(host);
  if (ipVersion === 6) {
    if (host.startsWith('::ffff:') && net.isIP(host.slice(7)) === 4) {
      return isBlockedIpv4(host.slice(7));
    }
    return (
      host === '::' || host === '::1' ||
      /^fe[89ab]/.test(host) || /^f[cd]/.test(host) || host.startsWith('ff')
    );
  }
  return false;
}

function parseVlessHeader(buf) {
  if (buf.length < 18) return null;
  if (buf[0] !== 0) throw new Error('bad vless version');
  if (!crypto.timingSafeEqual(buf.subarray(1, 17), UUID_BYTES)) {
    throw new Error('bad uuid');
  }
  const addonsLength = buf[17];
  let offset = 18 + addonsLength;
  if (buf.length < offset + 4) return null;
  const command = buf[offset];
  const port = buf.readUInt16BE(offset + 1);
  const addressType = buf[offset + 3];
  offset += 4;
  let host;
  if (addressType === 1) {
    if (buf.length < offset + 4) return null;
    host = Array.from(buf.subarray(offset, offset + 4)).join('.');
    offset += 4;
  } else if (addressType === 2) {
    if (buf.length < offset + 1) return null;
    const length = buf[offset];
    if (buf.length < offset + 1 + length) return null;
    host = buf.subarray(offset + 1, offset + 1 + length).toString('utf8');
    offset += 1 + length;
  } else if (addressType === 3) {
    if (buf.length < offset + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(offset + i).toString(16));
    host = parts.join(':');
    offset += 16;
  } else {
    throw new Error('bad address type');
  }
  if (!port || !host) throw new Error('bad destination');
  return { command, port, host, headerLength: offset };
}

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_WS_MESSAGE = 16 * 1024 * 1024;

function handleUpgrade(req, socket, head) {
  let pathname = '';
  try {
    pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
  } catch {
    pathname = '';
  }
  const key = req.headers['sec-websocket-key'];
  const valid =
    VLESS_ENABLED && pathname === WS_PATH && key &&
    String(req.headers.upgrade || '').toLowerCase() === 'websocket' &&
    String(req.headers['sec-websocket-version'] || '') === '13';
  if (!valid) {
    socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    socket.destroy();
    return;
  }
  const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + accept + '\r\n\r\n'
  );
  socket.setNoDelay(true);

  let closed = false;
  let state = 'header'; // header | connecting | tcp | udp-resolving | udp
  let wsBuffer = Buffer.alloc(0);
  let fragmentOpcode = -1;
  let fragments = [];
  let fragmentLength = 0;
  let vlessBuffer = Buffer.alloc(0);
  let pending = [];
  let udpBuffer = Buffer.alloc(0);
  let tcpSocket = null;
  let udpSocket = null;
  let responseHeaderSent = false;

  function cleanupRemote() {
    if (tcpSocket) { tcpSocket.destroy(); tcpSocket = null; }
    if (udpSocket) { try { udpSocket.close(); } catch {} udpSocket = null; }
  }

  function sendFrame(opcode, payload) {
    if (closed || socket.destroyed || !socket.writable) return false;
    const length = payload.length;
    let header;
    if (length < 126) {
      header = Buffer.from([0x80 | opcode, length]);
    } else if (length <= 0xffff) {
      header = Buffer.alloc(4);
      header[0] = 0x80 | opcode;
      header[1] = 126;
      header.writeUInt16BE(length, 2);
    } else {
      header = Buffer.alloc(10);
      header[0] = 0x80 | opcode;
      header[1] = 127;
      header.writeBigUInt64BE(BigInt(length), 2);
    }
    return socket.write(Buffer.concat([header, payload]));
  }

  function sendBinary(data) {
    let ok = true;
    for (let i = 0; i < data.length; i += 65536) {
      ok = sendFrame(2, data.subarray(i, i + 65536));
    }
    if (data.length === 0) ok = sendFrame(2, data);
    return ok;
  }

  function closeWs(code = 1000) {
    if (closed) return;
    closed = true;
    cleanupRemote();
    if (!socket.destroyed && socket.writable) {
      const payload = Buffer.alloc(2);
      payload.writeUInt16BE(code, 0);
      // Bypass sendFrame's closed check by writing the close frame directly.
      socket.write(Buffer.concat([Buffer.from([0x88, 2]), payload]));
      socket.end();
      setTimeout(() => socket.destroy(), 1000).unref();
    } else {
      socket.destroy();
    }
  }

  function processUdpBuffer() {
    if (state !== 'udp' || !udpSocket) return;
    while (udpBuffer.length >= 2) {
      const length = udpBuffer.readUInt16BE(0);
      if (udpBuffer.length < 2 + length) break;
      const packet = udpBuffer.subarray(2, 2 + length);
      udpBuffer = udpBuffer.subarray(2 + length);
      udpSocket.send(packet, (err) => {
        if (err) console.warn('udp send error:', err.code || err.message);
      });
    }
  }

  function startTcp(host, port, firstPayload) {
    state = 'connecting';
    if (firstPayload.length) pending.push(firstPayload);
    tcpSocket = net.connect({ host, port });
    tcpSocket.setNoDelay(true);
    tcpSocket.setTimeout(15000);
    tcpSocket.once('timeout', () => {
      console.warn('tcp connect/idle timeout');
      closeWs(1011);
    });
    tcpSocket.once('connect', () => {
      tcpSocket.setTimeout(0);
      state = 'tcp';
      responseHeaderSent = true;
      sendBinary(Buffer.from([0, 0]));
      for (const chunk of pending) tcpSocket.write(chunk);
      pending = [];
    });
    tcpSocket.on('data', (chunk) => {
      if (!sendBinary(chunk) && tcpSocket) {
        tcpSocket.pause();
        socket.once('drain', () => { if (tcpSocket) tcpSocket.resume(); });
      }
    });
    tcpSocket.on('error', (err) => {
      console.warn('tcp error:', err.code || err.message);
      closeWs(1011);
    });
    tcpSocket.on('end', () => closeWs(1000));
    tcpSocket.on('close', () => { if (state === 'tcp' || state === 'connecting') closeWs(1000); });
  }

  function startUdp(host, port, firstPayload) {
    state = 'udp-resolving';
    udpBuffer = Buffer.concat([udpBuffer, firstPayload]);
    dns.lookup(host, (err, address, family) => {
      if (closed) return;
      if (err) {
        console.warn('udp dns error:', err.code || err.message);
        closeWs(1011);
        return;
      }
      udpSocket = dgram.createSocket(family === 6 ? 'udp6' : 'udp4');
      udpSocket.on('error', (e) => {
        console.warn('udp error:', e.code || e.message);
        closeWs(1011);
      });
      udpSocket.on('message', (msg) => {
        const packet = Buffer.alloc(2 + msg.length);
        packet.writeUInt16BE(msg.length, 0);
        msg.copy(packet, 2);
        if (!responseHeaderSent) {
          responseHeaderSent = true;
          sendBinary(Buffer.concat([Buffer.from([0, 0]), packet]));
        } else {
          sendBinary(packet);
        }
      });
      udpSocket.connect(port, address, () => {
        state = 'udp';
        processUdpBuffer();
      });
    });
  }

  function feedVless(data) {
    if (closed || !data.length) return;
    if (state === 'tcp' && tcpSocket) {
      if (!tcpSocket.write(data)) {
        socket.pause();
        tcpSocket.once('drain', () => socket.resume());
      }
      return;
    }
    if (state === 'connecting') { pending.push(data); return; }
    if (state === 'udp' || state === 'udp-resolving') {
      udpBuffer = Buffer.concat([udpBuffer, data]);
      processUdpBuffer();
      return;
    }
    vlessBuffer = Buffer.concat([vlessBuffer, data]);
    if (vlessBuffer.length > 8192) throw new Error('vless header too large');
    const header = parseVlessHeader(vlessBuffer);
    if (!header) return;
    const firstPayload = vlessBuffer.subarray(header.headerLength);
    vlessBuffer = Buffer.alloc(0);
    if (isBlockedHost(header.host)) {
      console.warn('blocked destination');
      closeWs(1008);
      return;
    }
    if (header.command === 1) startTcp(header.host, header.port, firstPayload);
    else if (header.command === 2) startUdp(header.host, header.port, firstPayload);
    else throw new Error('unsupported vless command');
  }

  function feedWs(data) {
    wsBuffer = Buffer.concat([wsBuffer, data]);
    while (true) {
      if (wsBuffer.length < 2) return;
      const b0 = wsBuffer[0];
      const b1 = wsBuffer[1];
      const fin = (b0 & 0x80) !== 0;
      const rsv = b0 & 0x70;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let length = b1 & 0x7f;
      let offset = 2;
      if (length === 126) {
        if (wsBuffer.length < offset + 2) return;
        length = wsBuffer.readUInt16BE(offset);
        offset += 2;
      } else if (length === 127) {
        if (wsBuffer.length < offset + 8) return;
        const bigLength = wsBuffer.readBigUInt64BE(offset);
        if (bigLength > BigInt(MAX_WS_MESSAGE)) { closeWs(1009); return; }
        length = Number(bigLength);
        offset += 8;
      }
      if (rsv || !masked || length > MAX_WS_MESSAGE) { closeWs(1002); return; }
      if (wsBuffer.length < offset + 4 + length) return;
      const mask = wsBuffer.subarray(offset, offset + 4);
      offset += 4;
      const payload = Buffer.from(wsBuffer.subarray(offset, offset + length));
      for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
      wsBuffer = wsBuffer.subarray(offset + length);

      if (opcode === 8) { closeWs(1000); return; }
      if (opcode === 9) { sendFrame(10, payload); continue; }
      if (opcode === 10) continue;
      if (opcode === 1 || opcode === 2) {
        if (fragmentOpcode !== -1) { closeWs(1002); return; }
        if (fin) {
          feedVless(payload);
        } else {
          fragmentOpcode = opcode;
          fragments = [payload];
          fragmentLength = payload.length;
        }
      } else if (opcode === 0) {
        if (fragmentOpcode === -1) { closeWs(1002); return; }
        fragments.push(payload);
        fragmentLength += payload.length;
        if (fragmentLength > MAX_WS_MESSAGE) { closeWs(1009); return; }
        if (fin) {
          const message = Buffer.concat(fragments);
          fragmentOpcode = -1;
          fragments = [];
          fragmentLength = 0;
          feedVless(message);
        }
      } else {
        closeWs(1002);
        return;
      }
      if (closed) return;
    }
  }

  socket.on('data', (chunk) => {
    try { feedWs(chunk); } catch (err) {
      console.warn('vless error:', err.message);
      closeWs(1008);
    }
  });
  socket.on('error', () => { closed = true; cleanupRemote(); });
  socket.on('end', () => { closed = true; cleanupRemote(); socket.end(); });
  socket.on('close', () => { closed = true; cleanupRemote(); });

  // VLESS WebSocket early data (?ed=...) arrives base64url-encoded in
  // Sec-WebSocket-Protocol. Only accept it when it clearly starts with
  // this server's VLESS version + UUID prefix.
  const protocolHeader = String(req.headers['sec-websocket-protocol'] || '').split(',')[0].trim();
  if (/^[A-Za-z0-9_-]+={0,2}$/.test(protocolHeader) && protocolHeader.length >= 8) {
    try {
      const early = Buffer.from(protocolHeader, 'base64url');
      let matches = early.length >= 2 && early[0] === 0;
      for (let i = 1; matches && i < Math.min(early.length, 17); i++) {
        if (early[i] !== UUID_BYTES[i - 1]) matches = false;
      }
      if (matches) feedVless(early);
    } catch (err) {
      console.warn('early data error:', err.message);
      closeWs(1008);
      return;
    }
  }
  if (head && head.length) {
    try { feedWs(head); } catch (err) {
      console.warn('vless error:', err.message);
      closeWs(1008);
    }
  }
}

const server = http.createServer(async (req, res) => {
  let pathname = '/';
  try { pathname = new URL(req.url, 'http://localhost').pathname; } catch {}
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('method not allowed\n');
    return;
  }
  if (pathname === '/' || pathname === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(req.method === 'HEAD' ? undefined : 'ok\n');
    return;
  }
  if (pathname === '/exit') {
    if (req.method === 'HEAD') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end();
      return;
    }
    const values = await Promise.all(EXIT_SOURCES.map(fetchExitSource));
    const results = {};
    EXIT_SOURCES.forEach((source, i) => { results[source] = values[i]; });
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ time_utc: new Date().toISOString(), sources: results }, null, 2) + '\n');
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('not found\n');
});

server.on('upgrade', handleUpgrade);
server.on('clientError', (err, socket) => {
  if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
  else socket.destroy();
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('listening on port ' + PORT + '; vless-ws ' + (VLESS_ENABLED ? 'enabled' : 'disabled (set UUID and WS_PATH)'));
});

for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, () => server.close(() => process.exit(0)));
}
