import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server, type Socket } from "node:net";
import { WebSocketPool, encodeWsFrame, wsAcceptKey } from "../src/websocket.ts";

// Regression test for the CI failure on the WR-105 keep-alive test
// (read ECONNRESET, three occurrences: WR-561 / WR-584 local full runs,
// WR-589 CI run 48742824200): a downstream that resets a pooled
// connection while it sits idle must be reaped, never thrown.
//
// Root cause: roundTrip's cleanup removes the socket's `error`
// listener on check-in, and pumpIdle attached only a `data` handler —
// an idle pooled socket carried no `error` listener at all, so any
// reset while idle became an uncaught exception. pumpIdle now owns an
// idle `error` handler that reaps the connection (same fail-safe as
// unsolicited data on an idle connection).
//
// The stub below proves the client is idle before resetting: the pool
// only pings connections it has checked back in, so the first ping
// frame is the signal — the peer answers it with an RST
// (`resetAndDestroy`), which lands while the connection is idle.

interface StubServer {
  url: (path?: string) => string;
  close: () => Promise<void>;
}

async function startResettingStub(): Promise<StubServer> {
  const server: Server = createServer();
  server.on("connection", (socket: Socket) => {
    // A fake downstream tolerates its own socket errors; an RST it
    // sends must never surface as test noise on this side either.
    socket.on("error", () => {});
    let head = Buffer.alloc(0);
    let handshook = false;
    let buf = Buffer.alloc(0);
    const drain = (): void => {
      for (;;) {
        if (buf.length < 2) return;
        const opcode = buf[0] & 0x0f;
        const len = buf[1] & 0x7f;
        let hlen = 2;
        let plen = len;
        if (len === 126) {
          if (buf.length < 4) return;
          plen = buf.readUInt16BE(2);
          hlen = 4;
        }
        const mlen = buf[1] & 0x80 ? 4 : 0;
        if (buf.length < hlen + mlen + plen) return;
        let payload = buf.subarray(hlen + mlen, hlen + mlen + plen);
        if (mlen === 4) {
          const mask = buf.subarray(hlen, hlen + 4);
          const out = Buffer.alloc(plen);
          for (let i = 0; i < plen; i++) out[i] = payload[i] ^ mask[i % 4];
          payload = out;
        }
        buf = buf.subarray(hlen + mlen + plen);
        if (opcode === 0x1) socket.write(encodeWsFrame(0x1, payload, false));
        else if (opcode === 0x9) socket.resetAndDestroy();
        else if (opcode === 0x8) socket.end();
      }
    };
    socket.on("data", (chunk: Buffer) => {
      if (!handshook) {
        head = Buffer.concat([head, chunk]);
        const end = head.indexOf("\r\n\r\n");
        if (end < 0) return;
        const key = head
          .subarray(0, end)
          .toString("latin1")
          .split("\r\n")
          .find((l) => l.toLowerCase().startsWith("sec-websocket-key:"))
          ?.split(":")[1]
          .trim();
        socket.write(
          "HTTP/1.1 101 Switching Protocols\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            `Sec-WebSocket-Accept: ${wsAcceptKey(key ?? "")}\r\n\r\n`
        );
        handshook = true;
        buf = head.subarray(end + 4);
        drain();
        return;
      }
      buf = Buffer.concat([buf, chunk]);
      drain();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  if (addr === null || typeof addr === "string") throw new Error("no address");
  return {
    url: (path = "/hook") => `ws://127.0.0.1:${addr.port}${path}`,
    close: () => new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve()))),
  };
}

const pools: WebSocketPool[] = [];
const servers: StubServer[] = [];
afterEach(async () => {
  for (const p of pools.splice(0)) p.destroy();
  for (const s of servers.splice(0)) await s.close();
});

test("a downstream reset on an idle pooled connection is reaped, not thrown (WR-105)", async () => {
  const srv = servers[servers.push(await startResettingStub()) - 1];
  const pool = pools[pools.push(new WebSocketPool({ pingIntervalMs: 30 })) - 1];
  const urlA = srv.url("/a");
  const urlB = srv.url("/b");
  const r1 = await pool.deliver(new URL(urlA), Buffer.from("one"), {}, undefined, urlA);
  const r2 = await pool.deliver(new URL(urlB), Buffer.from("two"), {}, undefined, urlB);
  assert.equal(r1.statusCode, 200);
  assert.equal(r2.statusCode, 200);
  // One pooled connection, idle; the next probe ping is answered RST.
  await new Promise((r) => setTimeout(r, 500));
  // Reaching here without an uncaught ECONNRESET is the core
  // assertion; the pool must also have reaped the dead connection.
  const row = pool.getOriginStats()[0];
  assert.equal(row.activeConnections, 0);
  assert.equal(row.created, 1);
  // The next delivery opens a fresh connection and succeeds.
  const r3 = await pool.deliver(new URL(urlA), Buffer.from("three"), {}, undefined, urlA);
  assert.equal(r3.statusCode, 200);
  assert.equal(pool.getOriginStats()[0].created, 2);
});
