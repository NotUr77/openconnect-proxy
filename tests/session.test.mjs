import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, utimes } from "node:fs/promises";
import { createServer } from "node:net";
import { join } from "node:path";
import test from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { watchSession } from "../src/vpn-helper.ts";

test("both views refresh when the socket appears, becomes ready, disappears and returns", async (t) => {
  const support = await mkdtemp("/tmp/openconnect-sync-");
  const directory = join(support, "session");
  const path = join(directory, "control");
  const server = createServer();
  const events = [0, 0];
  const subscriptions = events.map((_, i) => watchSession(support, () => events[i]++));
  t.after(async () => {
    subscriptions.forEach((unsubscribe) => unsubscribe());
    if (server.listening) server.close();
    await rm(support, { recursive: true, force: true });
  });
  async function verify(name, change) {
    const baseline = [...events];
    const start = performance.now();
    await change();
    while (events.some((count, i) => count === baseline[i]) && performance.now() - start < 1500) {
      await sleep(10);
    }
    assert.ok(
      events.every((count, i) => count > baseline[i]),
      name,
    );
    t.diagnostic(`${name}: ${Math.round(performance.now() - start)} ms`);
  }
  const listen = () => new Promise((resolve) => server.listen(path, resolve));
  await mkdir(directory);
  await sleep(200);
  await verify("connecting", listen);
  await verify("connected", () => utimes(path, new Date(), new Date()));
  await verify("disconnected", () => new Promise((resolve) => server.close(resolve)));
  await verify("reconnecting", listen);
  subscriptions[0]();
  const previous = [...events];
  await utimes(path, new Date(), new Date());
  await sleep(400);
  assert.equal(events[0], previous[0]);
  assert.ok(events[1] > previous[1]);
});
