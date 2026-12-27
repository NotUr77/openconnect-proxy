import assert from "node:assert/strict";
import test from "node:test";
import { counters, rate, tunnelPid } from "../src/traffic.ts";
import { statusPanel } from "../src/status-panel.ts";

test("identify the parent of a single ocproxy listener", () => {
  const listener = "p42\nR41\ncocproxy\nf6\n";
  assert.equal(tunnelPid(listener), "41");
  assert.equal(tunnelPid("p50\nR49\ncother\n"), undefined);
  assert.equal(tunnelPid(listener + "p73\nR72\ncocproxy\n"), undefined);
});

test("ignore unrelated processes and other VPNs even with reversed CSV columns", () => {
  const csv = ",bytes_out,bytes_in,\nother.41,999,999,\nopenconnect.410,999,999,\nopenconnect.41,1,2,";
  assert.deepEqual(counters(csv, "41", 10), { received: 2, sent: 1, time: 10 });
  assert.equal(counters(csv, "5", 10), undefined);
  assert.equal(counters(",bytes_in,bytes_out,\nopenconnect.41,,0,", "41", 10), undefined);
});

test("use elapsed time and discard resets or suspended intervals", () => {
  const start = { received: 200, sent: 20, time: 500 };
  assert.deepEqual(rate(start, { received: 3200, sent: 620, time: 2000 }), { down: 2000, up: 400 });
  assert.deepEqual(rate(start, { ...start, time: 1500 }), { down: 0, up: 0 });
  assert.equal(rate(start, { ...start, sent: 0, time: 1500 }), undefined);
  assert.equal(rate(start, { ...start, time: 6000 }), undefined);
});

test("show rates only while connected and distinguish missing counters from zero", () => {
  const panel = {
    label: "Connected",
    description: "",
    gateway: "vpn.example.com",
    address: "127.0.0.1:21080",
    mode: "connected",
    dark: false,
  };
  assert.match(statusPanel(panel), /Download — · Upload —/);
  const traffic = [{ down: 1500000, up: 0 }];
  assert.match(statusPanel({ ...panel, traffic }), /Download 1.5 MB\/s · Upload 0 B\/s/);
  assert.doesNotMatch(statusPanel({ ...panel, traffic, mode: "offline" }), /Download/);
});
