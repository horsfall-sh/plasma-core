// Tests for the wording of the Factory screen in app.js.
// Run: node console/web/test/factory.mjs   -- prints "factory: ok" and exits 0, or throws.
//
// app.js boots against the DOM when it loads, so this file does not import it. It takes only the
// code between the `factory:begin` and `factory:end` markers, which touches no DOM, and runs that.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('../app.js', import.meta.url), 'utf8');
const begin = src.indexOf('/* factory:begin');
const end = src.indexOf('/* factory:end */');
assert.ok(begin > 0 && end > begin, 'the factory markers are missing from app.js');
const names =
  'durText, factoryDay, pickupText, ackText, shareText, faultText, depthText, oldestText, excludedLines, notRunText, slotsNotRunText, thresholdText, ' +
  'minText, weekHeadText, measureText, shareWeekText, depthWeekText, faultsWeekText, trafficNotes, weekExcludedLines, weekLimitsText';
const {
  durText, factoryDay, pickupText, ackText, shareText, faultText, depthText, oldestText, excludedLines, notRunText,
  slotsNotRunText, thresholdText, minText, weekHeadText, measureText, shareWeekText, depthWeekText, faultsWeekText,
  trafficNotes, weekExcludedLines, weekLimitsText,
} = new Function(`${src.slice(begin, end)}; return { ${names} };`)();

const none = { n: 0, p50: null, p90: null, max: null };
const day = (over) => ({
  day: 1_794_009_600, mail: 0, pickup: none, uncollected: { n: 0, oldest_age: null }, ack: none,
  lease_expired: 0, dead: 0, breaches: [], ...over,
});
const depth = (over) => ({ samples: 12, p90: 0, max: 0, oldest: null, breaches: [], ...over });

const tests = {
  'a time under two minutes is exact, so 61 s never reads as a minute'() {
    assert.equal(durText(61), '61 s');
    assert.equal(durText(119), '119 s');
    assert.equal(durText(300), '5 min');
    assert.equal(durText(7200), '2.0 h');
    assert.equal(durText(null), 'none');
  },
  'today is labelled partial'() {
    assert.equal(factoryDay({ day: 1_794_009_600, partial: false }), '2026-11-07');
    assert.equal(factoryDay({ day: 1_794_009_600, partial: true }), '2026-11-07 (today, partial)');
  },
  'a quiet day says no mail, and a day with only uncollected mail says it'() {
    assert.deepEqual(pickupText(day()), ['dim', 'no mail']);
    assert.deepEqual(pickupText(day({ uncollected: { n: 2, oldest_age: 4000 } })),
      ['v-unknown', 'no pickup; never collected: 2, oldest 66 min']);
  },
  'K1 is red on either breach and names the mail it cannot include'() {
    const p = { n: 3, p50: 70, p90: 90, max: 90 };
    assert.deepEqual(pickupText(day({ pickup: p, breaches: ['pickup_p50'] })),
      ['v-bad', 'p50 70 s · p90 90 s · 3 picked up']);
    assert.deepEqual(pickupText(day({ pickup: p, uncollected: { n: 1, oldest_age: 30 } })),
      ['', 'p50 70 s · p90 90 s · 3 picked up; never collected: 1, oldest 30 s']);
    assert.equal(pickupText(day({ pickup: p, breaches: ['pickup_p90'] }))[0], 'v-bad');
    assert.equal(pickupText(day({ pickup: p, breaches: ['share'] }))[0], '');
  },
  'ack time is plain, never red: it is not a KPI'() {
    assert.deepEqual(ackText(day()), ['dim', 'no ack']);
    assert.deepEqual(ackText(day({ ack: { n: 1, p50: 5, p90: 5, max: 5 }, breaches: ['pickup_p50'] })),
      ['', 'p50 5 s · p90 5 s · 1 acked']);
  },
  'the share has one decimal, so a breach just above the threshold never reads as on it'() {
    const total = { sends: 1000 };
    assert.deepEqual(shareText(day({ mail: 254, breaches: ['share'] }), total), ['v-bad', '25.4 % (254 of 1000)']);
    assert.deepEqual(shareText(day({ mail: 250 }), total), ['', '25.0 % (250 of 1000)']);
    assert.deepEqual(shareText(day(), total), ['dim', 'no mail counted']);
  },
  'K8 says both counts and is red on either breach'() {
    assert.deepEqual(faultText(day()), ['dim', 'none']);
    assert.deepEqual(faultText(day({ dead: 2, breaches: ['dead'] })), ['v-bad', '0 lease expired · 2 dead']);
    assert.equal(faultText(day({ lease_expired: 11, breaches: ['lease_expired'] }))[0], 'v-bad');
    assert.equal(faultText(day({ lease_expired: 3 }))[0], '');
  },
  'depth with no slot sampled is NOT RUN, never 0'() {
    assert.deepEqual(depthText(depth({ samples: 0, p90: null, max: null })), ['v-unknown', 'NOT RUN: no slot sampled']);
    assert.deepEqual(oldestText(depth({ samples: 0 })), ['v-unknown', 'NOT RUN']);
    assert.deepEqual(depthText(depth({ p90: 6, max: 9, breaches: ['depth_p90'] })), ['v-bad', 'p90 6 · max 9 over 12 slots']);
    assert.deepEqual(oldestText(depth()), ['dim', 'nothing waited']);
    assert.deepEqual(oldestText(depth({ oldest: 1900, breaches: ['oldest'] })), ['v-bad', '31 min']);
  },
  'every exclusion is said, and none is said when there are none'() {
    const zero = { pickup_no_send: 0, fault_no_send: 0, no_time: 0, negative: 0, smoke: 0, smoke_share: 0 };
    assert.deepEqual(excludedLines(zero), []);
    const all = { pickup_no_send: 1, fault_no_send: 2, no_time: 3, negative: 4, smoke: 5, smoke_share: 6 };
    const lines = excludedLines(all);
    assert.equal(lines.length, 6);
    assert.match(lines.join('\n'), /^1 pickup.*\n2 lease.*\n3 pickup.*\n4 pickup.*\n5 send.*everything\n6 send.*share only$/);
  },
  'a doubt about the ledger makes the whole screen NOT RUN'() {
    assert.equal(notRunText([]), null);
    assert.match(notRunText(['the chain did not verify']), /^NOT RUN: .*\(the chain did not verify\)$/);
  },
  'slots after the last entry are said as not run'() {
    assert.equal(slotsNotRunText({ slots_not_run: 0, slots: 288 }), null);
    assert.match(slotsNotRunText({ slots_not_run: 6, slots: 288 }), /^6 of the last 288 depth slots .*NOT RUN, not carried$/);
  },
  'the thresholds are the proxy\'s, printed as sent'() {
    const t = { pickup_p50_s: 60, pickup_p90_s: 300, share_percent: 25, depth_p90: 5, oldest_s: 1800, lease_expired: 10, dead: 1 };
    const text = thresholdText(t);
    for (const part of ['p50 ≤ 60 s', 'p90 ≤ 5 min', 'share ≤ 25 %', 'depth p90 ≤ 5', 'oldest ≤ 30 min', 'lease expired ≤ 10', 'dead ≤ 1']) {
      assert.ok(text.includes(part), part);
    }
    assert.ok(thresholdText({ ...t, pickup_p50_s: 90 }).includes('p50 ≤ 90 s'));
  },
  'weekly minutes are seconds / 60 to 2 places, half up, without float error'() {
    assert.equal(minText(null), 'none');
    assert.equal(minText(0), '0.00 min');
    assert.equal(minText(70), '1.17 min');
    assert.equal(minText(3), '0.05 min'); // 0.05 exactly
    assert.equal(minText(1), '0.02 min'); // 0.01666.. rounds up
    assert.equal(minText(9), '0.15 min'); // 0.15 exactly, which float rounding can miss
    assert.equal(minText(4383), '73.05 min'); // 73.05 exactly
    assert.equal(minText(7200), '120.00 min');
  },
  'a week is named by its start and its exclusive end, at 21:00 UTC, and the current one says it is going'() {
    // Sunday 2026-11-08 21:00 UTC, where week_of puts a week's start.
    const w = { start: 1_794_171_600, end: 1_794_171_600 + 7 * 86_400, partial: false };
    assert.equal(weekHeadText(w), 'week from 2026-11-08 21:00 to before 2026-11-15 21:00 UTC');
    assert.equal(weekHeadText({ ...w, partial: true }),
      'week from 2026-11-08 21:00 to before 2026-11-15 21:00 UTC, this week, still going');
  },
  'NOT RUN shows the server\'s reason verbatim, and provisional is said'() {
    const m = { status: 'NOT RUN', reason: 'the export\'s backward ts step exceeds SKEW', provisional: true };
    assert.deepEqual(measureText(m), ['v-unknown', 'NOT RUN: the export\'s backward ts step exceeds SKEW (provisional)']);
    assert.deepEqual(shareWeekText({ status: 'NOT RUN', reason: 'n = 0', provisional: false }), ['v-unknown', 'NOT RUN: n = 0']);
  },
  'K1 over a week gives the times in minutes, the count and every message that is not a value'() {
    const m = { status: 'RUN', provisional: false, messages: 10, n: 7, p50_s: 70, p90_s: 300, max_s: 4383, open: 1, pending: 2, skew: 1 };
    assert.deepEqual(measureText(m),
      ['', 'p50 1.17 min · p90 5.00 min · max 73.05 min · 7 of 10 · 1 open · 2 pending · 1 ended before they started (counted as 0)']);
    assert.deepEqual(measureText({ ...m, open: 0, pending: 0, skew: 0, provisional: true }),
      ['', 'p50 1.17 min · p90 5.00 min · max 73.05 min · 7 of 10 (provisional)']);
  },
  'K4a prints the share as sent and is red only on the server\'s breach'() {
    const s = { status: 'RUN', provisional: false, n: 1000, builder: 251, share_pct: '25.10', breach: true };
    assert.deepEqual(shareWeekText(s), ['v-bad', '25.10 % (251 of 1000)']);
    assert.equal(shareWeekText({ ...s, breach: false })[0], '');
  },
  'K4b names msg ids it cannot end, run or not'() {
    const d = { status: 'RUN', provisional: false, marks: 2016, p90_depth: 3, max_depth: 9, oldest_age_s: 600, breach: false, count: 0, no_id: 0 };
    assert.deepEqual(depthWeekText(d), ['', 'p90 3 · max 9 · oldest 10.00 min over 2016 marks']);
    assert.deepEqual(depthWeekText({ ...d, status: 'NOT RUN', reason: 'several_sends', count: 2, no_id: 1 }),
      ['v-unknown', 'NOT RUN: several_sends; 2 msg id(s) on more than one send to sara; 1 send(s) to sara with no msg id']);
    assert.equal(depthWeekText({ ...d, breach: true })[0], 'v-bad');
  },
  'K8 gives the counts even when NOT RUN'() {
    const f = { status: 'RUN', provisional: false, agent_days: 7, lease_expired: 3, dead: 0, lease_expired_per_day: '0.43', dead_per_day: '0.00', breach: false };
    assert.deepEqual(faultsWeekText(f), ['', '0.43 / 0.00 per agent-day (3 lease expired · 0 dead over 7 agent-day(s))']);
    assert.deepEqual(faultsWeekText({ ...f, status: 'NOT RUN', reason: 'no agent-days', agent_days: 0 }),
      ['v-unknown', 'NOT RUN: no agent-days; 3 lease expired · 0 dead over 0 agent-day(s)']);
  },
  'traffic is never NOT RUN, but says when it is partial'() {
    assert.deepEqual(trafficNotes({ covered: true, provisional: false }), []);
    const lines = trafficNotes({ covered: false, provisional: true });
    assert.equal(lines.length, 2);
    assert.match(lines[0], /start inside this week/);
    assert.match(lines[1], /^provisional/);
  },
  'the weekly exclusions and limits are printed as sent'() {
    assert.deepEqual(weekExcludedLines({ not_inbox: 0, no_id: 0, orphan_delivers: 0 }), []);
    assert.equal(weekExcludedLines({ not_inbox: 1, no_id: 2, orphan_delivers: 3 }).length, 3);
    const v = { open_limit_percent: 2, grace_s: 86_400, share_limit_percent: 25, mark_s: 300, depth_p90_limit: 5,
      oldest_limit_s: 1800, lease_expired_per_day_limit: 10, dead_per_day_limit: 1 };
    const text = weekLimitsText(v);
    for (const part of ['over 2 % of its messages are still open 24.0 h after', 'share ≤ 25 %', 'depth p90 ≤ 5', 'oldest ≤ 30 min', 'every 5 min', 'expired ≤ 10', 'dead ≤ 1']) {
      assert.ok(text.includes(part), part);
    }
  },
};

for (const [name, run] of Object.entries(tests)) {
  try {
    run();
  } catch (e) {
    console.error(`FAIL ${name}`);
    throw e;
  }
}
console.log(`factory: ok (${Object.keys(tests).length} tests)`);
