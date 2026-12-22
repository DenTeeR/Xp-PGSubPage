const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {test, describe} = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '..', 'index.php'), 'utf8');
function section(start, end) {
    const from = source.indexOf(start);
    const to = source.indexOf(end, from);
    assert.ok(from >= 0 && to > from, `Missing source section: ${start}`);
    return source.slice(from, to);
}
const parser = section('const exp=', '\nconst toast=');
const state = section('const rmT=', '\n// ----- devices and apps');
const device = section('const devOf=', '\nconst DEV=');
const clock = section('const clk=', '\nlet HQ=');
const online = section('const CN=', '\nconst onl=');
const zeros = section('const fill=', '\nlet V=');
const usage = section('let UQ=0,UC,UL=1;', '\n// ----- pages, language, theme');
const forecast = section('async function fcLoad()', '\nfunction fcView()');

function harness(now = new Date('2026-01-08T00:00:00Z'), range = '24H', rows = []) {
    const requests = [];
    const stats = {dataset: {}, hidden: false};
    class FixedDate extends Date {
        constructor(...args) { super(...(args.length ? args : [now.getTime()])); }
        static now() { return now.getTime(); }
    }
    const context = vm.createContext({
        Date: FixedDate, AbortController, URLSearchParams, setTimeout,
        D: {data_limit: 10000, used_traffic: 1}, R: range, P: '/sub/test',
        U: [], PD: 'hour', FC: null, OFF: 0, CFG: {planDays: 0},
        $: () => stats, draw() {}, toast() {}, t: key => key, fcView() {},
        jget: async url => {
            requests.push(new URL(url, 'https://subscription.example'));
            return {stats: {'-1': rows}};
        },
    });
    vm.runInContext(parser + '\n' + state + '\n' + device + '\n' + clock + '\n' + online + '\n' + zeros + '\n' + usage + '\n' + forecast +
        '\nglobalThis.parseExpiry = exp; Object.assign(globalThis, {svc, devOf, clk, fill, seen});', context);
    return {context, requests};
}

test('timestamps are accepted as numbers and numeric strings, in seconds or milliseconds', () => {
    const {context} = harness();
    for (const value of [1798761600, '1798761600', 1798761600000, '1798761600000', ' 1798761600 ']) {
        assert.equal(context.parseExpiry(value), 1798761600000, String(value));
    }
});

test('timezone-less panel timestamps are UTC and explicit offsets are preserved', () => {
    const {context} = harness();
    for (const value of ['2027-01-01T00:00:00', '2027-01-01T00:00:00Z', '2027-01-01T03:30:00+03:30', '2027-01-01']) {
        assert.equal(context.parseExpiry(value), Date.parse('2027-01-01T00:00:00Z'), value);
    }
    assert.equal(context.parseExpiry('2027-01-01T00:00:00.123'), Date.parse('2027-01-01T00:00:00.123Z'));
});

test('missing, unlimited and invalid timestamps have a safe zero value', () => {
    const {context} = harness();
    for (const value of [null, undefined, '', ' ', 0, '0', -1, '-1', NaN, Infinity, 'invalid', {}, true, 1e20]) {
        assert.equal(context.parseExpiry(value), 0, String(value));
    }
});

for (const [year, month, day] of [[2026, 0, 31], [2025, 0, 31], [2026, 2, 31], [2026, 10, 30], [2024, 1, 29], [2026, 11, 31]]) {
    test(`12-month chart includes all months on ${year}-${month + 1}-${day}`, async () => {
        const now = new Date(year, month, day, 12);
        const {context, requests} = harness(now, '12M');
        await context.usage();
        assert.equal(requests.length, 1);
        assert.equal(requests[0].searchParams.get('period'), 'month');
        assert.equal(requests[0].searchParams.get('start'), new Date(year, month - 11, 1).toISOString());
        assert.equal(requests[0].searchParams.get('end'), now.toISOString());
    });
}

test('24-hour, daily and all-time chart ranges retain their boundaries', async () => {
    const now = new Date(2026, 2, 9, 12);
    for (const [range, period, start] of [
        ['24H', 'hour', new Date(now.getTime() - 86400000)],
        ['7D', 'day', new Date(2026, 2, 3)],
        ['30D', 'day', new Date(2026, 1, 8)],
        ['ALL', 'month', new Date(0)],
    ]) {
        const {context, requests} = harness(now, range);
        await context.usage();
        assert.equal(requests[0].searchParams.get('period'), period, range);
        assert.equal(requests[0].searchParams.get('start'), start.toISOString(), range);
        assert.equal(requests[0].searchParams.get('end'), now.toISOString(), range);
    }
});

test('usage buckets use UTC panel dates and discard invalid timestamps', async () => {
    const {context} = harness(undefined, '24H', [
        {period_start: '2026-01-07T00:00:00', total_traffic: 100},
        {period_start: '2026-01-07T03:30:00+03:30', total_traffic: 200},
        {period_start: 'invalid', total_traffic: 999},
        {period_start: null, total_traffic: 999},
    ]);
    await context.usage();
    assert.equal(context.U.length, 2);
    for (const bucket of context.U) assert.equal(bucket.d.getTime(), Date.parse('2026-01-07T00:00:00Z'));
});

test('consumption forecast uses elapsed UTC time and ignores invalid buckets', async () => {
    const {context} = harness(undefined, '7D', [
        {period_start: 'invalid', total_traffic: 999},
        {period_start: '2026-01-02T00:00:00', total_traffic: 600},
    ]);
    await context.fcLoad();
    assert.equal(context.FC.r, 100);
});

describe('service state on the dashboard', () => {
    const now = Date.parse('2026-01-08T00:00:00Z'), day = 86400000, GB = 1024 ** 3;
    const sub = extra => ({status: 'active', data_limit: 20 * GB, used_traffic: 2 * GB,
        expire: (now + 20 * day) / 1000, created_at: '2025-12-19T00:00:00', ...extra});
    const get = (d, planDays = 0) => {
        const {context} = harness(new Date(now));
        context.CFG.planDays = planDays;
        return context.svc(d, now);
    };

    test('ok while there is plenty of data and time, or no limits', () => {
        assert.equal(get(sub()).k, 'ok');
        const free = get(sub({data_limit: 0, expire: 0}));
        assert.equal(free.k, 'ok');
        assert.equal(free.f, null);
        assert.equal(free.tot, 0);
    });

    test('data warns at 30% left and turns red at 10%', () => {
        assert.equal(get(sub({used_traffic: 13.9 * GB})).k, 'ok');
        assert.equal(get(sub({used_traffic: 14 * GB})).k, 'warn');
        assert.equal(get(sub({used_traffic: 18.5 * GB})).k, 'bad');
    });

    test('time warns at 7 days left and turns red at 3', () => {
        assert.equal(get(sub({expire: (now + 7.1 * day) / 1000})).k, 'ok');
        assert.equal(get(sub({expire: (now + 7 * day) / 1000})).k, 'warn');
        assert.equal(get(sub({expire: (now + 3 * day) / 1000})).k, 'bad');
    });

    test('ended by time or by data, disabled and waiting for the first connection', () => {
        for (const [extra, k, why] of [
            [{expire: (now - day) / 1000}, 'end', 'exp'], [{status: 'expired'}, 'end', 'exp'],
            [{used_traffic: 20 * GB}, 'end', 'vol'], [{status: 'limited'}, 'end', 'vol'],
            [{status: 'disabled', used_traffic: 19 * GB}, 'off', ''], [{status: 'on_hold', expire: 0}, 'hold', ''],
        ]) {
            const s = get(sub(extra));
            assert.deepEqual([s.k, s.why], [k, why], JSON.stringify(extra));
        }
    });

    test('plan length: period start, then the setting, then a believable created_at', () => {
        const left = {expire: (now + 5 * day) / 1000};
        assert.equal(get(sub({...left, period_started_at: now - 5 * day}), 30).tot, 10);
        assert.equal(get(sub(left), 30).tot, 30);
        assert.equal(get(sub(left)).tot, 25);
        assert.equal(get(sub({...left, created_at: '2024-01-01T00:00:00'})).tot, 0, 'old account, renewed many times');
    });
});

test('the device is recognised, including an iPad that says it is a Mac', () => {
    const {devOf} = harness().context;
    for (const [ua, platform, touch, os] of [
        ['Mozilla/5.0 (Linux; Android 14; Pixel 8)', 'Linux armv8l', 5, 'android'],
        ['Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)', 'iPhone', 5, 'ios'],
        ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)', 'MacIntel', 5, 'ios'],
        ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)', 'MacIntel', 0, 'mac'],
        ['Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'Win32', 0, 'windows'],
        ['Mozilla/5.0 (X11; Linux x86_64)', 'Linux x86_64', 0, 'linux'],
    ]) assert.equal(devOf(ua, platform, touch), os, ua);
});

test('device clock: up to 90 seconds is fine, more is ahead or behind, no server time is unknown', () => {
    const {clk} = harness().context, server = Date.parse('2026-01-08T00:00:00Z');
    assert.equal(clk(server, server + 90000), 0);
    assert.equal(clk(server, server + 300000), 300);
    assert.equal(clk(server, server - 300000), -300);
    assert.equal(clk(NaN, server), null);
});

describe('connection confirmation', () => {
    const {seen} = harness().context, now = Date.parse('2026-01-08T00:00:00Z'), sec = 1000;

    test('a first connection, or one after being offline, is confirmed', () => {
        for (const before of [0, now - 3600 * sec]) {
            const c = {off: 0};
            assert.equal(seen(c, before, now), false);
            assert.equal(seen(c, before, now + 10 * sec), false);
            assert.equal(seen(c, now + 14 * sec, now + 15 * sec), true);
        }
    });

    test('a device that was already connected is not mistaken for a new one', () => {
        const c = {off: 0};
        for (let s = 0; s <= 600; s += 5) assert.equal(seen(c, now + (s - s % 60) * sec, now + s * sec), false, `${s}s`);
    });

    test('it is confirmed once that device has gone and a new connection starts', () => {
        const c = {off: 0};
        assert.equal(seen(c, now, now + 10 * sec), false);
        assert.equal(seen(c, now, now + 200 * sec), false);
        assert.equal(seen(c, now + 230 * sec, now + 235 * sec), true);
    });
});

test('tutorials have the same topics and number of steps in both languages', () => {
    const T = vm.runInNewContext(section('const T={', '\nconst SUP=').replace('const T=', 'T='), {});
    const shape = l => Object.fromEntries(Object.entries(T[l].tp).map(([k, v]) => [k, v.st.length]));
    assert.deepEqual({...shape('fa')}, {...shape('en')});
    const keys = l => Object.keys(T[l]).sort();
    assert.deepEqual([...keys('fa')], [...keys('en')]);
});

test('missing chart buckets become zeros, months of different length do not', () => {
    const {fill} = harness().context, at = (d, v) => ({d: new Date(d), v});
    const hours = fill([at('2026-01-07T00:00:00Z', 5), at('2026-01-07T03:00:00Z', 7)], 'hour');
    assert.deepEqual([...hours].map(x => x.v), [5, 0, 0, 7]);
    const months = ['01', '02', '03', '04', '05'].map(m => at(`2026-${m}-01T00:00:00Z`, 1));
    assert.equal(fill(months, 'month').length, 5);
});

test('every app in the settings has a known device, a known picture and safe links', () => {
    const apps = [...source.matchAll(/\['os' => '(\w+)',\s+'name' => '([^']+)',\s+'icon' => '(\w+)',\s+'on' => '(\w+)',\s+'price' => '([^']*)',\s+'get' => '([^']+)', 'add' => '([^']*)'(?:, 'file' => '[^']+')?\]/g)];
    assert.deepEqual([...new Set(apps.map(a => a[1]))].sort(), ['android', 'ios', 'linux', 'mac', 'windows']);
    assert.equal(apps.length, (source.match(/\['os' => '/g) || []).length, 'every line is read');
    for (const [, os, name, icon, on, , get, add] of apps) {
        assert.ok(source.includes(`'a-${icon}' =>`), `${name}: icon`);
        assert.ok(['fab', 'slide', 'connect', 'start', 'sw', 'bar'].includes(on), `${os} ${name}: on`);
        assert.match(get, /^https:\/\//);
        assert.ok(add === '' || /\{(url|enc)\}/.test(add), `${name}: add`);
    }
});
