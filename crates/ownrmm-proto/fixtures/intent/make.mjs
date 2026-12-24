// Writes vectors.json: signed statements, key lists, withdrawals, trust changes and protection exceptions, and what a
// PC has to answer to each (docs/spec/signed-intent.md, SI-n; docs/spec/protection-floor.md, PF-n).
//
//   node crates/ownrmm-proto/fixtures/intent/make.mjs            writes vectors.json beside this file
//   node crates/ownrmm-proto/fixtures/intent/make.mjs --check    fails if vectors.json is not what it would write
//
// It needs Node and nothing else, and shares no code with ownrmm-proto: it writes the canonical form, the hashes,
// the commitments and the signatures with its own few lines and Node's crypto. crates/ownrmm-proto/tests/intent.rs
// then signs the same statements with the Rust code, compares every byte, and asks for every verdict. A fault in
// one of the two shows as a disagreement.
//
// The keys are made from the public words below. They are for tests and protect nothing.

import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const sha256 = (...parts) => {
	const hash = createHash('sha256');
	for (const part of parts) hash.update(part);
	return hash.digest();
};
const hex = (text) => sha256(Buffer.from(text, 'utf8')).toString('hex');
const b64 = (bytes) => Buffer.from(bytes).toString('base64url');

// The canonical form (MT-60). Everything signed here is ASCII but for one hostname, and JSON.stringify writes such
// strings as MT-60 does. Names are ASCII, so sorting by UTF-16 is sorting by bytes.
const canonical = (value) => {
	if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
	if (value !== null && typeof value === 'object') {
		const names = Object.keys(value).sort();
		return `{${names.map((name) => `${JSON.stringify(name)}:${canonical(value[name])}`).join(',')}}`;
	}
	return JSON.stringify(value);
};

const key = (words) => {
	const seed = sha256(`ownrmm test key, protects nothing: ${words}`);
	// RFC 8410: the fixed start of a PKCS #8 Ed25519 key, then the seed.
	const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
	const secret = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
	const raw = createPublicKey(secret).export({ format: 'der', type: 'spki' }).subarray(-32);
	return { seed, secret, raw, id: sha256(raw).toString('hex').slice(0, 16) };
};
const root = key('tenant root');
const otherRoot = key('another tenant root');
const alice = key('operator Alice');
const bob = key('operator Bob');
const mallory = key('a key the server made');
const device = key('the PC');
const reinstalled = key('the PC after it was reinstalled');

const seal = (signer, purpose, payload, keyId = signer.id) => {
	const bytes = Buffer.from(typeof payload === 'string' ? payload : canonical(payload), 'utf8');
	const message = Buffer.concat([Buffer.from(`ownrmm.v1.${purpose}\0`), bytes]);
	return {
		purpose: `ownrmm.v1.${purpose}`,
		key_id: keyId,
		payload: b64(bytes),
		signature: b64(sign(null, message, signer.secret))
	};
};

const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
const NOW = 1_800_000_000_000;
const TENANT = '11111111-1111-4111-8111-111111111111';
const OTHER_TENANT = '22222222-2222-4222-8222-222222222222';
const DEVICE = '33333333-3333-4333-8333-333333333333';
const OTHER_DEVICE = '44444444-4444-4444-8444-444444444444';
const JOB = '55555555-5555-4555-8555-555555555555';
const OTHER_JOB = '66666666-6666-4666-8666-666666666666';
const HOSTNAME = 'RÉCEPTION-1';
const salt = sha256('ownrmm test salt');

const commit = (name, value) =>
	sha256('ownrmm.v1.secret-commitment', Buffer.of(0), salt, name, Buffer.of(0), value).toString('hex');

const body = 'Write-Output "hello $env:WHO"\r\n';
const offer = {
	job_id: JOB,
	created_ms: NOW - 5 * MINUTE,
	expires_ms: NOW + DAY,
	timeout_s: 600,
	output_cap_bytes: 262_144,
	script: {
		interpreter: 'powershell',
		body,
		body_sha256: hex(body),
		args: [],
		env: { TOKEN: '1234', WHO: 'the front desk' },
		stdin: b64('input'),
		secret_env: ['TOKEN']
	}
};
const statement = {
	format: 1,
	kind: 'once',
	tenant_id: TENANT,
	target: { device_id: DEVICE, device_key: b64(device.raw), hostname: HOSTNAME },
	statement_id: JOB,
	signed_ms: NOW - MINUTE,
	expires_ms: NOW + DAY,
	action: {
		interpreter: 'powershell',
		body_sha256: hex(body),
		args: [],
		env: { WHO: hex('the front desk') },
		secret_env: { TOKEN: commit('TOKEN', '1234') },
		stdin_sha256: hex('input'),
		timeout_s: 600,
		output_cap_bytes: 262_144
	}
};
const entry = (who, name, uses = ['script']) => ({ key: b64(who.raw), name, uses });
const list = {
	format: 1,
	tenant_id: TENANT,
	serial: 7,
	signed_ms: NOW - 30 * DAY,
	expires_ms: NOW + 150 * DAY,
	// The second entry is a kind of key that this version does not know, with a member it does not know.
	keys: [
		entry(alice, 'Alice'),
		{ key: 'a-key-of-a-later-version', kind: 'x25519', name: 'Alice', uses: ['escrow'] },
		entry(bob, 'Bob', ['later-use', 'script'])
	]
};
const withdrawal = {
	format: 1,
	tenant_id: TENANT,
	device_id: DEVICE,
	signed_ms: NOW,
	withdrawn: { statement_id: JOB, signed_ms: statement.signed_ms, expires_ms: statement.expires_ms }
};
const leave = {
	format: 1,
	kind: 'leave',
	tenant_id: TENANT,
	target: statement.target,
	serial: 3,
	signed_ms: NOW - MINUTE,
	expires_ms: NOW + 7 * DAY
};
const replaceRoot = { ...leave, kind: 'replace_root', new_root: { root: b64(otherRoot.raw), min_list_serial: 1 } };

const without = (object, name) => Object.fromEntries(Object.entries(object).filter(([key]) => key !== name));
const action = (change) => ({ ...statement, action: { ...statement.action, ...change } });
const script = (change) => ({ ...offer, script: { ...offer.script, ...change } });

const cases = [];
const add = (check, name, expect, rest) => cases.push({ check, name, expect, ...rest });
const signed = (payload, signer = alice) => seal(signer, 'script', payload);

// --- A script (SI-30). What is not said is as in `offer`, `statement` and `pc`. ---
const ask = (name, expect, change = {}) => add('script', name, expect, { envelope: signed(statement), ...change });
ask('what was signed', 'ok');
ask('signed by the other operator', 'ok', { envelope: signed(statement, bob) });
ask('no key list', 'no_key_list', { pc: { list: null } });
ask('no time from the server', 'no_time', { pc: { server_ms: null } });
for (const [clock, name] of [['signed_floor_ms', 'signed_floor'], ['server_ms', 'server'], ['wall_ms', 'wall']]) {
	ask(`the list has ended by ${clock}`, `key_list_expired:${name}`, { pc: { [clock]: list.expires_ms } });
	ask(`it has ended by ${clock}`, `expired:${name}`, { pc: { [clock]: statement.expires_ms } });
	ask(`one millisecond is left by ${clock}`, 'ok', { pc: { [clock]: statement.expires_ms - 1 } });
}
ask('nothing was signed', 'unsigned', { envelope: null });
ask('an envelope for another purpose', 'malformed', { envelope: seal(alice, 'withdrawal', withdrawal) });
ask('a key that is not on the list', 'unknown_signer', { envelope: signed(statement, mallory) });
ask('that key under the name of one that is', 'bad_signature', {
	envelope: seal(mallory, 'script', statement, alice.id)
});
ask('the root key signs no script', 'unknown_signer', { envelope: signed(statement, root) });
ask('a changed byte', 'bad_signature', {
	envelope: { ...signed(statement), payload: signed(action({ timeout_s: 601 })).payload }
});
ask('a later format', 'unsupported', { envelope: signed({ ...statement, format: 2 }) });
ask('a kind of a later step', 'unsupported', { envelope: signed({ ...statement, kind: 'schedule' }) });
ask('a kind of a later step, written in another way', 'unsupported', {
	envelope: signed(JSON.stringify({ ...statement, kind: 'schedule', note: null }))
});
ask('the longest life', 'ok', {
	envelope: signed({ ...statement, expires_ms: statement.signed_ms + 30 * DAY + 10 * MINUTE }),
	offer: { ...offer, expires_ms: statement.signed_ms + 30 * DAY + 10 * MINUTE }
});
ask('a member nobody knows', 'malformed', { envelope: signed({ ...statement, only_on: 'mondays' }) });
ask('a member nobody knows in the action', 'malformed', { envelope: signed(action({ dry_run: true })) });
ask('a null member', 'malformed', { envelope: signed(action({ stdin_sha256: null })) });
ask('a member left out', 'malformed', { envelope: signed(without(statement, 'signed_ms')) });
ask('an empty map left out', 'malformed', { envelope: signed({ ...statement, action: without(statement.action, 'env') }) });
ask('spaces', 'malformed', { envelope: signed(canonical(statement).replace(',', ', ')) });
ask('members in another order', 'malformed', { envelope: signed(JSON.stringify(statement)) });
ask('a letter written as an escape', 'malformed', { envelope: signed(canonical(statement).replace('once', '\\u006fnce')) });
ask('a name both public and secret', 'malformed', { envelope: signed(action({ env: { TOKEN: hex('1234') } })) });
ask('a life one millisecond too long', 'malformed', {
	envelope: signed({ ...statement, expires_ms: statement.signed_ms + 30 * DAY + 10 * MINUTE + 1 })
});
ask('no life at all', 'malformed', { envelope: signed({ ...statement, expires_ms: statement.signed_ms }) });
ask('another tenant', 'wrong_tenant', { envelope: signed({ ...statement, tenant_id: OTHER_TENANT }) });
ask('another PC', 'wrong_device', {
	envelope: signed({ ...statement, target: { ...statement.target, device_id: OTHER_DEVICE } })
});
ask('this PC with the same identifier, after it was reinstalled', 'wrong_device', {
	pc: { device_key: b64(reinstalled.raw) }
});
ask('this PC under another name', 'wrong_hostname', {
	envelope: signed({ ...statement, target: { ...statement.target, hostname: 'LAB-PC' } })
});
ask('the name in small letters', 'wrong_hostname', { pc: { hostname: 'réception-1' } });
ask('a PC that cannot read its name', 'wrong_hostname', { pc: { hostname: null } });
ask('signed 10 minutes ahead of the server', 'ok', { pc: { server_ms: statement.signed_ms - 10 * MINUTE } });
ask('signed more than 10 minutes ahead of the server', 'signed_in_future', {
	pc: { server_ms: statement.signed_ms - 10 * MINUTE - 1 }
});
ask('signed a day ahead of the wall clock', 'ok', { pc: { wall_ms: statement.signed_ms - DAY } });
ask('signed more than a day ahead of the wall clock', 'signed_in_future', {
	pc: { wall_ms: statement.signed_ms - DAY - 1 }
});
ask('signed at the mark', 'too_old', { pc: { mark_ms: statement.signed_ms } });
ask('signed after the mark', 'ok', { pc: { mark_ms: statement.signed_ms - 1 } });

// Each bound member, changed alone in the offer.
const moved = (field, name, change, more = {}) => ask(name, `mismatch:${field}`, { offer: change, ...more });
moved('job_id', 'another job', { ...offer, job_id: OTHER_JOB });
moved('expires_ms', 'a later end', { ...offer, expires_ms: offer.expires_ms + 1 });
moved('interpreter', 'another interpreter', script({ interpreter: 'cmd' }));
moved('body', 'another script', script({ body: 'Remove-Item C:\\', body_sha256: hex('Remove-Item C:\\') }));
moved('body', 'another script under the signed hash', script({ body: 'Remove-Item C:\\' }));
moved('args', 'an argument', script({ args: ['-Force'] }));
moved('env', 'another public value', script({ env: { ...offer.script.env, WHO: 'everyone' } }));
moved('env', 'one more parameter', script({ env: { ...offer.script.env, ALSO: '1' } }));
moved('env', 'a parameter less', script({ env: { TOKEN: '1234' } }));
moved('env', 'a secret that is public now', script({ secret_env: [] }));
moved('env', 'a public parameter that is secret now', script({ secret_env: ['TOKEN', 'WHO'] }));
moved('secret_env', 'another secret value', script({ env: { ...offer.script.env, TOKEN: '1235' } }));
moved('secret_env', 'no salt', offer, { salt: null });
moved('secret_env', 'another salt', offer, { salt: b64(sha256('another')) });
moved('stdin', 'another input', script({ stdin: b64('other') }));
moved('stdin', 'an empty input', script({ stdin: '' }));
moved('stdin', 'no input', { ...offer, script: without(offer.script, 'stdin') });
moved('timeout_s', 'more time', { ...offer, timeout_s: 86_400 });
moved('output_cap_bytes', 'another output cap', { ...offer, output_cap_bytes: 0 });
ask('another created_ms, on which nothing depends', 'ok', { offer: { ...offer, created_ms: NOW } });

// --- A rule (SI-76 to SI-84). NOW is a Friday, 08:00 UTC. The clocks of `pc` are 3 minutes apart. ---
const plain = { ...offer, script: { ...without(offer.script, 'stdin'), env: { WHO: 'the front desk' }, secret_env: [] } };
const QUARTER_TO_NINE = 8 * 60 + 45;
const times = {
	type: 'schedule',
	weekdays: 0b0011111,
	local_minute: QUARTER_TO_NINE,
	// One hour east of UTC, so that Friday's slot is 07:45 UTC, 15 minutes ago.
	offsets: [{ from_ms: NOW - 60 * DAY, utc_offset_min: 60 }],
	start_within_s: 3600
};
const rule = {
	format: 1,
	kind: 'rule',
	tenant_id: TENANT,
	rule_id: OTHER_JOB,
	target: statement.target,
	signed_ms: NOW - 5 * DAY,
	expires_ms: NOW + 175 * DAY,
	trigger: times,
	action: { ...without(statement.action, 'stdin_sha256'), secret_env: {} }
};
const everyPc = { ...without(rule, 'target'), every_pc: true };
const setOff = (name, expect, payload, change = {}) =>
	add('script', name, expect, { envelope: signed(payload), offer: plain, salt: null, ...change });
const at = (minutes, seconds = 0) => {
	const ms = NOW + minutes * MINUTE + seconds * 1000;
	return { pc: { server_ms: ms, wall_ms: ms } };
};
const when = (change) => ({ ...rule, trigger: { ...times, ...change } });
const alert = { type: 'alert', alert_kind: 'disk_low', gap_s: 3600, runs_per_day: 5 };
setOff('a rule in its time', 'ok', rule);
setOff('a rule for every PC', 'ok', everyPc);
setOff('a rule for every PC, on a PC of another name', 'ok', everyPc, { pc: { hostname: 'LAB-PC' } });
setOff('a rule after a reinstall', 'wrong_device', rule, { pc: { device_key: b64(reinstalled.raw) } });
setOff('a rule for another PC', 'wrong_device', { ...rule, target: { ...rule.target, device_id: OTHER_DEVICE } });
setOff('a rule on a PC that was renamed', 'wrong_hostname', rule, { pc: { hostname: 'LAB-PC' } });
setOff('a rule for every PC of another tenant', 'wrong_tenant', { ...everyPc, tenant_id: OTHER_TENANT });
setOff('a rule for nobody', 'malformed', without(rule, 'target'));
setOff('a rule for one PC and for every PC', 'malformed', { ...rule, every_pc: true });
setOff('a rule that is not for every PC', 'malformed', { ...everyPc, every_pc: false });
setOff('a rule by a key that is not on the list', 'unknown_signer', rule, { envelope: signed(rule, mallory) });
setOff('a rule that was changed', 'bad_signature', rule, {
	envelope: { ...signed(rule), payload: signed(everyPc).payload }
});
setOff('a rule as a single run', 'malformed', { ...rule, kind: 'once' });
setOff('a single run as a rule', 'malformed', { ...statement, kind: 'rule' });
setOff('a rule with a member nobody knows', 'malformed', { ...rule, note: 'x' });
setOff('a rule under another job and with another end', 'ok', rule, {
	offer: { ...plain, job_id: DEVICE, expires_ms: NOW + 2 * DAY }
});
setOff('a rule with another script', 'mismatch:body', rule, { offer: { ...plain, script: { ...plain.script, body: 'calc' } } });
setOff('a rule with another parameter', 'mismatch:env', rule, {
	offer: { ...plain, script: { ...plain.script, env: { WHO: 'everyone' } } }
});
setOff('a rule with an input', 'mismatch:stdin', rule, { offer: { ...plain, script: { ...plain.script, stdin: b64('x') } } });
setOff('a rule with more time', 'mismatch:timeout_s', rule, { offer: { ...plain, timeout_s: 601 } });
setOff('a rule with a secret', 'mismatch:secret_env', rule, { offer });
setOff('a rule with a salt', 'mismatch:secret_env', rule, { salt: b64(salt) });
setOff('a rule that signs a secret', 'malformed', { ...rule, action: { ...rule.action, secret_env: { TOKEN: hex('1') } } });
setOff('a rule for 400 days', 'ok', { ...rule, expires_ms: rule.signed_ms + 400 * DAY + 10 * MINUTE });
setOff('a rule for longer', 'malformed', { ...rule, expires_ms: rule.signed_ms + 400 * DAY + 10 * MINUTE + 1 });
for (const [clock, name] of [['signed_floor_ms', 'signed_floor'], ['server_ms', 'server'], ['wall_ms', 'wall']]) {
	const short = { ...rule, expires_ms: NOW + DAY };
	setOff(`a rule that has ended by ${clock}`, `expired:${name}`, short, { pc: { [clock]: short.expires_ms } });
}
setOff('a rule signed ahead of the server', 'signed_in_future', { ...rule, signed_ms: NOW + 11 * MINUTE });
setOff('no time from the server for a rule', 'no_time', rule, { pc: { server_ms: null } });
// The window: from the slot to an hour later (SI-79, SI-81).
setOff('61 seconds early by both clocks', 'outside_times', rule, at(-16, -1));
setOff('60 seconds early', 'ok', rule, at(-16));
setOff('the last minute of the window', 'ok', rule, at(44));
setOff('the end of the window', 'outside_times', rule, at(45));
setOff('the end of the window by the wall clock alone', 'outside_times', rule, { pc: { wall_ms: NOW + 45 * MINUTE, server_ms: NOW + 40 * MINUTE } });
setOff('the end of the window by the server alone', 'outside_times', rule, { pc: { server_ms: NOW + 45 * MINUTE, wall_ms: NOW + 40 * MINUTE } });
setOff('a slot that only the server has reached', 'not_yet', rule, { pc: { server_ms: NOW - 15 * MINUTE, wall_ms: NOW - 20 * MINUTE } });
setOff('a slot that only the wall clock has reached', 'not_yet', rule, { pc: { server_ms: NOW - 20 * MINUTE, wall_ms: NOW - 15 * MINUTE } });
setOff('two clocks 10 minutes apart', 'ok', rule, { pc: { wall_ms: NOW + 10 * MINUTE } });
setOff('two clocks further apart', 'clocks_differ', rule, { pc: { wall_ms: NOW + 10 * MINUTE + 1 } });
setOff('the same the other way', 'clocks_differ', rule, { pc: { wall_ms: NOW - 10 * MINUTE - 1 } });
setOff('a server that says it is tomorrow', 'clocks_differ', rule, { pc: { server_ms: NOW + DAY } });
setOff('a floor that is a day ahead of the window', 'ok', rule, { pc: { signed_floor_ms: NOW + DAY } });
setOff('a floor that is further ahead', 'outside_times', rule, { pc: { signed_floor_ms: NOW + DAY + 45 * MINUTE } });
setOff('another day of the week', 'outside_times', when({ weekdays: 0b1101111 }));
setOff('another hour', 'outside_times', when({ local_minute: 12 * 60 }));
setOff('the last slot, for a PC that was off for a day', 'ok', when({ weekdays: 0b0001000, start_within_s: 2 * 86_400 }));
setOff('a slot 10 minutes before the signature', 'ok', { ...rule, signed_ms: NOW - 5 * MINUTE });
setOff('a slot further before it', 'outside_times', { ...rule, signed_ms: NOW - 5 * MINUTE + 1 });
setOff('a slot at the mark', 'too_old', rule, { pc: { mark_ms: NOW - 15 * MINUTE } });
setOff('a slot after the mark, signed long before it', 'ok', rule, { pc: { mark_ms: NOW - 16 * MINUTE } });
setOff('no day at all', 'malformed', when({ weekdays: 0 }));
setOff('an eighth day', 'malformed', when({ weekdays: 128 }));
setOff('a minute that no day has', 'malformed', when({ local_minute: 1440 }));
setOff('a window that is too short', 'malformed', when({ start_within_s: 1199 }));
setOff('a window that is too long', 'malformed', when({ start_within_s: 2_678_401 }));
setOff('no offset', 'malformed', when({ offsets: [] }));
setOff('offsets that begin 2 days before the signature', 'ok', when({ offsets: [{ from_ms: NOW - 7 * DAY, utc_offset_min: 60 }] }));
setOff('offsets that begin later', 'malformed', when({ offsets: [{ from_ms: NOW - 7 * DAY + MINUTE, utc_offset_min: 60 }] }));
setOff('an offset from the middle of a minute', 'malformed', when({ offsets: [{ from_ms: NOW - 60 * DAY + 1, utc_offset_min: 60 }] }));
setOff('offsets out of order', 'malformed', when({
	offsets: [{ from_ms: NOW - 60 * DAY, utc_offset_min: 60 }, { from_ms: NOW - 60 * DAY, utc_offset_min: 0 }]
}));
setOff('an offset that no place has', 'malformed', when({ offsets: [{ from_ms: NOW - 60 * DAY, utc_offset_min: 841 }] }));
setOff('17 offsets', 'malformed', when({
	offsets: Array.from({ length: 17 }, (_, n) => ({ from_ms: NOW - (60 - n) * DAY, utc_offset_min: 60 }))
}));
setOff('a trigger with a member of another', 'malformed', { ...rule, trigger: { ...times, gap_s: 300 } });
setOff('a trigger nobody knows', 'malformed', { ...rule, trigger: { type: 'login' } });
// What the server alone knows (SI-80).
setOff('an alert', 'ok', { ...rule, trigger: alert });
setOff('an alert at the mark', 'not_yet', { ...rule, trigger: alert }, { pc: { mark_ms: NOW + 3 * MINUTE } });
setOff('an alert after the mark', 'ok', { ...rule, trigger: alert }, { pc: { mark_ms: NOW + 3 * MINUTE - 1 } });
setOff('an alert while the clocks differ', 'clocks_differ', { ...rule, trigger: alert }, { pc: { wall_ms: NOW + DAY } });
setOff('an alert without a gap', 'malformed', { ...rule, trigger: { ...alert, gap_s: 299 } });
setOff('an alert without a limit', 'malformed', { ...rule, trigger: { ...alert, runs_per_day: 101 } });
setOff('an alert that may never run', 'malformed', { ...rule, trigger: { ...alert, runs_per_day: 0 } });
setOff('an alert of no kind', 'malformed', { ...rule, trigger: { ...alert, alert_kind: '' } });
setOff('an onboarding script', 'ok', { ...everyPc, trigger: { type: 'enrollment' } });
setOff('one on a PC that joined after it was signed', 'too_old', { ...everyPc, trigger: { type: 'enrollment' } }, { pc: { mark_ms: rule.signed_ms } });
setOff('one with a member nobody knows', 'malformed', { ...everyPc, trigger: { type: 'enrollment', gap_s: 300 } });

// --- Slots (SI-78, MT-147): what a time zone's own rules give, worked out from Node's list of time zones and not from
// the offsets that are signed. ---
const HOUR = 60 * MINUTE;
const utcOffset = (zone) => {
	const format = new Intl.DateTimeFormat('en-US', {
		timeZone: zone, hourCycle: 'h23', year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric'
	});
	return (ms) => {
		const part = Object.fromEntries(format.formatToParts(ms).map(({ type, value }) => [type, Number(value)]));
		return (Date.UTC(part.year, part.month - 1, part.day, part.hour, part.minute) - ms) / MINUTE;
	};
};
const slotsOf = (zone, weekdays, minute, from, to) => {
	const offset = utcOffset(zone);
	const offsets = [{ from_ms: from, utc_offset_min: offset(from) }];
	for (let ms = from; ms < to; ms += HOUR) {
		if (offset(ms) === offset(ms + HOUR)) continue;
		let change = ms;
		while (offset(change) === offset(ms)) change += MINUTE;
		offsets.push({ from_ms: change, utc_offset_min: offset(change) });
	}
	const slots = new Set();
	for (let day = from + 2 * DAY; day < to - 2 * DAY; day += DAY) {
		if (((weekdays >> ((new Date(day).getUTCDay() + 6) % 7)) & 1) === 0) continue;
		const local = day + minute * MINUTE;
		const [before, after] = [offset(local - 26 * HOUR), offset(local + 26 * HOUR)].map((min) => local - min * MINUTE);
		const real = [before, after].filter((ms) => ms + offset(ms) * MINUTE === local);
		slots.add(real.length > 0 ? Math.max(...real) : before);
	}
	// In minutes, on one line: a year has many.
	const sorted = [...slots].sort((a, b) => a - b).map((ms) => ms / MINUTE);
	return { zone, weekdays, local_minute: minute, offsets, slots: sorted.join(' ') };
};
const FIRST = Date.UTC(2025, 11, 20);
const slots = [];
for (const [zone, minutes] of [
	['America/New_York', [90, 120, 150, 180]],
	['Europe/Berlin', [119, 120, 150, 180]],
	['Australia/Lord_Howe', [90, 105, 120, 135]],
	['Africa/Casablanca', [120, 150, 180]],
	['America/St_Johns', [0, 150]],
	['Asia/Kathmandu', [1439]],
	['UTC', [0]]
]) {
	for (const minute of minutes) slots.push(slotsOf(zone, 127, minute, FIRST, FIRST + 400 * DAY));
}
slots.push(slotsOf('America/New_York', 0b1000000, 150, FIRST, FIRST + 400 * DAY));
// Samoa had no 30 December 2011.
slots.push(slotsOf('Pacific/Apia', 127, 120, Date.UTC(2011, 11, 20), Date.UTC(2012, 0, 12)));

// --- A key list (SI-11 to SI-13). `held` is the one the PC has. ---
const lists = (name, expect, payload, change = {}) =>
	add('key_list', name, expect, { envelope: seal(root, 'operator-keys', payload), held: null, ...change });
const heldList = seal(root, 'operator-keys', list);
lists('a first list', 'ok', list);
lists('the same list again', 'same', list, { held: heldList });
lists('the next list', 'ok', { ...list, serial: 8 }, { held: heldList });
lists('an older list', 'stale_serial', { ...list, serial: 6 }, { held: heldList });
lists('another list with the same serial', 'stale_serial', { ...list, keys: [] }, { held: heldList });
lists('below the lowest serial of the anchor', 'stale_serial', { ...list, serial: 4 });
lists('at the lowest serial of the anchor', 'ok', { ...list, serial: 5 });
lists('no time from the server', 'no_time', list, { pc: { server_ms: null } });
lists('an entry of a later version that has no key of a known form', 'ok', {
	...list,
	keys: [entry(alice, 'Alice'), { key: { kty: 'AKP' }, uses: ['escrow'] }, { group: 'admins' }]
});
lists('an entry that is no object', 'malformed', { ...list, keys: ['Alice'] });
lists('nobody may sign', 'ok', { ...list, serial: 8, keys: [] }, { held: heldList });
lists('signed by another root key', 'unknown_signer', list, { envelope: seal(otherRoot, 'operator-keys', list) });
lists('signed by the server under the root key\'s name', 'bad_signature', list, {
	envelope: seal(mallory, 'operator-keys', list, root.id)
});
lists('for another tenant', 'wrong_tenant', { ...list, tenant_id: OTHER_TENANT });
lists('it has ended', 'expired:server', list, { pc: { server_ms: list.expires_ms } });
lists('signed years ahead', 'signed_in_future', {
	...list,
	signed_ms: NOW + 1000 * DAY,
	expires_ms: NOW + 1100 * DAY
});
lists('the same, when a hostile server claims that year', 'signed_in_future', {
	...list,
	signed_ms: NOW + 1000 * DAY,
	expires_ms: NOW + 1100 * DAY
}, { pc: { server_ms: NOW + 1000 * DAY } });
lists('400 days', 'ok', { ...list, expires_ms: list.signed_ms + 400 * DAY });
lists('longer than 400 days', 'malformed', { ...list, expires_ms: list.signed_ms + 400 * DAY + 1 });
lists('a serial of 0', 'malformed', { ...list, serial: 0 });
lists('a key twice', 'malformed', { ...list, keys: [entry(alice, 'Alice'), entry(alice, 'Bob')] });
lists('a key twice, once for a later use', 'malformed', {
	...list,
	keys: [entry(alice, 'Alice'), entry(alice, 'Alice', ['escrow'])]
});
lists('the root key as an operator', 'malformed', { ...list, keys: [entry(root, 'Root')] });
lists('a script key that is no point', 'malformed', {
	...list,
	keys: [{ key: b64(Buffer.alloc(32)), name: 'Zero', uses: ['script'] }]
});
lists('a script key with a member nobody knows', 'malformed', {
	...list,
	keys: [{ ...entry(alice, 'Alice'), only_for: 'LAB-PC' }]
});
lists('uses out of order', 'malformed', { ...list, keys: [entry(alice, 'Alice', ['script', 'later-use'])] });
lists('a control character in a name', 'malformed', { ...list, keys: [entry(alice, 'Ali\u0085ce')] });
lists('a top-level member nobody knows', 'malformed', { ...list, note: 'x' });

// --- A withdrawal (SI-21). ---
const back = (name, expect, payload, change = {}) =>
	add('withdrawal', name, expect, { envelope: seal(alice, 'withdrawal', payload), ...change });
back('a withdrawal', 'ok', withdrawal);
back('by the other operator', 'ok', withdrawal, { envelope: seal(bob, 'withdrawal', withdrawal) });
back('on a PC that was renamed', 'ok', withdrawal, { pc: { hostname: 'NEW-NAME' } });
back('when the key list has ended', 'ok', withdrawal, { pc: { wall_ms: list.expires_ms } });
back('no time from the server', 'no_time', withdrawal, { pc: { server_ms: null } });
back('for another PC', 'wrong_device', { ...withdrawal, device_id: OTHER_DEVICE });
back('for another tenant', 'wrong_tenant', { ...withdrawal, tenant_id: OTHER_TENANT });
back('made up by the server', 'unknown_signer', withdrawal, { envelope: seal(mallory, 'withdrawal', withdrawal) });
back('signed in the future', 'signed_in_future', { ...withdrawal, signed_ms: NOW + 11 * MINUTE });
back('a script used as one', 'malformed', withdrawal, { envelope: signed(statement) });
const signedAt = (signed_ms) => ({ ...withdrawal, withdrawn: { statement_id: JOB, signed_ms, expires_ms: signed_ms + DAY } });
back('of a statement that was signed 10 minutes later', 'ok', signedAt(NOW + 10 * MINUTE));
back('of a statement from the future', 'malformed', signedAt(NOW + 10 * MINUTE + 1));
const ruleBack = { ...withdrawal, withdrawn: { rule_id: OTHER_JOB, signed_ms: NOW - 5 * DAY } };
back('of a rule', 'ok', ruleBack);
back('of a rule that was signed 10 minutes later', 'ok', { ...ruleBack, withdrawn: { rule_id: OTHER_JOB, signed_ms: NOW + 10 * MINUTE } });
back('of a rule from the future', 'malformed', { ...ruleBack, withdrawn: { rule_id: OTHER_JOB, signed_ms: NOW + 10 * MINUTE + 1 } });
const everywhere = { ...without(ruleBack, 'device_id'), every_pc: true };
back('of a rule on every PC', 'ok', everywhere);
back('of a rule on every PC, for another tenant', 'wrong_tenant', { ...everywhere, tenant_id: OTHER_TENANT });
back('of a rule on every PC, signed in the future', 'signed_in_future', { ...everywhere, signed_ms: NOW + 11 * MINUTE });
back('of a rule on every PC, by nobody on the list', 'unknown_signer', everywhere, { envelope: seal(mallory, 'withdrawal', everywhere) });
back('of a rule on no PC', 'malformed', without(ruleBack, 'device_id'));
back('of a rule on every PC and on one', 'malformed', { ...ruleBack, every_pc: true });
back('of a rule on not every PC', 'malformed', { ...everywhere, every_pc: false });
back('of a statement on every PC', 'malformed', { ...without(withdrawal, 'device_id'), every_pc: true });
back('of a rule and a statement', 'malformed', { ...ruleBack, withdrawn: { ...withdrawal.withdrawn, rule_id: OTHER_JOB } });

// --- A trust change (SI-7, SI-8). `highest_serial` is that of the last one the PC accepted. ---
const trust = (name, expect, payload, change = {}) =>
	add('trust_change', name, expect, { envelope: seal(root, 'trust-change', payload), highest_serial: 0, ...change });
trust('leave', 'ok', leave);
trust('another root key', 'ok', replaceRoot);
trust('leave, used before', 'stale_serial', leave, { highest_serial: 3 });
trust('leave, signed before the PC joined again', 'too_old', leave, { pc: { mark_ms: NOW } });
trust('for another PC', 'wrong_device', { ...leave, target: { ...leave.target, device_id: OTHER_DEVICE } });
trust('for the PC as it was before it was reinstalled', 'wrong_device', leave, {
	pc: { device_key: b64(reinstalled.raw) }
});
trust('signed at the mark', 'too_old', leave, { pc: { mark_ms: leave.signed_ms } });
trust('signed after the mark', 'ok', leave, { pc: { mark_ms: leave.signed_ms - 1 } });
trust('no time from the server', 'no_time', leave, { pc: { server_ms: null } });
trust('for a PC of another name', 'wrong_hostname', { ...leave, target: { ...leave.target, hostname: 'LAB-PC' } });
trust('for another tenant', 'wrong_tenant', { ...leave, tenant_id: OTHER_TENANT });
trust('signed by an operator', 'unknown_signer', leave, { envelope: seal(alice, 'trust-change', leave) });
trust('signed by another root key', 'unknown_signer', leave, { envelope: seal(otherRoot, 'trust-change', leave) });
trust('it has ended', 'expired:wall', leave, { pc: { wall_ms: leave.expires_ms } });
trust('leave with a new root', 'malformed', { ...replaceRoot, kind: 'leave' });
trust('a new root that is not there', 'malformed', { ...leave, kind: 'replace_root' });
trust('a kind of a later step', 'unsupported', { ...leave, kind: 'rejoin' });
trust('a key list used as one', 'malformed', leave, { envelope: heldList });

// --- A tenant's exceptions list (PF-13, PF-15, PF-18). `newest` is the list the PC accepted last. ---
const inOrder = (items) =>
	items.map((item) => [Buffer.from(canonical(item)), item]).sort(([a], [b]) => Buffer.compare(a, b)).map(([, item]) => item);
const defender = (setting, value, more = {}) => ({ family: 'defender', setting, value, ...more });
const items = inOrder([
	defender('exclusion_paths', 'C:\\Clinic\\Données'),
	defender('network_protection', 'off', { until_ms: NOW + 7 * DAY }),
	defender('drift_interval_minutes', 60),
	{ family: 'windows_update', setting: 'update_plan', value: { enforcement_mode: 'enforce', maintenance_windows: [] } },
	{ family: 'a_later_family', setting: 'something', value: 'x' }
]);
const exceptions = {
	format: 1,
	kind: 'tenant',
	tenant_id: TENANT,
	signed_ms: NOW - 30 * DAY,
	expires_ms: NOW + 335 * DAY,
	exceptions: items
};
const protect = (payload, signer = alice) => seal(signer, 'protection', payload);
const allow = (name, expect, payload, change = {}) =>
	add('exceptions', name, expect, { envelope: protect(payload), newest: null, ...change });
const newest = protect(exceptions);
allow('a first list', 'ok', exceptions);
allow('the same list again', 'ok', exceptions, { newest });
allow('a later list', 'ok', { ...exceptions, signed_ms: exceptions.signed_ms + 1 }, { newest });
allow('an older list', 'stale_serial', { ...exceptions, signed_ms: exceptions.signed_ms - 1 }, { newest });
allow('another list of the same moment', 'stale_serial', { ...exceptions, exceptions: [] }, { newest });
allow('an empty list', 'ok', { ...exceptions, exceptions: [] });
allow('signed before the mark, which is not for it', 'ok', exceptions, { pc: { mark_ms: NOW } });
allow('no key list', 'no_key_list', exceptions, { pc: { list: null } });
allow('no time from the server', 'no_time', exceptions, { pc: { server_ms: null } });
allow('the key list has ended', 'key_list_expired:wall', exceptions, { pc: { wall_ms: list.expires_ms } });
for (const [clock, name] of [['signed_floor_ms', 'signed_floor'], ['server_ms', 'server'], ['wall_ms', 'wall']]) {
	const short = { ...exceptions, expires_ms: NOW + 60 * DAY };
	allow(`it has ended by ${clock}`, `expired:${name}`, short, { pc: { [clock]: short.expires_ms } });
}
allow('signed ahead of the server', 'signed_in_future', { ...exceptions, signed_ms: NOW + 11 * MINUTE });
allow('400 days', 'ok', { ...exceptions, expires_ms: exceptions.signed_ms + 400 * DAY });
allow('longer than 400 days', 'malformed', { ...exceptions, expires_ms: exceptions.signed_ms + 400 * DAY + 1 });
allow('made up by the server', 'unknown_signer', exceptions, { envelope: protect(exceptions, mallory) });
allow('that key under the name of one that is on the list', 'bad_signature', exceptions, {
	envelope: seal(mallory, 'protection', exceptions, alice.id)
});
allow('signed by the root key', 'unknown_signer', exceptions, { envelope: protect(exceptions, root) });
allow('for another tenant', 'wrong_tenant', { ...exceptions, tenant_id: OTHER_TENANT });
allow('a script used as one', 'malformed', exceptions, { envelope: signed(statement) });
allow('a later format', 'unsupported', { ...exceptions, format: 2 });
allow('a kind of a later step', 'unsupported', { ...exceptions, kind: 'site' });
const having = (name, expect, list) => allow(name, expect, { ...exceptions, exceptions: list });
having('items out of order', 'malformed', [...items].reverse());
having('an item twice', 'malformed', [items[0], items[0]]);
having('a member nobody knows', 'malformed', [defender('pua_protection', 'off', { only_on: 'LAB-PC' })]);
having('an end that is null', 'malformed', [defender('pua_protection', 'off', { until_ms: null })]);
having('an end before it was signed', 'malformed', [defender('pua_protection', 'off', { until_ms: exceptions.signed_ms })]);
having('an end after more than 400 days', 'malformed', [
	defender('pua_protection', 'off', { until_ms: exceptions.signed_ms + 400 * DAY + 1 })
]);
having('an end that has passed', 'ok', [defender('pua_protection', 'off', { until_ms: exceptions.signed_ms + 1 })]);
having('no value', 'malformed', [{ family: 'defender', setting: 'pua_protection' }]);
having('a value that is a list', 'malformed', [defender('exclusion_paths', ['C:\\A'])]);
having('a value that is true', 'malformed', [defender('pua_protection', true)]);
having('a text of 512 bytes', 'ok', [defender('exclusion_paths', 'x'.repeat(512))]);
having('a longer text', 'malformed', [defender('exclusion_paths', 'x'.repeat(513))]);
having('an empty text', 'malformed', [defender('exclusion_paths', '')]);
having('a control character', 'malformed', [defender('exclusion_paths', 'C:\\A\u0085')]);
having('a setting with a letter it cannot have', 'malformed', [defender('Exclusion_paths', 'C:\\A')]);

// --- A statement for one PC (PF-14, PF-23 to PF-25). `asked` is what the server wants done. ---
const forPc = { ...without(exceptions, 'exceptions'), target: statement.target, statement_id: JOB };
const once = { signed_ms: NOW - MINUTE, expires_ms: NOW + 7 * DAY };
const pcExceptions = { ...forPc, ...once, kind: 'pc', exceptions: items };
const removal = { ...forPc, ...once, kind: 'remove_agent' };
const restart = { ...forPc, signed_ms: NOW - MINUTE, expires_ms: NOW + DAY, kind: 'restart', away_sessions: 'wait' };
const lower = { do: 'exceptions' };
const remove = { do: 'remove', request_id: JOB };
const reboot = { do: 'restart', job_id: JOB, expires_ms: restart.expires_ms, away_sessions: 'wait' };
const act = (name, expect, payload, asked, change = {}) =>
	add('pc_statement', name, expect, { envelope: protect(payload), asked, ...change });
act('exceptions for one PC', 'ok', pcExceptions, lower);
act('a removal', 'ok', removal, remove);
act('a restart', 'ok', restart, reboot);
act('a restart that waits for nobody', 'ok', { ...restart, away_sessions: 'after_notice' }, {
	...reboot,
	away_sessions: 'after_notice'
});
for (const [what, payload, asked] of [['exceptions', pcExceptions, lower], ['a removal', removal, remove], ['a restart', restart, reboot]]) {
	act(`${what} for another PC`, 'wrong_device', { ...payload, target: { ...payload.target, device_id: OTHER_DEVICE } }, asked);
	act(`${what} after a reinstall`, 'wrong_device', payload, asked, { pc: { device_key: b64(reinstalled.raw) } });
	act(`${what} for a PC of another name`, 'wrong_hostname', { ...payload, target: { ...payload.target, hostname: 'LAB-PC' } }, asked);
	act(`${what} for another tenant`, 'wrong_tenant', { ...payload, tenant_id: OTHER_TENANT }, asked);
	act(`${what} signed at the mark`, 'too_old', payload, asked, { pc: { mark_ms: payload.signed_ms } });
	act(`${what} that has ended`, 'expired:server', payload, asked, { pc: { server_ms: payload.expires_ms } });
	act(`${what} by the server's own key`, 'unknown_signer', payload, asked, { envelope: protect(payload, mallory) });
	act(`${what} without a key list`, 'no_key_list', payload, asked, { pc: { list: null } });
	act(`${what} without a time`, 'no_time', payload, asked, { pc: { server_ms: null } });
	act(`${what} with a member nobody knows`, 'malformed', { ...payload, force: true }, asked);
	act(`a tenant's list as ${what}`, 'mismatch:kind', exceptions, asked);
}
act('a removal that nobody signed', 'unsigned', removal, remove, { envelope: null });
act('a restart that nobody signed', 'unsigned', restart, reboot, { envelope: null });
act('exceptions as a removal', 'mismatch:kind', pcExceptions, remove);
act('a restart as a removal', 'mismatch:kind', restart, remove);
act('a removal as a restart', 'mismatch:kind', removal, reboot);
act('a removal as exceptions', 'mismatch:kind', removal, lower);
act('a removal under another request', 'mismatch:request_id', removal, { ...remove, request_id: OTHER_JOB });
act('a restart under another job', 'mismatch:job_id', restart, { ...reboot, job_id: OTHER_JOB });
act('a restart with a later end', 'mismatch:expires_ms', restart, { ...reboot, expires_ms: reboot.expires_ms + 1 });
act('a restart that waits for nobody and was signed to wait', 'mismatch:away_sessions', restart, {
	...reboot,
	away_sessions: 'after_notice'
});
act('no item at all', 'malformed', { ...pcExceptions, exceptions: [] }, lower);
act('a removal with items', 'malformed', { ...removal, exceptions: items }, remove);
act('a restart that says nothing of who is away', 'malformed', without(restart, 'away_sessions'), reboot);
act('exceptions for more than 30 days', 'malformed', { ...pcExceptions, expires_ms: once.signed_ms + 30 * DAY + 10 * MINUTE + 1 }, lower);
act('a restart for 24 hours and 10 minutes', 'ok', { ...restart, expires_ms: restart.signed_ms + DAY + 10 * MINUTE }, {
	...reboot,
	expires_ms: restart.signed_ms + DAY + 10 * MINUTE
});
act('a restart for longer', 'malformed', { ...restart, expires_ms: restart.signed_ms + DAY + 10 * MINUTE + 1 }, reboot);

const line = (text) => `${text}.${sha256(text).toString('hex').slice(0, 8)}`;
const vectors = {
	about: 'Written by make.mjs. The keys are for tests and protect nothing.',
	seeds: { root: root.seed.toString('hex'), other_root: otherRoot.seed.toString('hex'), alice: alice.seed.toString('hex') },
	trust_line: line(`ownrmm-trust-v1.${TENANT}.${b64(root.raw)}.5`),
	operator_line: line(`ownrmm-operator-v1.${b64(alice.raw)}`),
	pc: {
		device_id: DEVICE,
		device_key: b64(device.raw),
		hostname: HOSTNAME,
		list: heldList,
		signed_floor_ms: NOW - 10 * DAY,
		server_ms: NOW,
		wall_ms: NOW + 3 * MINUTE,
		mark_ms: 0
	},
	offer,
	salt: b64(salt),
	statement,
	rule,
	list,
	withdrawal,
	leave,
	replace_root: replaceRoot,
	exceptions,
	pc_exceptions: pcExceptions,
	removal,
	restart,
	slots,
	cases
};

const path = fileURLToPath(new URL('vectors.json', import.meta.url));
const text = `${JSON.stringify(vectors, null, '\t')}\n`;
if (process.argv.includes('--check')) {
	if (readFileSync(path, 'utf8') !== text) {
		console.error('vectors.json is not what make.mjs writes');
		process.exit(1);
	}
	console.log(`vectors.json holds its ${cases.length} cases`);
} else {
	writeFileSync(path, text);
	console.log(`wrote ${cases.length} cases`);
}
