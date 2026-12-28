import type { DeviceRing, WindowsUpdateWarning } from '#lib/api/types.ts';
import { parseBoundedIntegerInput, ringLabel, type NumericInputValue } from './format.ts';
import {
	parseProvenance,
	type CompiledPolicySource,
	type DraftBuildResult,
	type ProvenanceSource,
	type ScalarDraftEntry
} from './policy.ts';

/**
 * The policy family `windows_update` (`WU-52` to `WU-56`, `WU-119`, `WU-120`, `PR-194`): what its settings are, how a form
 * becomes a document and back, and how a compiled policy is read. Pure, and it knows nothing of decisions about single
 * updates (`updates.ts`).
 */

export const WINDOWS_UPDATE_FAMILY = 'windows_update';

export const MAX_WINDOWS = 14;
export const WINDOW_MIN_MINUTES = 60;
export const WINDOW_MAX_MINUTES = 1_440;
export const MAX_NOTICE_BYTES = 500;

export const RINGS: ReadonlyArray<DeviceRing> = ['canary', 'standard', 'critical'];

export const WEEKDAYS = [
	'monday',
	'tuesday',
	'wednesday',
	'thursday',
	'friday',
	'saturday',
	'sunday'
] as const;
export type Weekday = (typeof WEEKDAYS)[number];

export function weekdayLabel(day: Weekday, short = false): string {
	const name = day.charAt(0).toUpperCase() + day.slice(1);
	return short ? name.slice(0, 3) : name;
}

type Option = { value: string; label: string };

export type UpdateSettingSection = 'mode' | 'rings' | 'kinds' | 'restart' | 'download';

export type UpdateSettingSpec = {
	/** The member of the document, with a dot before the name in a map: `ring_wait_days.canary`. */
	path: string;
	label: string;
	section: UpdateSettingSection;
	builtin: string | number;
	description: string;
	options?: ReadonlyArray<Option>;
	min?: number;
	max?: number;
	unit?: string;
};

const INCLUDE: ReadonlyArray<Option> = [
	{ value: 'include', label: 'Include' },
	{ value: 'exclude', label: 'Exclude' }
];

/** The kinds of update that a policy names (`WU-8`), with whether they are wanted without one (`WU-53`). */
export const CLASSIFICATIONS: ReadonlyArray<{ value: string; label: string; wanted: boolean }> = [
	{ value: 'critical_updates', label: 'Critical updates', wanted: true },
	{ value: 'security_updates', label: 'Security updates', wanted: true },
	{ value: 'update_rollups', label: 'Update rollups', wanted: true },
	{ value: 'updates', label: 'Updates', wanted: true },
	{ value: 'service_packs', label: 'Service packs', wanted: true },
	{ value: 'definition_updates', label: 'Definition updates', wanted: false },
	{ value: 'feature_packs', label: 'Feature packs', wanted: false },
	{ value: 'upgrades', label: 'Feature updates', wanted: false },
	{ value: 'application', label: 'Applications', wanted: false },
	{ value: 'tools', label: 'Tools', wanted: false },
	{ value: 'connectors', label: 'Connectors', wanted: false },
	{ value: 'developer_kits', label: 'Developer kits', wanted: false },
	{ value: 'guidance', label: 'Guidance', wanted: false }
];

const RING_WAIT: Record<DeviceRing, number> = { canary: 0, standard: 7, critical: 14 };

export const UPDATE_SETTINGS: ReadonlyArray<UpdateSettingSpec> = [
	{
		path: 'enforcement_mode',
		label: 'What the policy does',
		section: 'mode',
		builtin: 'observe',
		description:
			'Observe: PCs report what Windows offers them, and nothing else changes. Patch: OwnRMM installs by the rules below. A change asks for a fresh proof that it is you.',
		options: [
			{ value: 'observe', label: 'Observe only' },
			{ value: 'enforce', label: 'Patch by these rules' }
		]
	},
	{
		path: 'windows_automatic_updates',
		label: 'Windows’ own automatic updating',
		section: 'mode',
		builtin: 'hold',
		description:
			'Hold: Windows no longer installs by itself. That counts only while the policy patches, has a maintenance window, and nothing else manages the PC’s updates: never on a PC in a domain or in MDM. Leave: Windows may also install and restart on its own.',
		options: [
			{ value: 'hold', label: 'Hold it while OwnRMM patches' },
			{ value: 'leave', label: 'Leave it as it is' }
		]
	},
	{
		path: 'scan_interval_hours',
		label: 'Look for updates every (hours)',
		section: 'mode',
		builtin: 22,
		description: '4 to 24 hours.',
		min: 4,
		max: 24,
		unit: 'hours'
	},
	...RINGS.flatMap((ring): UpdateSettingSpec[] => [
		{
			path: `ring_wait_days.${ring}`,
			label: `${ringLabel(ring)}: wait (days)`,
			section: 'rings',
			builtin: RING_WAIT[ring],
			description: 'Days after the release, 0 to 21.',
			min: 0,
			max: 21,
			unit: 'days'
		},
		{
			path: `ring_approval.${ring}`,
			label: `${ringLabel(ring)}: approval`,
			section: 'rings',
			builtin: 'automatic',
			description:
				'Only with an approval: nothing installs in this ring until somebody approves the update, and then it does not wait.',
			options: [
				{ value: 'automatic', label: 'Automatic after the wait' },
				{ value: 'manual', label: 'Only with an approval' }
			]
		}
	]),
	...CLASSIFICATIONS.map((kind): UpdateSettingSpec => ({
		path: `classifications.${kind.value}`,
		label: kind.label,
		section: 'kinds',
		builtin: kind.wanted ? 'include' : 'exclude',
		description:
			kind.value === 'upgrades'
				? 'OwnRMM never installs a feature update, whatever is set here.'
				: kind.value === 'definition_updates'
					? 'Defender fetches its own.'
					: '',
		options: INCLUDE
	})),
	{
		path: 'optional_updates',
		label: 'Optional updates',
		section: 'kinds',
		builtin: 'exclude',
		description: 'What Windows itself calls optional.',
		options: INCLUDE
	},
	{
		path: 'restart_policy',
		label: 'Restarts',
		section: 'restart',
		builtin: 'suppress',
		description:
			'Whether OwnRMM restarts a PC that an update of its own needs restarted. Notices reach Windows user sessions only: people with files open over the network, working over SSH or PowerShell remoting, or running tasks without a user session are not signed in and get no notice — use “After the notice, in a maintenance window” (window_only) for such PCs. Two gaps remain: Windows can carry out an earlier accepted restart after someone else has signed in, and someone who signs in between the final check and the shutdown call cannot be seen.',
		options: [
			{ value: 'suppress', label: 'Never by policy' },
			{ value: 'window_only', label: 'After the notice, in a maintenance window' },
			{ value: 'notify', label: 'After the notice, at any time of day' }
		]
	},
	{
		path: 'notice_minutes',
		label: 'Notice before a restart (minutes)',
		section: 'restart',
		builtin: 30,
		description: '5 to 1,440 minutes.',
		min: 5,
		max: 1_440,
		unit: 'minutes'
	},
	{
		path: 'snooze_limit',
		label: 'How often somebody may put it off',
		section: 'restart',
		builtin: 3,
		description:
			'0 to 20 times. Counts only with “After the notice, at any time of day”: in a maintenance window nobody can put it off.',
		min: 0,
		max: 20,
		unit: 'times'
	},
	{
		path: 'snooze_minutes',
		label: 'Each time for (minutes)',
		section: 'restart',
		builtin: 60,
		description: '15 to 1,440 minutes. Counts only with “After the notice, at any time of day”.',
		min: 15,
		max: 1_440,
		unit: 'minutes'
	},
	{
		path: 'away_sessions',
		label: 'Somebody signed in and away',
		section: 'restart',
		builtin: 'wait',
		description: 'Their unsaved work would be lost in a restart.',
		options: [
			{ value: 'wait', label: 'Wait for them' },
			{ value: 'after_notice', label: 'Restart after the notice' }
		]
	},
	{
		path: 'metered_downloads',
		label: 'Metered connections',
		section: 'download',
		builtin: 'pause',
		description: 'Whether to download over a connection that costs money.',
		options: [
			{ value: 'pause', label: 'Do not download' },
			{ value: 'allow', label: 'Download' }
		]
	},
	{
		path: 'minimum_free_disk_mb',
		label: 'Free disk space needed (MB)',
		section: 'download',
		builtin: 10_240,
		description: '2,048 to 102,400 MB. With less, nothing downloads and nothing installs.',
		min: 2_048,
		max: 102_400,
		unit: 'MB'
	},
	{
		path: 'licence_terms',
		label: 'Licence terms',
		section: 'download',
		builtin: 'needs_attention',
		description: 'Some updates ask to accept terms.',
		options: [
			{ value: 'needs_attention', label: 'Leave such an update for a person' },
			{ value: 'accept', label: 'Accept them for the organisation' }
		]
	}
];

const SPEC_BY_PATH: ReadonlyMap<string, UpdateSettingSpec> = new Map(
	UPDATE_SETTINGS.map((spec) => [spec.path, spec])
);

// ------------------------------------------------------------------------------------------ the form

export type WindowDraft = {
	/** Only names a row of the form. */
	id: number;
	days: Record<Weekday, boolean>;
	/** `HH:MM`, the PC's local time. */
	start: string;
	length: NumericInputValue;
};

export type UpdatePolicyDraft = {
	scalars: Record<string, ScalarDraftEntry>;
	windows: { isSet: boolean; locked: boolean; list: WindowDraft[] };
	notice: { isSet: boolean; locked: boolean; text: string };
};

export function createEmptyUpdateDraft(): UpdatePolicyDraft {
	const scalars: Record<string, ScalarDraftEntry> = {};
	for (const spec of UPDATE_SETTINGS) scalars[spec.path] = { value: '', locked: false };
	return {
		scalars,
		windows: { isSet: false, locked: false, list: [] },
		notice: { isSet: false, locked: false, text: '' }
	};
}

/** A new window: Tuesday to Saturday would be a guess, so no day is chosen. */
export function newWindow(existing: ReadonlyArray<WindowDraft>): WindowDraft {
	const days = Object.fromEntries(WEEKDAYS.map((day) => [day, false])) as Record<Weekday, boolean>;
	return { id: Math.max(0, ...existing.map((w) => w.id)) + 1, days, start: '22:00', length: '240' };
}

function asRecord(value: unknown): Record<string, unknown> | null {
	return typeof value === 'object' && value !== null && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: null;
}

function at(root: Record<string, unknown> | null, path: string): Record<string, unknown> | null {
	const [member = '', name] = path.split('.');
	const found = asRecord(root?.[member]);
	return name === undefined ? found : asRecord(found?.[name]);
}

export function formatMinuteOfDay(minute: number): string {
	const hours = Math.floor(minute / 60);
	return `${String(hours).padStart(2, '0')}:${String(minute % 60).padStart(2, '0')}`;
}

function parseMinuteOfDay(text: string): number | null {
	// A browser may add seconds.
	const match = /^([01]\d|2[0-3]):([0-5]\d)(?::00)?$/.exec(text.trim());
	return match ? Number(match[1]) * 60 + Number(match[2]) : null;
}

export type MaintenanceWindow = { days: Weekday[]; start_minute: number; length_minutes: number };

function parseWindows(raw: unknown): MaintenanceWindow[] | null {
	if (!Array.isArray(raw)) return null;
	const windows: MaintenanceWindow[] = [];
	for (const item of raw) {
		const window = asRecord(item);
		if (
			!window ||
			!Array.isArray(window.days) ||
			typeof window.start_minute !== 'number' ||
			typeof window.length_minutes !== 'number'
		)
			return null;
		const days = WEEKDAYS.filter((day) => (window.days as unknown[]).includes(day));
		if (days.length !== window.days.length) return null;
		windows.push({
			days,
			start_minute: window.start_minute,
			length_minutes: window.length_minutes
		});
	}
	return windows;
}

/** Turns a stored document into the state of the form. */
export function documentToUpdateDraft(
	doc: Record<string, unknown> | null | undefined
): UpdatePolicyDraft {
	const draft = createEmptyUpdateDraft();
	if (!doc) return draft;
	for (const spec of UPDATE_SETTINGS) {
		const entry = at(doc, spec.path);
		if (entry && (typeof entry.value === 'string' || typeof entry.value === 'number')) {
			draft.scalars[spec.path] = { value: String(entry.value), locked: entry.locked === true };
		}
	}
	const windows = asRecord(doc.maintenance_windows);
	const list = parseWindows(windows?.value);
	if (windows && list) {
		draft.windows = {
			isSet: true,
			locked: windows.locked === true,
			list: list.map((window, index) => ({
				id: index + 1,
				days: Object.fromEntries(WEEKDAYS.map((day) => [day, window.days.includes(day)])) as Record<
					Weekday,
					boolean
				>,
				start: formatMinuteOfDay(window.start_minute),
				length: String(window.length_minutes)
			}))
		};
	}
	const notice = asRecord(doc.notice_message);
	if (notice && typeof notice.value === 'string') {
		draft.notice = { isSet: true, locked: notice.locked === true, text: notice.value };
	}
	return draft;
}

function withLock(value: unknown, locked: boolean): Record<string, unknown> {
	return locked ? { value, locked: true } : { value };
}

/** Whether a text has a control character other than a line feed (`WU-53`). */
function hasForbiddenControl(text: string): boolean {
	return [...text].some((char) => {
		const code = char.codePointAt(0) ?? 0;
		return char !== '\n' && (code <= 0x1f || (code >= 0x7f && code <= 0x9f));
	});
}

/** Checks the form and makes a document of it. The server checks again. */
export function updateDraftToDocument(draft: UpdatePolicyDraft): DraftBuildResult {
	const errors: Record<string, string> = {};
	const doc: Record<string, unknown> = {};
	const put = (path: string, value: unknown) => {
		const [member = '', name] = path.split('.');
		if (name === undefined) {
			doc[member] = value;
			return;
		}
		const map = asRecord(doc[member]) ?? {};
		map[name] = value;
		doc[member] = map;
	};
	for (const spec of UPDATE_SETTINGS) {
		const entry = draft.scalars[spec.path];
		if (!entry) continue;
		if (spec.options) {
			const value = typeof entry.value === 'string' ? entry.value : '';
			if (value === '') continue;
			if (spec.options.some((option) => option.value === value)) {
				put(spec.path, withLock(value, entry.locked));
			} else {
				errors[spec.path] = `Unsupported value "${value}".`;
			}
			continue;
		}
		const parsed = parseBoundedIntegerInput(entry.value, { min: spec.min, max: spec.max });
		if (parsed.status === 'ok') put(spec.path, withLock(parsed.value, entry.locked));
		else if (parsed.status === 'invalid') {
			errors[spec.path] = `Enter a whole number from ${spec.min} to ${spec.max}.`;
		}
	}

	if (draft.windows.isSet) {
		const windows: MaintenanceWindow[] = [];
		const seen = new Set<string>();
		if (draft.windows.list.length > MAX_WINDOWS) {
			errors.maintenance_windows = `At most ${MAX_WINDOWS} windows.`;
		}
		for (const window of draft.windows.list) {
			const key = `maintenance_windows.${window.id}`;
			const days = WEEKDAYS.filter((day) => window.days[day]);
			const start = parseMinuteOfDay(window.start);
			const length = parseBoundedIntegerInput(window.length, {
				min: WINDOW_MIN_MINUTES,
				max: WINDOW_MAX_MINUTES
			});
			if (days.length === 0) errors[`${key}.days`] = 'Choose at least one day.';
			if (start === null) errors[`${key}.start`] = 'Enter a start time, for example 22:00.';
			if (length.status !== 'ok') {
				errors[`${key}.length`] = `Enter a length from ${WINDOW_MIN_MINUTES} to 1,440 minutes.`;
			}
			if (days.length > 0 && start !== null && length.status === 'ok') {
				const made = { days, start_minute: start, length_minutes: length.value };
				const text = JSON.stringify(made);
				if (seen.has(text)) errors[key] = 'This window is there twice.';
				seen.add(text);
				windows.push(made);
			}
		}
		doc.maintenance_windows = withLock(windows, draft.windows.locked);
	}

	if (draft.notice.isSet) {
		const text = draft.notice.text.replaceAll('\r\n', '\n');
		const bytes = new TextEncoder().encode(text).byteLength;
		if (bytes > MAX_NOTICE_BYTES) {
			errors.notice_message = `At most ${MAX_NOTICE_BYTES} bytes. This is ${bytes}.`;
		} else if (hasForbiddenControl(text)) {
			errors.notice_message = 'Only plain text and line breaks.';
		}
		doc.notice_message = withLock(text, draft.notice.locked);
	}
	return Object.keys(errors).length > 0 ? { ok: false, errors } : { ok: true, document: doc };
}

/** How many settings a document of this family sets. */
export function countUpdateOverrides(doc: Record<string, unknown> | null | undefined): number {
	if (!doc) return 0;
	let count = 0;
	for (const [member, value] of Object.entries(doc)) {
		const isMap = ['classifications', 'ring_wait_days', 'ring_approval'].includes(member);
		count += isMap ? Object.keys(asRecord(value) ?? {}).length : 1;
	}
	return count;
}

// ------------------------------------------------------------------------------------------ words

export function formatWindow(window: MaintenanceWindow): string {
	const days =
		window.days.length === 7
			? 'Every day'
			: window.days.map((day) => weekdayLabel(day, true)).join(', ');
	const hours = Math.floor(window.length_minutes / 60);
	const minutes = window.length_minutes % 60;
	const length = [hours > 0 ? `${hours} h` : '', minutes > 0 ? `${minutes} min` : '']
		.filter((part) => part !== '')
		.join(' ');
	return `${days} from ${formatMinuteOfDay(window.start_minute)} for ${length}`;
}

/** What the server says about a policy that would do less than it seems to (`WU-119`). */
export function updateWarningText(warning: WindowsUpdateWarning): string {
	switch (warning) {
		case 'no_window':
			return 'It patches but has no maintenance window, so nothing would install by policy, and Windows goes on updating by itself.';
		case 'no_restart_in_window':
			return 'No window is long enough for the restart notice, so a PC that somebody uses would never be restarted.';
		case 'one_install_per_window':
			return 'The windows are short: after a restart, nothing more would install until the next one.';
		case 'never_restarts':
			return 'It never restarts a PC, so updates that need a restart would stay unfinished.';
	}
}

/** A setting's name, for a list of findings or of compiled values. */
export function updateSettingLabel(path: string): string | null {
	if (path === 'maintenance_windows') return 'Maintenance windows';
	if (path === 'notice_message') return 'Message of the notice';
	const spec = SPEC_BY_PATH.get(path);
	if (!spec) return null;
	return spec.section === 'kinds' && path.startsWith('classifications.')
		? `Kind: ${spec.label}`
		: spec.label;
}

function valueText(path: string, value: unknown): string {
	if (path === 'maintenance_windows') {
		const windows = parseWindows(value);
		if (!windows) return 'Not readable here';
		return windows.length === 0 ? 'None' : windows.map(formatWindow).join('; ');
	}
	if (path === 'notice_message') return value === '' ? 'Standard text alone' : String(value);
	const spec = SPEC_BY_PATH.get(path);
	const option = spec?.options?.find((candidate) => candidate.value === value);
	if (option) return option.label;
	if (typeof value !== 'string' && typeof value !== 'number') return 'Not readable here';
	return spec?.unit ? `${value.toLocaleString()} ${spec.unit}` : String(value);
}

// ------------------------------------------------------------------------------------------ a compiled policy

export type UpdatePolicyRow = {
	path: string;
	label: string;
	valueText: string;
	source: ProvenanceSource;
	isOverridden: boolean;
	lock: { valueText: string; source: ProvenanceSource } | null;
	refused: Array<{ valueText: string; source: ProvenanceSource }>;
};

export type ParsedUpdatePolicy = {
	schemaVersion: string;
	ring: DeviceRing | null;
	sources: CompiledPolicySource[];
	rows: UpdatePolicyRow[];
	/** How many decisions about single updates it carries. */
	decisionCount: number;
};

/** Reads the family out of a compiled document. `null` if the document does not have it: the agent takes none. */
export function parseCompiledUpdatePolicy(
	doc: Record<string, unknown> | null | undefined
): ParsedUpdatePolicy | null {
	const root = asRecord(doc);
	const family = asRecord(asRecord(root?.families)?.[WINDOWS_UPDATE_FAMILY]);
	const settings = asRecord(family?.settings);
	if (!root || !family || !settings || typeof family.schema_version !== 'string') return null;
	const rows: UpdatePolicyRow[] = [];
	const paths = [
		...UPDATE_SETTINGS.map((spec) => spec.path),
		'maintenance_windows',
		'notice_message'
	];
	for (const path of paths) {
		const entry = at(settings, path);
		const source = parseProvenance(entry?.source);
		if (!entry || !source) continue;
		const lock = asRecord(entry.lock);
		const lockSource = parseProvenance(lock?.source);
		const refused = (Array.isArray(entry.refused) ? entry.refused : []).flatMap((item) => {
			const record = asRecord(item);
			const from = parseProvenance(record?.source);
			return record && from ? [{ valueText: valueText(path, record.value), source: from }] : [];
		});
		rows.push({
			path,
			label: updateSettingLabel(path) ?? path,
			valueText: valueText(path, entry.value),
			source,
			isOverridden: source.level !== 'builtin' || lockSource !== null || refused.length > 0,
			lock:
				lock && lockSource ? { valueText: valueText(path, lock.value), source: lockSource } : null,
			refused
		});
	}
	const sources = (Array.isArray(root.sources) ? root.sources : []).flatMap((item) => {
		const record = asRecord(item);
		const source = parseProvenance(record);
		return record?.family === WINDOWS_UPDATE_FAMILY && source
			? [{ family: WINDOWS_UPDATE_FAMILY, ...source }]
			: [];
	});
	const ring = asRecord(settings.ring)?.value;
	return {
		schemaVersion: family.schema_version,
		ring: RINGS.find((candidate) => candidate === ring) ?? null,
		sources,
		rows,
		decisionCount: Object.keys(asRecord(settings.update_decisions) ?? {}).length
	};
}
