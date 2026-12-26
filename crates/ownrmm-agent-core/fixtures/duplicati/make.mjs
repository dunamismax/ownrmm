// Writes the databases that the tests of `backup` read (docs/spec/backup-monitoring.md). They are made by SQLite itself,
// through Node's own module, with the tables of Duplicati's published picture (S-2) and made-up jobs. Nothing in them
// comes from a real installation, and every secret in them is invented.
//
//   node crates/ownrmm-agent-core/fixtures/duplicati/make.mjs
//
// Another version of SQLite writes other bytes with the same content, so the files are kept and not compared.
import { DatabaseSync } from 'node:sqlite';
import { copyFileSync, existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const work = mkdtempSync(join(tmpdir(), 'ownrmm-duplicati-'));
const folder = 'C:\\ProgramData\\Duplicati';

/** Makes a database in the work folder and copies it here, with its log if it has one. */
function make(name, pragmas, fill) {
	const path = join(work, name);
	const db = new DatabaseSync(path);
	for (const pragma of pragmas) db.exec(`PRAGMA ${pragma}`);
	fill(db);
	for (const end of ['', '-wal']) {
		rmSync(join(here, name + end), { force: true });
		if (existsSync(path + end)) copyFileSync(path + end, join(here, name + end));
	}
	db.close();
}

const result = (operation, word, begin, end, more = {}) =>
	JSON.stringify(
		{
			DeletedFiles: 0,
			ExaminedFiles: 1204,
			CompactResults: { MainOperation: 'Compact', ParsedResult: 'Fatal', EndTime: '2001-01-01T00:00:00Z' },
			MainOperation: operation,
			ParsedResult: word,
			Dryrun: false,
			PartialBackup: false,
			Interrupted: false,
			EndTime: end,
			BeginTime: begin,
			Duration: '00:00:00',
			Messages: ['Backup of "C:\\Users\\hunter-jane\\Documents\\payroll-zebra.xlsx" done'],
			BackendStatistics: { KnownFileSize: 123456789012, Average: 1.5 },
			...more
		},
		null,
		2
	);

function serverTables(db, version) {
	db.exec(`
		CREATE TABLE "Version" ("ID" INTEGER PRIMARY KEY, "Version" INTEGER NOT NULL);
		CREATE TABLE "Backup" ("ID" INTEGER PRIMARY KEY AUTOINCREMENT, "Name" TEXT NOT NULL, "Description" TEXT,
			"Tags" TEXT NOT NULL, "TargetURL" TEXT NOT NULL, "DBPath" TEXT NOT NULL);
		CREATE TABLE "Metadata" ("BackupID" INTEGER NOT NULL, "Name" TEXT NOT NULL, "Value" TEXT NOT NULL);
		CREATE TABLE "Option" ("BackupID" INTEGER NOT NULL, "Filter" TEXT NOT NULL, "Name" TEXT NOT NULL,
			"Value" TEXT NOT NULL);
		CREATE TABLE "Source" ("BackupID" INTEGER NOT NULL, "Path" TEXT NOT NULL);
		CREATE TABLE "Filter" ("BackupID" INTEGER NOT NULL, "Order" INTEGER, "Include" INTEGER, "Expression" TEXT);
		CREATE TABLE "Log" ("BackupID" INTEGER, "Description" TEXT, "Start" INTEGER, "Finish" INTEGER, "Result" TEXT,
			"SuggestedIcon" TEXT);
		CREATE TABLE "ErrorLog" ("BackupID" INTEGER, "Message" TEXT, "Exception" TEXT, "Timestamp" INTEGER);
		CREATE TABLE "Notification" ("ID" INTEGER PRIMARY KEY, "Type" TEXT, "Title" TEXT, "Message" TEXT,
			"Exception" TEXT, "BackupID" TEXT, "Action" TEXT, "Timestamp" INTEGER);
	`);
	db.prepare('INSERT INTO "Version" ("Version") VALUES (?)').run(version);
}

make('Duplicati-server.sqlite', ['page_size=4096', 'journal_mode=DELETE'], (db) => {
	serverTables(db, 12);
	const job = db.prepare(
		'INSERT INTO "Backup" ("ID","Name","Description","Tags","TargetURL","DBPath") VALUES (?,?,?,?,?,?)'
	);
	const url = 'b2://zebra-bucket/pc?auth-username=K00zebraKeyId&auth-password=K00zebraApplicationKey';
	const meta = db.prepare('INSERT INTO "Metadata" VALUES (?,?,?)');
	const all = (id, of) => {
		meta.run(id, 'SourceFilesSize', '1836088751');
		for (const [name, value] of Object.entries(of)) meta.run(id, name, value);
	};
	// 1: a good run, and an old error beside it. The address is long, so that the row has a page of its own.
	// Version 2.4 notes the bare name of the database, and older ones the whole path.
	job.run(1, 'Office to B2', 'zebra description', '', url + '&x=' + 'Zebra'.repeat(1200), 'GOODGOOD.sqlite');
	all(1, {
		LastBackupStarted: '20261220T010000Z',
		LastBackupFinished: '20261220T010307Z',
		LastBackupDuration: '00:03:07.3835855',
		LastErrorDate: '20261101T000000Z',
		LastErrorMessage: 'The operation has timed out'
	});
	// 2: a failed one. The text holds what must not leave the PC.
	job.run(2, 'Server nightly', '', '', url, `${folder}\\FAILFAIL.sqlite`);
	all(2, {
		LastBackupStarted: '20261218T010000Z',
		LastBackupFinished: '20261218T010500Z',
		LastBackupDuration: '00:05:00',
		LastErrorDate: '20261220T010010Z',
		LastErrorMessage: `Failed to connect to ${url}: password zebra-hunter2 rejected for "C:\\Users\\hunter-jane\\Desktop"`
	});
	// 3: it says that it finished, and its database is in another folder.
	job.run(3, 'Elsewhere', '', '', url, 'D:\\zebra\\OTHER.sqlite');
	all(3, { LastBackupStarted: '20261220T020000Z', LastBackupFinished: '20261220T020100Z' });
	// 4: never ran. 5: its name is an address.
	job.run(4, 'New one', '', '', url, `${folder}\\NOTTHERE.sqlite`);
	job.run(5, url, '', '', url, `${folder}\\LOGGED.sqlite`);
	all(5, { LastBackupStarted: '20261220T030000Z', LastBackupFinished: '20261220T030200Z' });
	const option = db.prepare('INSERT INTO "Option" VALUES (?,?,?,?)');
	for (let id = 1; id <= 5; id++) option.run(id, '', 'passphrase', 'zebra-passphrase-correct-horse');
	db.prepare('INSERT INTO "Source" VALUES (1, ?)').run('C:\\Users\\hunter-jane\\Documents\\');
	db.prepare('INSERT INTO "ErrorLog" VALUES (2, ?, ?, 1)').run('zebra-hunter2', 'zebra-hunter2');
});

// The tables as version 2.4.1.2 makes them (seen on a lab PC, 2026-12-26). A run notes that it begins, and its result
// names it.
const LOG_TABLE = `CREATE TABLE "Operation" ("ID" INTEGER PRIMARY KEY, "Description" TEXT NOT NULL,
	"Timestamp" INTEGER NOT NULL);
	CREATE TABLE "LogData" ("ID" INTEGER PRIMARY KEY, "OperationID" INTEGER NOT NULL,
	"Timestamp" INTEGER NOT NULL, "Type" TEXT NOT NULL, "Message" TEXT NOT NULL, "Exception" TEXT NULL)`;
const begin = (db, operation, at) =>
	db.prepare('INSERT INTO "Operation" ("Description","Timestamp") VALUES (?,?)').run(operation, Date.parse(at) / 1000)
		.lastInsertRowid;
const log = (db, message, type = 'Result') => {
	const { MainOperation, BeginTime } = type === 'Result' ? JSON.parse(message) : {};
	const run = MainOperation ? begin(db, MainOperation, (BeginTime ?? '2026-12-20T06:00:00Z').slice(0, 19) + 'Z') : 1;
	db.prepare('INSERT INTO "LogData" ("OperationID","Timestamp","Type","Message") VALUES (?,1,?,?)').run(run, type, message);
};

make('GOODGOOD.sqlite', ['page_size=1024', 'journal_mode=DELETE'], (db) => {
	db.exec(LOG_TABLE);
	log(db, result('Backup', 'Success', '2026-12-19T01:00:00Z', '2026-12-19T01:03:00.5Z'));
	log(db, 'zebra: not a result', 'Warning');
	log(db, result('Backup', 'Success', '2026-12-20T01:00:00.1Z', '2026-12-20T01:03:07.4835855Z'));
	log(db, result('Restore', 'Fatal', '2026-12-20T05:00:00Z', '2026-12-20T05:00:07Z'));
});

make('FAILFAIL.sqlite', ['page_size=4096', 'journal_mode=DELETE'], (db) => {
	db.exec(LOG_TABLE);
	log(db, result('Backup', 'Warning', '2026-12-18T01:00:00Z', '2026-12-18T01:05:00Z'));
});

// The newest result is only in the write-ahead log.
make('LOGGED.sqlite', ['page_size=1024', 'journal_mode=WAL', 'wal_autocheckpoint=0'], (db) => {
	db.exec(LOG_TABLE);
	log(db, result('Backup', 'Success', '2026-12-19T03:00:00Z', '2026-12-19T03:02:00Z'));
	db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
	log(db, result('Backup', 'Error', '2026-12-20T03:00:00Z', '2026-12-20T03:02:00Z', { Errors: ['x'.repeat(5000)] }));
});

// A result with many messages of another kind after it, and one with many results of another operation after it.
const good = result('Backup', 'Success', '2026-12-20T01:00:00Z', '2026-12-20T01:03:00Z');
make('MESSAGES.sqlite', ['page_size=512', 'journal_mode=DELETE'], (db) => {
	db.exec(LOG_TABLE);
	db.exec('BEGIN');
	log(db, good);
	for (let n = 0; n < 300; n++) log(db, 'm', 'Message');
	db.exec('COMMIT');
});
make('RESTORES.sqlite', ['page_size=1024', 'journal_mode=DELETE'], (db) => {
	db.exec(LOG_TABLE);
	db.exec('BEGIN');
	log(db, good);
	for (let n = 0; n < 64; n++) log(db, '{"MainOperation":"Restore"}');
	db.exec('COMMIT');
});

// A good run, and after it one that began and never ended. The metadata of such a job stay those of the good one.
make('BEGUN.sqlite', ['page_size=4096', 'journal_mode=WAL', 'wal_autocheckpoint=0'], (db) => {
	db.exec(LOG_TABLE);
	log(db, result('Backup', 'Success', '2026-12-20T01:00:00.1Z', '2026-12-20T01:03:07.4835855Z'));
	db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
	begin(db, 'Backup', '2026-12-20T02:00:00Z');
});
// A dry run: it began, and has no result. The metadata say that it ended.
make('DRYDRY.sqlite', ['page_size=4096', 'journal_mode=DELETE'], (db) => {
	db.exec(LOG_TABLE);
	log(db, result('Backup', 'Success', '2026-12-19T01:00:00Z', '2026-12-19T01:03:00Z'));
	begin(db, 'Backup', '2026-12-20T01:00:00Z');
});

// A result of another operation, and an old one of a backup, that name the number of a backup that goes on.
make('MISLED.sqlite', ['page_size=4096', 'journal_mode=DELETE'], (db) => {
	db.exec(LOG_TABLE);
	log(db, result('Backup', 'Success', '2026-12-20T01:00:00.1Z', '2026-12-20T01:03:07.4835855Z'));
	const run = begin(db, 'Backup', '2026-12-20T02:00:00Z');
	const row = db.prepare('INSERT INTO "LogData" ("OperationID","Timestamp","Type","Message") VALUES (?,1,?,?)');
	row.run(run, 'Result', result('Compact', 'Success', '2026-12-20T02:00:01Z', '2026-12-20T02:00:02Z'));
	row.run(run, 'Result', result('Backup', 'Success', '2026-12-20T01:00:00.1Z', '2026-12-20T01:03:07.4835855Z'));
});

// Many rows on small pages: a tree of several levels, rows on more pages than one, a column that came later.
make('TREE.sqlite', ['page_size=512', 'journal_mode=DELETE'], (db) => {
	db.exec('CREATE TABLE "Rows" (a INTEGER PRIMARY KEY, b TEXT, c INTEGER)');
	const row = db.prepare('INSERT INTO "Rows" VALUES (?,?,?)');
	db.exec('BEGIN');
	for (let n = 1; n <= 600; n++) row.run(n * 3, 'r'.repeat(n % 97 === 0 ? 2000 : n % 40), (n - 300) * 7 ** (n % 12));
	db.exec('COMMIT');
	db.exec('ALTER TABLE "Rows" ADD COLUMN d TEXT');
	row.finalize?.();
	db.prepare('INSERT INTO "Rows" VALUES (?,?,?,?)').run(5000, 'last', -1, 'later');
});
rmSync(work, { recursive: true });
console.log('SQLite', new DatabaseSync(':memory:').prepare('SELECT sqlite_version() AS v').get().v);
