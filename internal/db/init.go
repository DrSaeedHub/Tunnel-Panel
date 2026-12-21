package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/sageparadax/Tunnel-Panel/internal/i18n"
	"github.com/sageparadax/Tunnel-Panel/internal/model"
)

// dbex is the subset of *sql.DB and *sql.Tx that initialisation needs, so the
// same helpers run inside Init's transaction or standalone against a pool in
// tests without changing their signatures.
type dbex interface {
	ExecContext(context.Context, string, ...interface{}) (sql.Result, error)
	QueryContext(context.Context, string, ...interface{}) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...interface{}) *sql.Row
	PrepareContext(context.Context, string) (*sql.Stmt, error)
}

// Init creates the schema and applies the seeds in a single transaction, so a
// partial upgrade never leaves the database half-migrated. It is safe to call
// on a fresh database and on an existing one, and safe to call repeatedly: every
// table is created IF NOT EXISTS, every index is guarded, and every seed is
// written with ON CONFLICT DO NOTHING.
func Init(ctx context.Context, d *DB) error {
	tx, err := d.Write.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning initialisation transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once the commit succeeds

	if err := createLookupTables(ctx, tx); err != nil {
		return err
	}
	for _, stmt := range entityDDL {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("applying schema: %w\nstatement: %s", err, stmt)
		}
	}
	if err := applyColumnAdditions(ctx, tx); err != nil {
		return err
	}
	if err := recordSchemaVersion(ctx, tx); err != nil {
		return err
	}
	if err := seedLookups(ctx, tx); err != nil {
		return err
	}
	if err := seedAddressPools(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing initialisation: %w", err)
	}
	// The WAL sidecars only exist after the first write, so harden now that
	// initialisation has certainly written something.
	return d.Harden()
}

// createLookupTables generates the DDL for every lookup table declared in
// internal/model, so the shape of a lookup table is defined in exactly one
// place and a new one needs no hand-written SQL.
func createLookupTables(ctx context.Context, x dbex) error {
	for _, t := range model.LookupTables() {
		stmt := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	%s        INTEGER PRIMARY KEY,
	%s        TEXT    NOT NULL,
	SortOrder   INTEGER NOT NULL DEFAULT 0,
	IsActive    INTEGER NOT NULL DEFAULT 1,
	CreatedDate TEXT    NOT NULL,
	UpdatedDate TEXT    NOT NULL,
	IsDeleted   INTEGER NOT NULL DEFAULT 0
)`, t.Name, t.IDColumn(), t.TitleColumn())
		if _, err := x.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("creating lookup table %s: %w", t.Name, err)
		}
		idx := fmt.Sprintf(`CREATE UNIQUE INDEX IF NOT EXISTS UX_%s_Title ON %s (%s)`,
			t.Name, t.Name, t.TitleColumn())
		if _, err := x.ExecContext(ctx, idx); err != nil {
			return fmt.Errorf("indexing lookup table %s: %w", t.Name, err)
		}
	}
	return nil
}

// seedLookups inserts every declared lookup value. A row an operator has
// renamed or deactivated keeps its customisation, because the conflict clause
// does nothing rather than overwriting.
func seedLookups(ctx context.Context, x dbex) error {
	now := model.NowUTC()
	for _, t := range model.LookupTables() {
		stmt := fmt.Sprintf(
			`INSERT INTO %s (%s, %s, SortOrder, IsActive, CreatedDate, UpdatedDate, IsDeleted)
			 VALUES (?, ?, ?, 1, ?, ?, 0)
			 ON CONFLICT (%s) DO NOTHING`,
			t.Name, t.IDColumn(), t.TitleColumn(), t.IDColumn())
		prepared, err := x.PrepareContext(ctx, stmt)
		if err != nil {
			return fmt.Errorf("preparing seed statement for %s: %w", t.Name, err)
		}
		for _, v := range t.Values {
			// SortOrder mirrors the identifier, so the natural display order is
			// the declared order without a second thing to keep in sync.
			if _, err := prepared.ExecContext(ctx, v.ID, v.Title, v.ID, now, now); err != nil {
				return fmt.Errorf("seeding %s.%d (%s): %w", t.Name, v.ID, v.Title, err)
			}
		}
		if err := prepared.Close(); err != nil {
			return fmt.Errorf("closing seed statement for %s: %w", t.Name, err)
		}
	}
	return nil
}

// seededPool is one of the four AddressPool rows of §6. They carry fixed
// identifiers for the same reason lookup rows do: the conflict clause needs a
// stable key to match on, so re-seeding never duplicates them.
type seededPool struct {
	id            int64
	title         string
	cidr          string
	prefixLength  int64
	isPublicRange bool
	isEnabled     bool
	description   string
}

// SeededPools are the pools created on every startup (§6).
//
// The two legacy pools are real, globally routable blocks that the script this
// panel replaces used as if they were private. Using them is address squatting
// and blackholes those destinations from this server, so they ship disabled and
// flagged, kept only so tunnels created by that script can be adopted.
//
// Their titles and descriptions are stored in English and marked with i18n.N:
// the Pools screen says them in the operator's language for as long as the
// stored text is still what was seeded, and shows an operator's own wording
// exactly as it was written.
var SeededPools = []seededPool{
	{
		id: 10, title: i18n.N("Private 172.17.0.0/16"), cidr: "172.17.0.0/16", prefixLength: 30,
		isPublicRange: false, isEnabled: true,
		description: i18n.N("Default RFC 1918 range. Matches the range the legacy install script used by " +
			"default."),
	},
	{
		id: 20, title: i18n.N("Private 10.10.0.0/16"), cidr: "10.10.0.0/16", prefixLength: 30,
		isPublicRange: false, isEnabled: true,
		description: i18n.N("Alternative RFC 1918 range, for installations where 172.17.0.0/16 is already " +
			"in use."),
	},
	{
		id: 30, title: i18n.N("Legacy 109.194.0.0/16"), cidr: "109.194.0.0/16", prefixLength: 30,
		isPublicRange: true, isEnabled: false,
		description: i18n.N("Compatibility only. This is a globally routable block: assigning it to a " +
			"tunnel squats on someone else's address space and blackholes those destinations from this " +
			"server. Enable only to adopt tunnels that already use it."),
	},
	{
		id: 40, title: i18n.N("Legacy 87.107.0.0/16"), cidr: "87.107.0.0/16", prefixLength: 30,
		isPublicRange: true, isEnabled: false,
		description: i18n.N("Compatibility only. This is a globally routable block: assigning it to a " +
			"tunnel squats on someone else's address space and blackholes those destinations from this " +
			"server. Enable only to adopt tunnels that already use it."),
	},
}

// IsSeededPoolText reports whether text is one of the titles or descriptions
// the pools are seeded with. Only those are said in the operator's language;
// a pool an operator named, or renamed, keeps the words they chose, even when
// they happen to match a sentence said somewhere else.
func IsSeededPoolText(text string) bool {
	for _, p := range SeededPools {
		if text == p.title || text == p.description {
			return true
		}
	}
	return false
}

func seedAddressPools(ctx context.Context, x dbex) error {
	now := model.NowUTC()
	const stmt = `
		INSERT INTO AddressPool
			(AddressPoolID, AddressPoolTitle, Cidr, PrefixLength, IsPublicRange, IsEnabled,
			 Description, CreatedDate, UpdatedDate, IsDeleted)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
		ON CONFLICT (AddressPoolID) DO NOTHING`
	prepared, err := x.PrepareContext(ctx, stmt)
	if err != nil {
		return fmt.Errorf("preparing pool seed statement: %w", err)
	}
	defer prepared.Close() //nolint:errcheck // no-op once the inserts succeed

	for _, p := range SeededPools {
		if _, err := prepared.ExecContext(ctx, p.id, p.title, p.cidr, p.prefixLength,
			boolToInt(p.isPublicRange), boolToInt(p.isEnabled), p.description, now, now); err != nil {
			return fmt.Errorf("seeding address pool %s: %w", p.cidr, err)
		}
	}
	return nil
}

// columnAddition is one column added to an existing table after its initial
// release. CREATE TABLE IF NOT EXISTS never touches a table that already
// exists, so a column added straight to entityDDL would silently never reach
// an installation whose table predates it — every query mentioning the new
// column would fail on it forever. Listing it here instead gets it added on
// the next startup.
type columnAddition struct {
	table  string
	column string
	ddl    string // the column definition, e.g. "TEXT"
}

var columnAdditions = []columnAddition{
	{"Tunnel", "DisplayName", "TEXT"},

	// ERSPAN and BareUDP tunnel attributes. Every one is optional and only set
	// for the tunnel type that carries it, so an installation that predates them
	// reads NULL and behaves exactly as it did.
	{"Tunnel", "ErspanVersion", "INTEGER"},
	{"Tunnel", "ErspanIndex", "INTEGER"},
	{"Tunnel", "ErspanDirection", "TEXT"},
	{"Tunnel", "ErspanHardwareID", "INTEGER"},
	{"Tunnel", "BareUDPPort", "INTEGER"},
	{"Tunnel", "BareUDPSrcPort", "INTEGER"},
	{"Tunnel", "BareUDPEtherType", "TEXT"},

	// Monitoring a forwarding rule's destinations. Every one is optional and
	// inherits from the rule, which inherits from the panel-wide setting, so
	// an installation that predates them behaves exactly as it did.
	{"RouteRule", "IsMonitorEnabled", "INTEGER"},
	{"RouteRule", "MonitorModeID", "INTEGER"},
	{"RouteRule", "MonitorIntervalSeconds", "REAL"},
	{"RouteRule", "MonitorTimeoutSeconds", "REAL"},
	{"RouteRule", "MonitorFailureThreshold", "INTEGER"},
	{"RouteRule", "MonitorRecoveryThreshold", "INTEGER"},
	{"RouteDestination", "IsMonitorEnabled", "INTEGER"},
	{"RouteDestination", "MonitorPort", "INTEGER"},
	{"RouteDestination", "MonitorIntervalSeconds", "REAL"},
	{"RouteDestination", "MonitorTimeoutSeconds", "REAL"},
	{"RouteDestination", "MonitorFailureThreshold", "INTEGER"},
	{"RouteDestination", "MonitorRecoveryThreshold", "INTEGER"},
	// NOT NULL with a default is safe to add to an existing table: SQLite
	// fills the existing rows with it.
	{"RouteDestination", "IsSuppressed", "INTEGER NOT NULL DEFAULT 0"},

	// Which direction a traffic limit counts. Both is 10, which is what every
	// limit created before the column meant.
	{"TrafficQuota", "DirectionID", "INTEGER NOT NULL DEFAULT 10"},
}

// applyColumnAdditions adds every column in columnAdditions that is missing
// from its table, inside the caller's transaction.
func applyColumnAdditions(ctx context.Context, x dbex) error {
	for _, c := range columnAdditions {
		has, err := hasColumn(ctx, x, c.table, c.column)
		if err != nil {
			return fmt.Errorf("checking for %s.%s: %w", c.table, c.column, err)
		}
		if has {
			continue
		}
		stmt := fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, c.table, c.column, c.ddl)
		if _, err := x.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("adding %s.%s: %w", c.table, c.column, err)
		}
	}
	return nil
}

// hasColumn reports whether table already has the given column.
func hasColumn(ctx context.Context, x dbex, table, column string) (bool, error) {
	rows, err := x.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false, fmt.Errorf("reading the columns of %s: %w", table, err)
	}
	defer rows.Close()

	for rows.Next() {
		var cid, notNull, pk int
		var name, ctype string
		var dfltValue any
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dfltValue, &pk); err != nil {
			return false, fmt.Errorf("reading a column of %s: %w", table, err)
		}
		if strings.EqualFold(name, column) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// recordSchemaVersion writes the single SchemaVersion row, advancing it when
// this build is newer than what the file records.
func recordSchemaVersion(ctx context.Context, x dbex) error {
	now := model.NowUTC()
	if _, err := x.ExecContext(ctx,
		`INSERT INTO SchemaVersion (SchemaVersionID, Version, AppliedDate)
		 VALUES (1, ?, ?)
		 ON CONFLICT (SchemaVersionID) DO UPDATE SET
			Version     = excluded.Version,
			AppliedDate = excluded.AppliedDate
		 WHERE excluded.Version > SchemaVersion.Version`,
		SchemaVersion, now); err != nil {
		return fmt.Errorf("recording schema version: %w", err)
	}
	return nil
}

// CurrentSchemaVersion reads the recorded structural schema version.
func CurrentSchemaVersion(ctx context.Context, d *DB) (int, error) {
	var v int
	err := d.Read.QueryRowContext(ctx, `SELECT Version FROM SchemaVersion WHERE SchemaVersionID = 1`).Scan(&v)
	if err != nil {
		return -1, err
	}
	return v, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
