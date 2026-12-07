/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package sqlite_test

import (
	"path/filepath"
	"testing"

	certsql "github.com/cloudflare/cfssl/certdb/sql"
	"github.com/hyperledger/fabric-ca/lib/server/db"
	"github.com/hyperledger/fabric-ca/lib/server/db/sqlite"
	"github.com/hyperledger/fabric-ca/lib/server/db/util"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"
)

const (
	certsLevel0 = "CREATE TABLE certificates (id VARCHAR(255), serial_number blob NOT NULL, authority_key_identifier blob NOT NULL, ca_label blob, status blob NOT NULL, reason int, expiry timestamp, revoked_at timestamp, pem blob NOT NULL, PRIMARY KEY(serial_number, authority_key_identifier))"
	certsLevel1 = "CREATE TABLE certificates (id VARCHAR(255), serial_number blob NOT NULL, authority_key_identifier blob NOT NULL, ca_label blob, status blob NOT NULL, reason int, expiry timestamp, revoked_at timestamp, pem blob NOT NULL, level INTEGER DEFAULT 0, PRIMARY KEY(serial_number, authority_key_identifier))"
)

// An existing database must keep its rows and become readable by cfssl's
// certdb accessor, which selects the metadata columns, after migration.
func TestMigrateCertificatesTableToLevel2(t *testing.T) {
	for _, tc := range []struct {
		name      string
		schema    string
		curLevel  int
		insertSQL string
	}{
		{"from level 0", certsLevel0, 0, "INSERT INTO certificates (id, serial_number, authority_key_identifier, ca_label, status, reason, expiry, revoked_at, pem) VALUES ('u', 'abc', 'def', 'ca', 'good', 0, '2099-01-01 00:00:00', '1970-01-01 00:00:00', 'PEM')"},
		{"from level 1", certsLevel1, 1, "INSERT INTO certificates (id, serial_number, authority_key_identifier, ca_label, status, reason, expiry, revoked_at, pem, level) VALUES ('u', 'abc', 'def', 'ca', 'good', 0, '2099-01-01 00:00:00', '1970-01-01 00:00:00', 'PEM', 1)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := sqlite.NewDB(filepath.Join(t.TempDir(), "ca.db"), "", nil)
			require.NoError(t, s.Connect())

			tx := s.SqlxDB.BeginTx()
			for _, q := range []string{
				tc.schema,
				"CREATE TABLE properties (property VARCHAR(255), value VARCHAR(256), PRIMARY KEY(property))",
				"INSERT INTO properties (property, value) VALUES ('certificate.level', '" + string(rune('0'+tc.curLevel)) + "')",
				tc.insertSQL,
			} {
				_, err := tx.Exec("setup", q)
				require.NoError(t, err, q)
			}
			require.NoError(t, tx.Commit("setup"))

			tx = s.SqlxDB.BeginTx()
			m := sqlite.NewMigrator(tx, &util.Levels{Certificate: tc.curLevel}, &util.Levels{Certificate: 2})
			require.NoError(t, m.MigrateCertificatesTable())
			require.NoError(t, m.Commit())

			var level string
			require.NoError(t, s.SqlxDB.Get("level", &level, "SELECT value FROM properties WHERE property = 'certificate.level'"))
			require.Equal(t, "2", level)

			// Idempotent: running again on the migrated table must not fail.
			tx = s.SqlxDB.BeginTx()
			m = sqlite.NewMigrator(tx, &util.Levels{Certificate: 1}, &util.Levels{Certificate: 2})
			require.NoError(t, m.MigrateCertificatesTable())
			require.NoError(t, m.Commit())

			acc := certsql.NewAccessor(s.SqlxDB.(*db.DB).DB.(*sqlx.DB))
			crs, err := acc.GetCertificate("abc", "def")
			require.NoError(t, err)
			require.Len(t, crs, 1)
			require.Equal(t, "PEM", crs[0].PEM)
		})
	}
}
