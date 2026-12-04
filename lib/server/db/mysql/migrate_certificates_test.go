/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package mysql_test

import (
	"os"
	"strings"
	"testing"

	certsql "github.com/cloudflare/cfssl/certdb/sql"
	_ "github.com/go-sql-driver/mysql"
	"github.com/hyperledger/fabric-ca/lib/server/db"
	"github.com/hyperledger/fabric-ca/lib/server/db/mysql"
	"github.com/hyperledger/fabric-ca/lib/server/db/util"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"
)

const (
	certsLevel0 = "CREATE TABLE certificates (id VARCHAR(64), serial_number varbinary(128) NOT NULL, authority_key_identifier varbinary(128) NOT NULL, ca_label varbinary(128), status varbinary(128) NOT NULL, reason int, expiry timestamp DEFAULT 0, revoked_at timestamp DEFAULT 0, pem varbinary(4096) NOT NULL, PRIMARY KEY(serial_number, authority_key_identifier)) DEFAULT CHARSET=utf8mb4 COLLATE utf8mb4_bin"
	certsLevel1 = "CREATE TABLE certificates (id VARCHAR(255), serial_number varbinary(128) NOT NULL, authority_key_identifier varbinary(128) NOT NULL, ca_label varbinary(128), status varbinary(128) NOT NULL, reason int, expiry timestamp DEFAULT 0, revoked_at timestamp DEFAULT 0, pem varbinary(8192) NOT NULL, level INTEGER DEFAULT 0, PRIMARY KEY(serial_number, authority_key_identifier)) DEFAULT CHARSET=utf8mb4 COLLATE utf8mb4_bin"
)

// Runs against a real MySQL server. Set FABRIC_CA_TEST_MYSQL to a connection string, for example
// "root:pw@tcp(127.0.0.1:3306)/fca?parseTime=true".
// The test drops and recreates the tables "certificates" and "properties" in that database.
func TestMigrateCertificatesTableToLevel2(t *testing.T) {
	dsn := os.Getenv("FABRIC_CA_TEST_MYSQL")
	if dsn == "" {
		t.Skip("FABRIC_CA_TEST_MYSQL is not set")
	}
	sqlxDB, err := sqlx.Connect("mysql", dsn)
	require.NoError(t, err)
	defer sqlxDB.Close()
	fdb := db.New(sqlxDB, "", nil)

	for _, tc := range []struct {
		name     string
		schema   string
		curLevel int
		level    string
		cols     string
	}{
		{"from level 0", certsLevel0, 0, "0", ""},
		{"from level 1", certsLevel1, 1, "1", ", level"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := fdb.BeginTx()
			for _, q := range []string{
				"DROP TABLE IF EXISTS certificates",
				"DROP TABLE IF EXISTS properties",
				tc.schema,
				"CREATE TABLE properties (property VARCHAR(255), value VARCHAR(256), PRIMARY KEY(property))",
				"INSERT INTO properties (property, value) VALUES ('certificate.level', '" + tc.level + "')",
				"INSERT INTO certificates (id, serial_number, authority_key_identifier, ca_label, status, reason, expiry, revoked_at, pem" + tc.cols + ") VALUES ('u', 'abc', 'def', 'ca', 'good', 0, '2030-01-01 00:00:00', '2000-01-01 00:00:00', 'PEM'" + map[bool]string{true: ", 1", false: ""}[tc.cols != ""] + ")",
			} {
				_, err := tx.Exec("setup", q)
				require.NoError(t, err, q)
			}
			require.NoError(t, tx.Commit("setup"))

			for i := 0; i < 2; i++ { // the second run must be a no-op
				tx = fdb.BeginTx()
				m := mysql.NewMigrator(tx, &util.Levels{Certificate: tc.curLevel}, &util.Levels{Certificate: 2})
				require.NoError(t, m.MigrateCertificatesTable())
				require.NoError(t, m.Commit())
			}

			// An ML-DSA-87 certificate is larger than 8192 bytes.
			bigPEM := strings.Repeat("A", 12000)
			_, err = sqlxDB.Exec("UPDATE certificates SET pem = ? WHERE id = 'u'", bigPEM)
			require.NoError(t, err)
			var colType string
			require.NoError(t, sqlxDB.Get(&colType, "SELECT DATA_TYPE FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'certificates' AND column_name = 'pem'"))
			require.Equal(t, "mediumblob", strings.ToLower(colType))

			var level string
			require.NoError(t, fdb.Get("level", &level, "SELECT value FROM properties WHERE property = 'certificate.level'"))
			require.Equal(t, "2", level)

			crs, err := certsql.NewAccessor(sqlxDB).GetCertificate("abc", "def")
			require.NoError(t, err)
			require.Len(t, crs, 1)
			require.Equal(t, bigPEM, crs[0].PEM)
		})
	}
}
