/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package mysql

import (
	"strings"

	mysqldrv "github.com/go-sql-driver/mysql"

	"github.com/cloudflare/cfssl/log"
	"github.com/hyperledger/fabric-ca/lib/server/db"
	"github.com/hyperledger/fabric-ca/lib/server/db/util"
	"github.com/hyperledger/fabric-ca/lib/server/user"
	"github.com/pkg/errors"
)

// Migrator defines migrator
type Migrator struct {
	Tx        db.FabricCATx
	CurLevels *util.Levels
	SrvLevels *util.Levels
}

// NewMigrator returns a migrator instance
func NewMigrator(tx db.FabricCATx, curLevels, srvLevels *util.Levels) *Migrator {
	return &Migrator{
		Tx:        tx,
		CurLevels: curLevels,
		SrvLevels: srvLevels,
	}
}

// MigrateUsersTable is responsible for migrating users table
func (m *Migrator) MigrateUsersTable() error {
	tx := m.Tx
	const funcName = "MigrateUsersTable"

	// Future schema updates should add to the logic below to handle other levels
	switch m.CurLevels.Identity {
	case 0:
		log.Debug("Upgrade identity table to level 1")
		_, err := tx.Exec(funcName, "ALTER TABLE users MODIFY id VARCHAR(255), MODIFY type VARCHAR(256), MODIFY affiliation VARCHAR(1024)")
		if err != nil {
			return err
		}
		_, err = tx.Exec(funcName, "ALTER TABLE users MODIFY attributes TEXT")
		if err != nil {
			return err
		}
		_, err = tx.Exec(funcName, "ALTER TABLE users ADD COLUMN level INTEGER DEFAULT 0 AFTER max_enrollments")
		if err != nil && !strings.Contains(err.Error(), "1060") { // Already using the latest schema
			return err
		}
		fallthrough

	case 1:
		log.Debug("Upgrade identity table to level 2")
		_, err := tx.Exec(funcName, "ALTER TABLE users ADD COLUMN incorrect_password_attempts INTEGER DEFAULT 0 AFTER level")
		if err != nil && !strings.Contains(err.Error(), "1060") { // Already using the latest schema
			return err
		}
		fallthrough

	default:
		users, err := user.GetUserLessThanLevel(tx, m.SrvLevels.Identity)
		if err != nil {
			return err
		}

		for _, u := range users {
			err := u.Migrate(tx)
			if err != nil {
				return err
			}
		}

		_, err = tx.Exec(funcName, tx.Rebind("UPDATE properties SET value = ? WHERE (property = 'identity.level')"), m.SrvLevels.Identity)
		if err != nil {
			return err
		}

		return nil
	}
}

// MigrateCertificatesTable is responsible for migrating certificates table
func (m *Migrator) MigrateCertificatesTable() error {
	tx := m.Tx
	const funcName = "MigrateCertificatesTable"

	// Future schema updates should add to the logic below to handle other levels
	switch m.CurLevels.Certificate {
	case 0:
		log.Debug("Upgrade certificates table to level 1")
		_, err := tx.Exec(funcName, "ALTER TABLE certificates ADD COLUMN level INTEGER DEFAULT 0 AFTER pem")
		if err != nil && !isDuplicateColumn(err) { // Already using the latest schema
			return err
		}
		_, err = tx.Exec(funcName, "ALTER TABLE certificates MODIFY id VARCHAR(255)")
		if err != nil {
			return err
		}
		fallthrough

	case 1:
		log.Debug("Upgrade certificates table to level 2")
		_, err := tx.Exec(funcName, "ALTER TABLE certificates MODIFY pem MEDIUMBLOB NOT NULL")
		if err != nil {
			return err
		}
		// MySQL DDL commits implicitly, so a rollback cannot undo these statements.
		// The level stays 1 after a failure, and a new run repeats them safely.
		// Columns used by cfssl certdb records.
		for _, col := range []string{
			"issued_at timestamp NULL DEFAULT NULL", "not_before timestamp NULL DEFAULT NULL",
			"metadata LONGTEXT", "sans LONGTEXT", "common_name TEXT",
		} {
			_, err = tx.Exec(funcName, "ALTER TABLE certificates ADD COLUMN "+col)
			if err != nil && !isDuplicateColumn(err) {
				return err
			}
		}
		fallthrough

	default:
		_, err := tx.Exec(funcName, tx.Rebind("UPDATE properties SET value = ? WHERE (property = 'certificate.level')"), m.SrvLevels.Certificate)
		if err != nil {
			return err
		}
		return nil
	}
}

// MigrateAffiliationsTable is responsible for migrating affiliations table
func (m *Migrator) MigrateAffiliationsTable() error {
	tx := m.Tx
	const funcName = "MigrateAffiliationsTable"

	// Future schema updates should add to the logic below to handle other levels
	switch m.CurLevels.Affiliation {
	case 0:
		log.Debug("Upgrade affiliations table to level 1")
		_, err := tx.Exec(funcName, "ALTER TABLE affiliations ADD COLUMN level INTEGER DEFAULT 0 AFTER prekey")
		if err != nil && !strings.Contains(err.Error(), "1060") { // Already using the latest schema
			return err
		}
		_, err = tx.Exec(funcName, "ALTER TABLE affiliations DROP INDEX name;")
		if err != nil && !strings.Contains(err.Error(), "Error 1091") { // Indicates that index not found
			return err
		}
		_, err = tx.Exec(funcName, "ALTER TABLE affiliations ADD COLUMN id INT NOT NULL PRIMARY KEY AUTO_INCREMENT FIRST")
		if err != nil && !strings.Contains(err.Error(), "1060") { // Already using the latest schema
			return err
		}
		_, err = tx.Exec(funcName, "ALTER TABLE affiliations MODIFY name VARCHAR(1024), MODIFY prekey VARCHAR(1024)")
		if err != nil {
			return err
		}
		_, err = tx.Exec(funcName, "ALTER TABLE affiliations ADD INDEX name_index (name)")
		if err != nil && !strings.Contains(err.Error(), "Error 1061") { // Error 1061: Duplicate key name, index already exists
			return err
		}
		fallthrough

	default:
		_, err := tx.Exec(funcName, tx.Rebind("UPDATE properties SET value = ? WHERE (property = 'affiliation.level')"), m.SrvLevels.Affiliation)
		if err != nil {
			return err
		}

		return nil
	}
}

// MigrateCredentialsTable is responsible for migrating credentials table
func (m *Migrator) MigrateCredentialsTable() error {
	_, err := m.Tx.Exec("MigrateCredentialsTable", m.Tx.Rebind("UPDATE properties SET value = ? WHERE (property = 'credential.level')"), m.SrvLevels.Credential)
	return err
}

// MigrateRAInfoTable is responsible for migrating rainfo table
func (m *Migrator) MigrateRAInfoTable() error {
	_, err := m.Tx.Exec("MigrateRAInfoTable", m.Tx.Rebind("UPDATE properties SET value = ? WHERE (property = 'rcinfo.level')"), m.SrvLevels.RAInfo)
	return err
}

// MigrateNoncesTable is responsible for migrating nonces table
func (m *Migrator) MigrateNoncesTable() error {
	_, err := m.Tx.Exec("MigrateNoncesTable", m.Tx.Rebind("UPDATE properties SET value = ? WHERE (property = 'nonce.level')"), m.SrvLevels.Nonce)
	return err
}

// Rollback is responsible for rollback transaction if an error is encountered
func (m *Migrator) Rollback() error {
	err := m.Tx.Rollback("Migration")
	if err != nil {
		log.Errorf("Error encountered while rolling back database migration changes: %s", err)
		return err
	}
	return nil
}

// Commit is responsible for committing the migration db transcation
func (m *Migrator) Commit() error {
	err := m.Tx.Commit("Migration")
	if err != nil {
		return errors.Wrap(err, "Error encountered while committing database migration changes")
	}
	return nil
}

// isDuplicateColumn reports whether err is MySQL error 1060 (duplicate column name).
func isDuplicateColumn(err error) bool {
	var me *mysqldrv.MySQLError
	return errors.As(err, &me) && me.Number == 1060
}
