/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package db

import (
	"fmt"

	"github.com/cloudflare/cfssl/log"
	"github.com/hyperledger/fabric-ca/lib/server/db/util"
)

//go:generate counterfeiter -o mocks/migrator.go -fake-name Migrator . Migrator

// Migrator is the interface that defines a migrator
type Migrator interface {
	MigrateUsersTable() error
	MigrateCertificatesTable() error
	MigrateAffiliationsTable() error
	MigrateCredentialsTable() error
	MigrateRAInfoTable() error
	MigrateNoncesTable() error
	Rollback() error
	Commit() error
}

// Migrate updates the database tables to use the latest schema and does
// data migration if needed
func Migrate(migrator Migrator, currentLevels, srvLevels *util.Levels) error {
	if currentLevels.Identity < srvLevels.Identity {
		log.Debug("Migrating users table...")
		err := migrator.MigrateUsersTable()
		if err != nil {
			log.Errorf("Error encountered while migrating users table, rolling back changes: %s", err)
			return rollback(migrator, "users", err)
		}
	}

	if currentLevels.Affiliation < srvLevels.Affiliation {
		log.Debug("Migrating affiliation table...")
		err := migrator.MigrateAffiliationsTable()
		if err != nil {
			log.Errorf("Error encountered while migrating affiliations table, rolling back changes: %s", err)
			return rollback(migrator, "affiliations", err)
		}
	}

	if currentLevels.Certificate < srvLevels.Certificate {
		log.Debug("Upgrade certificates table...")
		err := migrator.MigrateCertificatesTable()
		if err != nil {
			log.Errorf("Error encountered while migrating certificates table, rolling back changes: %s", err)
			return rollback(migrator, "certificates", err)
		}
	}

	if currentLevels.Credential < srvLevels.Credential {
		log.Debug("Migrating credentials table...")
		err := migrator.MigrateCredentialsTable()
		if err != nil {
			log.Errorf("Error encountered while migrating credentials table, rolling back changes: %s", err)
			return rollback(migrator, "credentials", err)
		}
	}

	if currentLevels.Nonce < srvLevels.Nonce {
		log.Debug("Migrating nonces table...")
		err := migrator.MigrateNoncesTable()
		if err != nil {
			log.Errorf("Error encountered while migrating nonces table, rolling back changes: %s", err)
			return rollback(migrator, "nonces", err)
		}
	}

	if currentLevels.RAInfo < srvLevels.RAInfo {
		log.Debug("Migrating revocation_authority_info table...")
		err := migrator.MigrateRAInfoTable()
		if err != nil {
			log.Errorf("Error encountered while migrating revocation_authority_info table, rolling back changes: %s", err)
			return rollback(migrator, "revocation_authority_info", err)
		}
	}

	return migrator.Commit()
}

// rollback rolls back the migration and returns the migration error.
// If the rollback fails too, the returned error includes both errors.
func rollback(migrator Migrator, table string, migrationErr error) error {
	err := fmt.Errorf("failed to migrate %s table: %w", table, migrationErr)
	if rbErr := migrator.Rollback(); rbErr != nil {
		return fmt.Errorf("%w; rollback also failed: %s", err, rbErr)
	}
	return err
}
