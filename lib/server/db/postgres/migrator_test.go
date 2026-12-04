/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package postgres_test

import (
	"database/sql"
	"errors"
	"strings"

	"github.com/hyperledger/fabric-ca/lib/server/db/postgres"
	"github.com/hyperledger/fabric-ca/lib/server/db/postgres/mocks"
	"github.com/hyperledger/fabric-ca/lib/server/db/util"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
)

var _ = Describe("Migrator", func() {
	var (
		migrator *postgres.Migrator
		mockTx   *mocks.FabricCATx
	)

	BeforeEach(func() {
		mockTx = &mocks.FabricCATx{}
		curLevels := &util.Levels{
			Identity:    0,
			Affiliation: 0,
			Certificate: 0,
			Credential:  0,
			RAInfo:      0,
			Nonce:       0,
		}
		serverLevels := &util.Levels{
			Identity:    2,
			Affiliation: 2,
			Certificate: 2,
			Credential:  2,
			RAInfo:      2,
			Nonce:       2,
		}
		migrator = postgres.NewMigrator(mockTx, curLevels, serverLevels)
	})

	Context("users table", func() {
		It("returns error if modifying columns id, type, and affiliation fails", func() {
			mockTx.ExecReturnsOnCall(0, nil, errors.New("failed to modify id, type, and affiliation columns"))
			migrator.Tx = mockTx

			err := migrator.MigrateUsersTable()
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(Equal("failed to modify id, type, and affiliation columns"))
		})

		It("returns error if modifying attributes column fails", func() {
			mockTx.ExecReturnsOnCall(1, nil, errors.New("failed to modify attributes column"))
			migrator.Tx = mockTx

			err := migrator.MigrateUsersTable()
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(Equal("failed to modify attributes column"))
		})

		It("returns error if adding level column fails", func() {
			mockTx.QueryxReturns(nil, nil)
			mockTx.ExecReturnsOnCall(2, nil, errors.New("failed to add level columns"))
			migrator.Tx = mockTx

			err := migrator.MigrateUsersTable()
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(Equal("failed to add level columns"))
		})

		It("returns error if adding incorrect_password_attempts column fails", func() {
			mockTx.QueryxReturns(nil, nil)
			mockTx.ExecReturnsOnCall(3, nil, errors.New("failed to add incorrect_password_attempts columns"))
			migrator.Tx = mockTx

			err := migrator.MigrateUsersTable()
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(Equal("failed to add incorrect_password_attempts columns"))
		})

		It("returns error if updating properties to new users table level fails", func() {
			mockTx.QueryxReturns(nil, nil)
			mockTx.ExecReturnsOnCall(4, nil, errors.New("failed to update properties table"))
			migrator.Tx = mockTx

			err := migrator.MigrateUsersTable()
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(Equal("failed to update properties table"))
		})

		It("returns error if migrating a user in the users table fails", func() {
			mockTx.QueryxReturns(nil, errors.New("failed to query users"))
			migrator.Tx = mockTx

			err := migrator.MigrateUsersTable()
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(Equal("Failed to get identities that need to be updated: failed to query users"))
		})

		It("migrates successfully", func() {
			mockTx.QueryxReturns(nil, nil)
			migrator.Tx = mockTx

			err := migrator.MigrateUsersTable()
			Expect(err).NotTo(HaveOccurred())
		})
	})

	Context("certificates table from level 1", func() {
		var execs []string

		BeforeEach(func() {
			migrator = postgres.NewMigrator(mockTx, &util.Levels{Certificate: 1}, &util.Levels{Certificate: 2})
			execs = nil
			mockTx.RebindCalls(func(q string) string { return q })
			mockTx.ExecCalls(func(_ string, q string, _ ...interface{}) (sql.Result, error) {
				execs = append(execs, q)
				return nil, nil
			})
		})

		It("adds each missing column without IF NOT EXISTS, which needs PostgreSQL 9.6", func() {
			// no column exists
			mockTx.SelectCalls(func(_ string, dest interface{}, _ string, _ ...interface{}) error { return nil })

			Expect(migrator.MigrateCertificatesTable()).To(Succeed())
			Expect(execs).To(HaveLen(6)) // 5 columns and the level update
			for _, col := range []string{"issued_at", "not_before", "metadata", "sans", "common_name"} {
				Expect(execs).To(ContainElement(ContainSubstring("ADD COLUMN " + col + " ")))
			}
			for _, q := range execs {
				Expect(strings.ToUpper(q)).NotTo(ContainSubstring("IF NOT EXISTS"))
			}
			// the existence of each column is checked through information_schema
			Expect(mockTx.SelectCallCount()).To(Equal(5))
			_, _, query, _ := mockTx.SelectArgsForCall(0)
			Expect(query).To(ContainSubstring("information_schema.columns"))
			// only the current schema counts, another schema can have a certificates table
			Expect(query).To(ContainSubstring("table_schema = current_schema()"))
		})

		It("skips the columns that exist", func() {
			mockTx.SelectCalls(func(_ string, dest interface{}, _ string, args ...interface{}) error {
				if len(args) > 0 && args[0] == "issued_at" || len(args) > 0 && args[0] == "sans" {
					*(dest.(*[]string)) = []string{"exists"}
				}
				return nil
			})

			Expect(migrator.MigrateCertificatesTable()).To(Succeed())
			Expect(execs).To(HaveLen(4)) // 3 columns and the level update
			Expect(execs).NotTo(ContainElement(ContainSubstring("issued_at")))
			Expect(execs).NotTo(ContainElement(ContainSubstring("sans")))
		})

		It("returns error if checking a column fails", func() {
			mockTx.SelectReturns(errors.New("failed to query columns"))

			err := migrator.MigrateCertificatesTable()
			Expect(err).To(MatchError("failed to query columns"))
		})

		It("returns error if adding a column fails", func() {
			mockTx.SelectReturns(nil)
			mockTx.ExecCalls(nil)
			mockTx.ExecReturns(nil, errors.New("failed to add column"))

			err := migrator.MigrateCertificatesTable()
			Expect(err).To(MatchError("failed to add column"))
		})
	})

	Context("certificates table", func() {
		It("returns error if adding level column fails", func() {
			mockTx.ExecReturnsOnCall(0, nil, errors.New("failed to add level columns"))
			migrator.Tx = mockTx

			err := migrator.MigrateCertificatesTable()
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(Equal("failed to add level columns"))
		})

		It("returns error if modifying id column fails", func() {
			mockTx.ExecReturnsOnCall(1, nil, errors.New("failed to modify id column"))
			migrator.Tx = mockTx

			err := migrator.MigrateCertificatesTable()
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(Equal("failed to modify id column"))
		})

		It("returns error if updating properties to new certificate table level fails", func() {
			// calls 0 and 1 are level 0 -> 1, calls 2 to 6 add the five cfssl columns
			mockTx.ExecReturnsOnCall(7, nil, errors.New("failed to update properties table"))
			migrator.Tx = mockTx

			err := migrator.MigrateCertificatesTable()
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(Equal("failed to update properties table"))
		})

		It("migrates successfully", func() {
			err := migrator.MigrateCertificatesTable()
			Expect(err).NotTo(HaveOccurred())
		})
	})

	Context("affiliations table", func() {
		It("returns error if adding level column fails", func() {
			mockTx.ExecReturnsOnCall(0, nil, errors.New("failed to add level columns"))
			migrator.Tx = mockTx

			err := migrator.MigrateAffiliationsTable()
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(Equal("failed to add level columns"))
		})

		It("returns error if modifying name and prekey column fails", func() {
			mockTx.ExecReturnsOnCall(1, nil, errors.New("failed to modify columns"))
			migrator.Tx = mockTx

			err := migrator.MigrateAffiliationsTable()
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(Equal("failed to modify columns"))
		})

		It("returns error if updating properties to new affiliations table level fails", func() {
			mockTx.ExecReturnsOnCall(2, nil, errors.New("failed to update properties table"))
			migrator.Tx = mockTx

			err := migrator.MigrateAffiliationsTable()
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(Equal("failed to update properties table"))
		})

		It("migrates successfully", func() {
			err := migrator.MigrateAffiliationsTable()
			Expect(err).NotTo(HaveOccurred())
		})
	})

	It("migrates credentials table", func() {
		err := migrator.MigrateCredentialsTable()
		Expect(err).NotTo(HaveOccurred())
	})

	It("migrates rainfo table", func() {
		err := migrator.MigrateRAInfoTable()
		Expect(err).NotTo(HaveOccurred())
	})

	It("migrates nonces table", func() {
		err := migrator.MigrateNoncesTable()
		Expect(err).NotTo(HaveOccurred())
	})

	Context("rollback", func() {
		It("returns an error if it fails", func() {
			mockTx.RollbackReturns(errors.New("failed to rollback"))
			migrator.Tx = mockTx

			err := migrator.Rollback()
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(Equal("failed to rollback"))
		})

		It("completes with no error on success", func() {
			err := migrator.Rollback()
			Expect(err).NotTo(HaveOccurred())
		})
	})

	Context("commit", func() {
		It("returns an error if it fails", func() {
			mockTx.CommitReturns(errors.New("failed to commit"))
			migrator.Tx = mockTx

			err := migrator.Commit()
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(Equal("Error encountered while committing database migration changes: failed to commit"))
		})

		It("completes with no error on success", func() {
			err := migrator.Commit()
			Expect(err).NotTo(HaveOccurred())
		})
	})
})
