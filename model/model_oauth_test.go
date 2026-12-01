package model

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func TestModelOAuthStorageAcrossDatabases(t *testing.T) {
	for _, test := range []struct {
		name, versionQuery string
		dialector          func(*testing.T) gorm.Dialector
	}{
		{"sqlite", "SELECT sqlite_version()", func(t *testing.T) gorm.Dialector {
			return sqlite.Open(t.TempDir() + "/oauth.db")
		}},
		{"mysql", "SELECT VERSION()", func(t *testing.T) gorm.Dialector {
			dsn := os.Getenv("TEST_MODEL_OAUTH_MYSQL_DSN")
			if dsn == "" {
				t.Skip("TEST_MODEL_OAUTH_MYSQL_DSN is not configured")
			}
			return mysql.Open(dsn)
		}},
		{"postgres", "SELECT VERSION()", func(t *testing.T) gorm.Dialector {
			dsn := os.Getenv("TEST_MODEL_OAUTH_POSTGRES_DSN")
			if dsn == "" {
				t.Skip("TEST_MODEL_OAUTH_POSTGRES_DSN is not configured")
			}
			return postgres.Open(dsn)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, err := gorm.Open(test.dialector(t), &gorm.Config{})
			require.NoError(t, err)
			sqlDB, err := db.DB()
			require.NoError(t, err)
			t.Cleanup(func() { _ = sqlDB.Close() })
			if test.name == "sqlite" {
				sqlDB.SetMaxOpenConns(1)
			}
			var version string
			require.NoError(t, db.Raw(test.versionQuery).Scan(&version).Error)
			t.Log(test.name, version)

			previousDB, previousRedis := DB, common.RedisEnabled
			previousBatch := common.BatchUpdateEnabled
			DB, common.RedisEnabled, common.BatchUpdateEnabled = db, false, true
			t.Cleanup(func() { DB, common.RedisEnabled, common.BatchUpdateEnabled = previousDB, previousRedis, previousBatch })
			tables := []any{&Token{}, &User{}, &UserOAuthBinding{}, &ModelOAuthBinding{}, &ModelOAuthLocalRevocation{}, &Option{}, &SystemTask{}}
			for _, table := range tables {
				require.False(t, db.Migrator().HasTable(table), "use an empty, disposable OAuth contract database")
			}
			t.Cleanup(func() { require.NoError(t, db.Migrator().DropTable(tables...)) })
			for range 2 {
				require.NoError(t, db.AutoMigrate(tables...))
			}

			owner := User{Username: "oauth-primary", OidcId: "subject-1", Password: "fixture"}
			other := User{Username: "oauth-other", Password: "fixture", AffCode: "second"}
			require.NoError(t, db.Create(&owner).Error)
			require.NoError(t, db.Create(&other).Error)
			require.NoError(t, db.Create(&UserOAuthBinding{UserId: other.Id, ProviderId: 11, ProviderUserId: "subject-2"}).Error)
			ordinary := Token{UserId: owner.Id, Key: "ordinary-unique", Name: "ordinary"}
			require.NoError(t, db.Create(&ordinary).Error)
			require.Error(t, db.Create(&Token{UserId: other.Id, Key: ordinary.Key}).Error)

			const issuer = "https://issuer.example/realms/test"
			confirm := func(userID int, proof ModelOAuthIdentity) error {
				return db.Transaction(func(tx *gorm.DB) error {
					return ConfirmModelOAuthBindingWithTx(tx, userID, proof)
				})
			}
			ownerIdentity := ModelOAuthIdentity{Issuer: issuer, Subject: "subject-1"}
			errs := make(chan error, 3)
			var workers sync.WaitGroup
			for range 3 {
				workers.Go(func() { errs <- confirm(owner.Id, ownerIdentity) })
			}
			workers.Wait()
			close(errs)
			for err := range errs {
				require.NoError(t, err)
			}
			require.NoError(t, confirm(other.Id, ModelOAuthIdentity{Issuer: issuer, Subject: "subject-2", ProviderID: 11}))
			var count int64
			require.NoError(t, db.Model(&Token{}).Where(clause.Eq{Column: "key", Value: nil}).Count(&count).Error)
			assert.EqualValues(t, 2, count)

			ctx := context.Background()
			iat := time.Now().Unix()
			token, err := GetModelOAuthToken(ctx, issuer, "subject-1", iat)
			require.NoError(t, err)
			assert.Empty(t, token.Key)
			assert.Equal(t, "OAuth", token.Name)
			otherToken, err := GetModelOAuthToken(ctx, issuer, "subject-2", iat)
			require.NoError(t, err)
			assert.NotEqual(t, token.Id, otherToken.Id)

			require.NoError(t, db.Model(token).Updates(map[string]any{"unlimited_quota": false, "remain_quota": 50}).Error)
			reserved, err := TryReserveTokenQuota(token.Id, token.Key, 40, false)
			require.NoError(t, err)
			assert.True(t, reserved)
			reserved, err = TryReserveTokenQuota(token.Id, token.Key, 11, false)
			require.NoError(t, err)
			assert.False(t, reserved)
			require.NoError(t, IncreaseTokenQuota(token.Id, token.Key, 10))
			updated, err := GetTokenById(token.Id)
			require.NoError(t, err)
			assert.Equal(t, 20, updated.RemainQuota)
			assert.Equal(t, 30, updated.UsedQuota)
			unchanged, err := GetTokenById(otherToken.Id)
			require.NoError(t, err)
			assert.Zero(t, unchanged.UsedQuota)

			// A new provenance on a second local account must not resolve to
			// either user while both bindings are still present.
			require.NoError(t, db.Model(&UserOAuthBinding{}).Where("user_id = ?", other.Id).Update("provider_user_id", "subject-1").Error)
			require.NoError(t, confirm(other.Id, ModelOAuthIdentity{Issuer: issuer, Subject: "subject-1", ProviderID: 11}))
			_, err = GetModelOAuthToken(ctx, issuer, "subject-1", iat)
			require.ErrorIs(t, err, ErrTokenInvalid)

			common.OptionMapRWMutex.Lock()
			previousOptions := common.OptionMap
			common.OptionMap = map[string]string{ModelOAuthOptionKey: "{}"}
			common.OptionMapRWMutex.Unlock()
			t.Cleanup(func() {
				common.OptionMapRWMutex.Lock()
				common.OptionMap = previousOptions
				common.OptionMapRWMutex.Unlock()
			})
			// A configuration saved by the webhook release can be read as-is
			// and no longer persists the shared secret after the next save.
			const legacy = `{"enabled":true,"issuer":"https://issuer.example/realms/test","audience":"gateway","approved_client_ids":["app"],"revocation_ttl_seconds":630,"webhook_secret":"obsolete-fixture"}`
			require.NoError(t, db.Create(&Option{Key: ModelOAuthOptionKey, Value: legacy}).Error)
			config, err := GetModelOAuthConfig(ctx)
			require.NoError(t, err)
			assert.True(t, config.Enabled)
			assert.Equal(t, issuer, config.Issuer)
			assert.Equal(t, "gateway", config.Audience)
			assert.Equal(t, []string{"app"}, config.ApprovedClientIDs)
			assert.EqualValues(t, 630, config.RevocationTTLSeconds)
			require.NoError(t, SaveModelOAuthConfig(ctx, config))
			var saved Option
			require.NoError(t, db.First(&saved, &Option{Key: ModelOAuthOptionKey}).Error)
			assert.NotContains(t, saved.Value, "webhook_secret")
			reloaded, err := GetModelOAuthConfig(ctx)
			require.NoError(t, err)
			assert.Equal(t, config, reloaded)

			require.NoError(t, DeleteUserOAuthBinding(other.Id, 11))
			_, err = GetModelOAuthToken(ctx, issuer, "subject-1", iat)
			require.ErrorIs(t, err, ErrTokenInvalid, "old OAuth tokens stay revoked after an unlink even without Redis")
			renewed, err := GetModelOAuthToken(ctx, issuer, "subject-1", time.Now().Unix()+ModelOAuthClockSkewSeconds+1)
			require.NoError(t, err)
			assert.Equal(t, token.Id, renewed.Id)

		})
	}
}
