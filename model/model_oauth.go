package model

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/QuantumNous/new-api/common"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	gormlogger "gorm.io/gorm/logger"
)

const ModelOAuthOptionKey = "model_oauth.config_secret"

const ModelOAuthClockSkewSeconds = 30

var (
	ErrModelOAuthBindingRequired       = errors.New("OAuth account binding required")
	ErrModelOAuthRevocationUnavailable = errors.New("OAuth revocation store unavailable")
)

type ModelOAuthSettings struct {
	Enabled              bool     `json:"enabled"`
	Issuer               string   `json:"issuer"`
	Audience             string   `json:"audience"`
	JWKSURL              string   `json:"jwks_url"`
	ApprovedClientIDs    []string `json:"approved_client_ids"`
	RevocationTTLSeconds int64    `json:"revocation_ttl_seconds"`
}

func ModelOAuthConfigured() bool {
	common.OptionMapRWMutex.RLock()
	defer common.OptionMapRWMutex.RUnlock()
	return common.OptionMap[ModelOAuthOptionKey] != ""
}

func GetModelOAuthConfig(ctx context.Context) (ModelOAuthSettings, error) {
	config := ModelOAuthSettings{Audience: "new-api", RevocationTTLSeconds: 330}
	var option Option
	err := DB.WithContext(ctx).First(&option, &Option{Key: ModelOAuthOptionKey}).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return config, nil
	}
	if err != nil {
		return config, err
	}
	if err = common.UnmarshalJsonStr(option.Value, &config); err != nil {
		return config, errors.New("invalid stored OAuth model access configuration")
	}
	return config, nil
}

func SaveModelOAuthConfig(ctx context.Context, config ModelOAuthSettings) error {
	data, err := common.Marshal(config)
	if err != nil {
		return err
	}
	option := Option{Key: ModelOAuthOptionKey, Value: string(data)}
	if err = DB.WithContext(ctx).Session(&gorm.Session{Logger: gormlogger.Default.LogMode(gormlogger.Silent)}).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "key"}}, DoUpdates: clause.AssignmentColumns([]string{"value"}),
	}).Create(&option).Error; err != nil {
		return err
	}
	BumpSyncTopic(SyncTopicOptions)
	return updateOptionMap(option.Key, option.Value)
}

// ModelOAuthBinding proves that a site's existing binding was observed in a
// verified login or link from this issuer. ProviderID 0 denotes built-in OIDC.
type ModelOAuthBinding struct {
	UserID     int    `gorm:"primaryKey;autoIncrement:false"`
	ProviderID int    `gorm:"primaryKey;autoIncrement:false"`
	Identity   string `gorm:"type:char(64);index;not null"`
	Issuer     string `gorm:"type:varchar(512);not null"`
	Subject    string `gorm:"type:varchar(256);not null"`
}

type ModelOAuthIdentity struct {
	Issuer     string `json:"issuer"`
	Subject    string `json:"subject"`
	ProviderID int    `json:"provider_id"`
}

func modelOAuthDigest(issuer, kind, id string) string {
	sum := sha256.Sum256([]byte(issuer + "\x00" + kind + "\x00" + id))
	return hex.EncodeToString(sum[:])
}

func modelOAuthBindingCurrent(tx *gorm.DB, proof ModelOAuthBinding, user User) (bool, error) {
	if proof.ProviderID == 0 {
		return user.OidcId == proof.Subject, nil
	}
	var binding UserOAuthBinding
	err := tx.First(&binding, "user_id = ? AND provider_id = ?", proof.UserID, proof.ProviderID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	return binding.ProviderUserId == proof.Subject, err
}

func ConfirmModelOAuthBindingWithTx(tx *gorm.DB, userID int, identity ModelOAuthIdentity) error {
	var user User
	if err := lockForUpdate(tx).Select("id", "status", "oidc_id").First(&user, userID).Error; err != nil {
		return err
	}
	if user.Status != common.UserStatusEnabled {
		return ErrUserSessionInactive
	}
	proof := ModelOAuthBinding{
		UserID: userID, ProviderID: identity.ProviderID,
		Issuer: identity.Issuer, Subject: identity.Subject,
		Identity: modelOAuthDigest(identity.Issuer, "sub", identity.Subject),
	}
	current, err := modelOAuthBindingCurrent(tx, proof, user)
	if err != nil {
		return err
	}
	if !current {
		return ErrAccountBindingChanged
	}
	if err = tx.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "user_id"}, {Name: "provider_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"identity", "issuer", "subject"}),
	}).Create(&proof).Error; err != nil {
		return err
	}
	now := common.GetTimestamp()
	token := Token{
		UserId: userID, OAuthOwnerID: &userID, Name: "OAuth",
		Status: common.TokenStatusEnabled, CreatedTime: now, AccessedTime: now,
		ExpiredTime: -1, UnlimitedQuota: true,
	}
	// Omit key so SQL inserts NULL; the globally unique key remains for sk-.
	return tx.Omit("Key").Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "oauth_owner_id"}}, DoNothing: true,
	}).Create(&token).Error
}

func GetModelOAuthToken(ctx context.Context, issuer, subject string, issuedAt int64) (*Token, error) {
	tx := DB.WithContext(ctx)
	digest := modelOAuthDigest(issuer, "sub", subject)
	var cutoff ModelOAuthLocalRevocation
	if err := tx.Where("identity = ?", digest).Find(&cutoff).Error; err != nil {
		return nil, err
	}
	if cutoff.Cutoff >= issuedAt {
		return nil, ErrTokenInvalid
	}
	var proofs []ModelOAuthBinding
	if err := tx.Where("identity = ?", digest).Find(&proofs).Error; err != nil {
		return nil, err
	}
	var owner User
	for _, proof := range proofs {
		var user User
		err := tx.Select("id", "status", "oidc_id", "group").First(&user, proof.UserID).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		current, err := modelOAuthBindingCurrent(tx, proof, user)
		if err != nil {
			return nil, err
		}
		if !current {
			continue
		}
		if user.Status != common.UserStatusEnabled || owner.Id != 0 && owner.Id != user.Id {
			return nil, ErrTokenInvalid
		}
		owner = user
	}
	if owner.Id == 0 {
		return nil, ErrModelOAuthBindingRequired
	}
	var token Token
	if err := tx.Where("user_id = ? AND oauth_owner_id = ?", owner.Id, owner.Id).First(&token).Error; err != nil {
		return nil, err
	}
	token.OAuthAccountGroup = owner.Group
	return &token, nil
}

// A persistent local cutoff ensures a revoked token never reappears after a
// Redis outage, including when the account is re-enabled or linked again.
type ModelOAuthLocalRevocation struct {
	Identity string `gorm:"type:char(64);primaryKey"`
	Cutoff   int64  `gorm:"not null"`
}

type modelOAuthLocalRevocationSet struct {
	identities []string
	cutoff     int64
}

func recordModelOAuthRevocations(tx *gorm.DB, bindings *gorm.DB, remove bool) (modelOAuthLocalRevocationSet, error) {
	if !ModelOAuthConfigured() {
		return modelOAuthLocalRevocationSet{}, nil
	}
	var proofs []ModelOAuthBinding
	if err := bindings.Find(&proofs).Error; err != nil {
		return modelOAuthLocalRevocationSet{}, err
	}
	result := modelOAuthLocalRevocationSet{cutoff: common.GetTimestamp() + ModelOAuthClockSkewSeconds}
	for _, proof := range proofs {
		row := ModelOAuthLocalRevocation{Identity: proof.Identity, Cutoff: result.cutoff}
		if err := tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "identity"}}, DoNothing: true,
		}).Create(&row).Error; err != nil {
			return result, err
		}
		if err := tx.Model(&row).Where("cutoff < ?", result.cutoff).Update("cutoff", result.cutoff).Error; err != nil {
			return result, err
		}
		if remove {
			if err := tx.Delete(&proof).Error; err != nil {
				return result, err
			}
		}
		result.identities = append(result.identities, proof.Identity)
	}
	return result, nil
}

// RevokeReplacedModelOAuthBindingWithTx matches the same account lock used by
// the caller's binding update. Publish the returned action only after commit.
func RevokeReplacedModelOAuthBindingWithTx(tx *gorm.DB, userID, providerID int, identity ModelOAuthIdentity) (func(), error) {
	bindings := tx.Where("user_id = ? AND provider_id = ?", userID, providerID)
	if identity.Issuer != "" {
		bindings = bindings.Where("identity <> ?", modelOAuthDigest(identity.Issuer, "sub", identity.Subject))
	}
	revocations, err := recordModelOAuthRevocations(tx, bindings, true)
	return revocations.publish, err
}

func (revocations modelOAuthLocalRevocationSet) publish() {
	if len(revocations.identities) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	config, err := GetModelOAuthConfig(ctx)
	if err != nil {
		common.SysError("could not load OAuth configuration for local revocation")
		return
	}
	if config.Issuer == "" {
		return
	}
	expiry := revocations.cutoff - ModelOAuthClockSkewSeconds + config.RevocationTTLSeconds
	for _, identity := range revocations.identities {
		if err := writeModelOAuthRedisRevocation(ctx, identity, revocations.cutoff, expiry); err != nil {
			common.SysError("could not publish local OAuth revocation to Redis; database cutoff is active")
			return
		}
	}
}

func modelOAuthClientRevocationDigest(issuer, clientID, kind, id string) string {
	return modelOAuthDigest(issuer, "client-"+kind, clientID+"\x00"+id)
}

func RevokeModelOAuthClientSession(ctx context.Context, issuer, clientID, kind, id string, issuedAt, ttlSeconds int64) error {
	return writeModelOAuthRedisRevocation(ctx, modelOAuthClientRevocationDigest(issuer, clientID, kind, id), issuedAt, issuedAt+ttlSeconds)
}

func writeModelOAuthRedisRevocation(ctx context.Context, digest string, cutoff, expiresAt int64) error {
	if !common.RedisEnabled || common.RDB == nil {
		return ErrModelOAuthRevocationUnavailable
	}
	ttl := expiresAt*1000 - time.Now().UnixMilli()
	if ttl <= 0 {
		return nil
	}
	// One operation preserves the greatest cutoff and longest expiry even when
	// events arrive out of order or are processed by different instances.
	const script = `
local previous = redis.call('GET', KEYS[1])
local cutoff = tonumber(ARGV[1])
local ttl = tonumber(ARGV[2])
if previous then
  if tonumber(previous) >= cutoff then
    return 0
  end
  ttl = math.max(redis.call('PTTL', KEYS[1]), ttl)
end
return redis.call('SET', KEYS[1], ARGV[1], 'PX', ttl)`
	if err := common.RDB.Eval(ctx, script, []string{"model-oauth:revoked:" + digest}, cutoff, ttl).Err(); err != nil {
		return fmt.Errorf("%w: redis write failed", ErrModelOAuthRevocationUnavailable)
	}
	return nil
}

func CheckModelOAuthRevocation(ctx context.Context, issuer, clientID, subject, sid string, issuedAt int64) error {
	if !common.RedisEnabled || common.RDB == nil {
		return ErrModelOAuthRevocationUnavailable
	}
	// Session and user records store issuance cutoffs, including issuer-wide
	// records from older versions and local account security operations.
	values, err := common.RDB.MGet(ctx,
		"model-oauth:revoked:"+modelOAuthClientRevocationDigest(issuer, clientID, "sid", sid),
		"model-oauth:revoked:"+modelOAuthDigest(issuer, "sid", sid),
		"model-oauth:revoked:"+modelOAuthClientRevocationDigest(issuer, clientID, "sub", subject),
		"model-oauth:revoked:"+modelOAuthDigest(issuer, "sub", subject),
	).Result()
	if err != nil {
		return ErrModelOAuthRevocationUnavailable
	}
	for _, value := range values {
		if value, ok := value.(string); ok {
			cutoff, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return ErrModelOAuthRevocationUnavailable
			}
			if issuedAt <= cutoff {
				return ErrTokenInvalid
			}
		}
	}
	return nil
}
