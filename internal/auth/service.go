package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/drs/gre-panel/internal/db"
	"github.com/drs/gre-panel/internal/i18n"
	"github.com/drs/gre-panel/internal/model"
	"github.com/drs/gre-panel/internal/settings"
)

// Errors returned by the service. ErrInvalidCredentials is deliberately the
// single answer for both an unknown username and a wrong password (§18);
// distinguishing them would let an attacker enumerate accounts.
//
// They stay sentinels compared with errors.Is. The ones whose text an operator
// reads -- in a response, or as the reason a failed sign-in is recorded with
// -- are marked with i18n.N and said in the operator's language where they
// become that message.
var (
	ErrInvalidCredentials = errors.New(i18n.N("invalid username or password"))
	ErrAccountLocked      = errors.New("account is temporarily locked")
	ErrIPBlocked          = ErrInvalidCredentials
	ErrHoneyPotAttempt    = errors.New(i18n.N("a HoneyPot username was used"))
	ErrRateLimited        = errors.New(i18n.N("too many login attempts"))
	ErrAccountInactive    = errors.New(i18n.N("account is not active"))
	ErrSetupComplete      = errors.New("setup has already been completed")
	ErrUsernameTaken      = errors.New("username is already in use")
	ErrUserNotFound       = errors.New("user not found")
	ErrInvalidUsername    = errors.New(i18n.N("username must be 1-64 characters from A-Z a-z 0-9 . _ - and " +
		"start with a letter or digit"))
)

// usernameRe allows one character upwards. The floor was three, which refused
// "jo" and "ab" for no reason anyone could act on: a username is an identifier
// the operator picked, not a secret, and its length protects nothing. What is
// still enforced is the shape — it must start with a letter or digit and hold
// only characters that survive a URL, a log line and a shell without quoting.
var usernameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// LockedError reports how long an account remains locked.
type LockedError struct {
	Until time.Time
}

func (e *LockedError) Error() string {
	return fmt.Sprintf("account is locked until %s", model.FormatTime(e.Until))
}

func (e *LockedError) Unwrap() error { return ErrAccountLocked }

// Service owns authentication state and the AppUser table.
type Service struct {
	database *db.DB
	settings *settings.Store
	signer   *Signer
	limiter  *RateLimiter
	log      *slog.Logger
	sessions *sessionStore

	// userExists caches the "has any user been created" answer. It only ever
	// flips false to true, so the SETUP_REQUIRED gate costs one atomic load per
	// request once setup is done, instead of a query.
	userExists atomic.Bool
}

// NewService wires the service. It probes for an existing user immediately so
// the setup gate is correct from the first request.
func NewService(ctx context.Context, database *db.DB, store *settings.Store, signer *Signer, logs ...*slog.Logger) (*Service, error) {
	var log *slog.Logger
	if len(logs) > 0 {
		log = logs[0]
	}
	if log == nil {
		log = slog.Default()
	}
	s := &Service{
		database: database,
		settings: store,
		signer:   signer,
		limiter:  NewRateLimiter(),
		log:      log,
		sessions: newSessionStore(database),
	}
	if _, err := s.HasUser(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// Signer exposes the token signer for handlers that need to mint tokens.
func (s *Service) Signer() *Signer { return s.signer }

// HasUser reports whether any operator account exists. Until one does, the API
// serves only setup and health (§18).
func (s *Service) HasUser(ctx context.Context) (bool, error) {
	if s.userExists.Load() {
		return true, nil
	}
	var count int
	err := s.database.Read.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM AppUser WHERE IsDeleted = 0`).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("checking for an existing user: %w", err)
	}
	if count > 0 {
		s.userExists.Store(true)
	}
	return count > 0, nil
}

// AccessTTL and RefreshTTL come from settings so an operator can shorten them
// without a rebuild.
func (s *Service) AccessTTL() time.Duration {
	return time.Duration(s.settings.Int("security.token_ttl_minutes")) * time.Minute
}

func (s *Service) RefreshTTL() time.Duration {
	return time.Duration(s.settings.Int("security.refresh_ttl_days")) * 24 * time.Hour
}

func (s *Service) loginLimit() int {
	return int(s.settings.Int("security.login_rate_limit_per_minute"))
}

func (s *Service) lockoutDuration() time.Duration {
	return time.Duration(s.settings.Int("security.login_lockout_minutes")) * time.Minute
}

func (s *Service) loginIPWindow() time.Duration {
	return time.Duration(s.settings.Int("security.login_ip_window_minutes")) * time.Minute
}

func (s *Service) loginIPBlockDuration() time.Duration {
	return time.Duration(s.settings.Int("security.login_ip_block_minutes")) * time.Minute
}

func (s *Service) recordIPFailure(clientIP string) bool {
	if clientIP == "" {
		return false
	}
	limit := int(s.settings.Int("security.login_ip_attempt_limit"))
	if s.limiter.RecordFailure("ip-block:"+clientIP, limit, s.loginIPWindow()) {
		s.limiter.Block("ip-block:"+clientIP, s.loginIPBlockDuration())
		return true
	}
	return false
}

// ValidateUsername applies the username policy.
func ValidateUsername(username string) error {
	if !usernameRe.MatchString(username) {
		return ErrInvalidUsername
	}
	return nil
}

// Setup creates the first operator account. It fails once any user exists, so
// the endpoint cannot be used to add a second account without authenticating.
func (s *Service) Setup(ctx context.Context, username, password string) (*model.AppUser, error) {
	username = strings.TrimSpace(username)
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if err := ValidatePassword(password); err != nil {
		return nil, err
	}

	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	now := model.NowUTC()

	tx, err := s.database.Write.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("beginning setup transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once the commit succeeds

	// Re-check inside the transaction: two concurrent setup requests must not
	// both create an account.
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM AppUser WHERE IsDeleted = 0`).Scan(&count); err != nil {
		return nil, fmt.Errorf("checking for an existing user: %w", err)
	}
	if count > 0 {
		return nil, ErrSetupComplete
	}

	res, err := tx.ExecContext(ctx,
		`INSERT INTO AppUser
			(Username, PasswordHash, IsActive, FailedLoginCount, TokenVersion,
			 CreatedDate, UpdatedDate, IsDeleted)
		 VALUES (?, ?, 1, 0, 1, ?, ?, 0)`,
		username, hash, now, now)
	if err != nil {
		return nil, fmt.Errorf("creating the first user: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("reading the new user id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("committing setup: %w", err)
	}
	s.userExists.Store(true)

	return &model.AppUser{
		UserID: id, Username: username, PasswordHash: hash, IsActive: true, TokenVersion: 1,
		Standard: model.Standard{CreatedDate: now, UpdatedDate: now},
	}, nil
}

// Authenticate verifies credentials and applies rate limiting and lockout.
func (s *Service) Authenticate(ctx context.Context, username, password, clientIP string) (*model.AppUser, error) {
	ipKey := "ip-block:" + clientIP
	if clientIP != "" && s.limiter.IsBlocked(ipKey) {
		return nil, ErrIPBlocked
	}
	username = strings.TrimSpace(username)
	limit := s.loginLimit()

	user, err := s.userByUsername(ctx, username)
	if err != nil && !errors.Is(err, ErrUserNotFound) {
		return nil, err
	}
	if user == nil {
		for _, honey := range s.settings.StringSlice("security.login_honeypot_usernames") {
			if strings.EqualFold(username, honey) {
				if clientIP != "" {
					s.limiter.Block(ipKey, s.loginIPBlockDuration())
				}
				return nil, ErrHoneyPotAttempt
			}
		}
	}

	// The lockout is reported before the rate limit, because a locked account
	// costs nothing to detect — one indexed read, no hashing — and "locked
	// until 10:15" tells the operator something a generic throttle does not.
	if user != nil && user.LockedUntilDate != nil {
		until, perr := model.ParseTime(*user.LockedUntilDate)
		if perr != nil {
			// The stored lock time cannot be read: log the error and treat as
			// if the lockout has expired rather than extending it indefinitely.
			s.log.Error("failed to parse LockedUntilDate", "user_id", user.UserID, "error", perr)
			// Don't extend lockout; proceed to rate limiting.
		} else if until.After(time.Now()) {
			return nil, &LockedError{Until: until}
		}
	}

	// Limit by account and by client address separately. Limiting only by
	// account lets one client walk a list of usernames; limiting only by
	// address lets a distributed attempt through. Both checks come before the
	// argon2 verification, which is the expensive part worth protecting.
	if !s.limiter.Allow("user:"+strings.ToLower(username), limit, time.Minute) {
		return nil, ErrRateLimited
	}
	if clientIP != "" && !s.limiter.Allow("ip:"+clientIP, limit*4, time.Minute) {
		return nil, ErrRateLimited
	}

	if user == nil {
		// Do NOT burn password time for non-existent users — that would allow
		// DoS via username enumeration. Return identical error to avoid
		// distinguishing unknown user from wrong password.
		if s.recordIPFailure(clientIP) {
			return nil, ErrIPBlocked
		}
		return nil, ErrInvalidCredentials
	}

	ok, err := VerifyPassword(user.PasswordHash, password)
	if err != nil {
		// A malformed stored hash is an operational fault, not a credential
		// problem, but the caller still learns nothing beyond "no". What fails
		// here is recorded against the sign-in in the history, so it is said
		// in the operator's language.
		return nil, i18n.Errorf(ctx, `verifying password for "%s": %w`, username, err)
	}
	if !ok {
		if err := s.recordFailure(ctx, user, limit); err != nil {
			return nil, err
		}
		if s.recordIPFailure(clientIP) {
			return nil, ErrIPBlocked
		}
		return nil, ErrInvalidCredentials
	}
	if !user.IsActive {
		return nil, ErrAccountInactive
	}

	if err := s.recordSuccess(ctx, user); err != nil {
		return nil, err
	}
	s.limiter.Reset("user:" + strings.ToLower(username))
	if clientIP != "" {
		s.limiter.Reset(ipKey)
	}
	return user, nil
}

// recordFailure increments the failure counter and locks the account once it
// reaches the configured threshold.
func (s *Service) recordFailure(ctx context.Context, user *model.AppUser, threshold int) error {
	now := model.NowUTC()
	tx, err := s.database.Write.BeginTx(ctx, nil)
	if err != nil {
		return i18n.Errorf(ctx, "beginning the failed-login transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit

	var failures int
	if err := tx.QueryRowContext(ctx,
		`UPDATE AppUser
		   SET FailedLoginCount = CASE
		         WHEN ? > 0 AND FailedLoginCount + 1 > ? THEN ?
		         ELSE FailedLoginCount + 1
		       END,
		       UpdatedDate = ?
		 WHERE UserID = ?
		 RETURNING FailedLoginCount`,
		threshold, threshold, threshold, now, user.UserID).Scan(&failures); err != nil {
		return i18n.Errorf(ctx, "recording failed login: %w", err)
	}

	lock := threshold > 0 && failures >= threshold
	if lock {
		var active int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM AppUser WHERE IsDeleted = 0 AND IsActive = 1`).Scan(&active); err != nil {
			return i18n.Errorf(ctx, "counting active accounts: %w", err)
		}
		lock = active > 1
	}
	if lock {
		until := model.FormatTime(time.Now().Add(s.lockoutDuration()))
		if _, err := tx.ExecContext(ctx,
			`UPDATE AppUser SET FailedLoginCount = 0, LockedUntilDate = ?, UpdatedDate = ?
			 WHERE UserID = ?`, until, now, user.UserID); err != nil {
			return i18n.Errorf(ctx, "locking account: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return i18n.Errorf(ctx, "recording failed login: %w", err)
	}
	return nil
}

func (s *Service) recordSuccess(ctx context.Context, user *model.AppUser) error {
	now := model.NowUTC()
	_, err := s.database.Write.ExecContext(ctx,
		`UPDATE AppUser SET FailedLoginCount = 0, LockedUntilDate = NULL,
			LastLoginDate = ?, UpdatedDate = ? WHERE UserID = ?`,
		now, now, user.UserID)
	if err != nil {
		return i18n.Errorf(ctx, "recording successful login: %w", err)
	}
	user.LastLoginDate = &now
	return nil
}

// IssueSession mints an access token and starts a durable refresh-token family.
func (s *Service) IssueSession(user *model.AppUser, contexts ...context.Context) (access string, accessExpiry time.Time, refresh string, refreshExpiry time.Time, err error) {
	ctx := context.Background()
	if len(contexts) > 0 && contexts[0] != nil {
		ctx = contexts[0]
	}
	ref, err := s.sessions.create(ctx, s.absoluteSessionTTL())
	if err != nil {
		return "", time.Time{}, "", time.Time{}, err
	}
	access, accessExpiry, err = s.signer.Issue(user.UserID, user.Username, user.TokenVersion, UseAccess, s.AccessTTL())
	if err != nil {
		return "", time.Time{}, "", time.Time{}, err
	}
	refresh, refreshExpiry, err = s.signer.IssueInSession(user.UserID, user.Username, user.TokenVersion,
		UseRefresh, s.refreshTTLWithin(ref.AbsoluteExpiry), ref)
	if err != nil {
		return "", time.Time{}, "", time.Time{}, err
	}
	return access, accessExpiry, refresh, refreshExpiry, nil
}

func (s *Service) absoluteSessionTTL() time.Duration {
	ttl := 2 * s.RefreshTTL()
	if ttl <= 0 {
		ttl = 2 * time.Hour
	}
	return ttl
}

func (s *Service) refreshTTLWithin(absolute time.Time) time.Duration {
	ttl := s.RefreshTTL()
	if until := time.Until(absolute); until < ttl {
		ttl = until
	}
	return ttl
}

// ResolveToken verifies a token and returns the user it belongs to, rejecting
// tokens whose TokenVersion no longer matches the stored one.
func (s *Service) ResolveToken(ctx context.Context, raw, wantUse string) (*model.AppUser, *Claims, error) {
	claims, err := s.signer.Parse(raw, wantUse)
	if err != nil {
		return nil, nil, err
	}
	user, err := s.UserByID(ctx, claims.UserID())
	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return nil, nil, ErrTokenInvalid
		}
		return nil, nil, err
	}
	if user.TokenVersion != claims.TokenVersion {
		return nil, nil, ErrTokenSuperseded
	}
	if !user.IsActive {
		return nil, nil, ErrAccountInactive
	}
	return user, claims, nil
}

// ChangePassword replaces a user's password after verifying the current one and
// increments TokenVersion, which signs every existing session out (§18).
func (s *Service) ChangePassword(ctx context.Context, userID int64, currentPassword, newPassword string) (*model.AppUser, error) {
	user, err := s.UserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	ok, err := VerifyPassword(user.PasswordHash, currentPassword)
	if err != nil {
		return nil, fmt.Errorf("verifying current password: %w", err)
	}
	if !ok {
		return nil, ErrInvalidCredentials
	}
	if err := ValidatePassword(newPassword); err != nil {
		return nil, err
	}

	hash, err := HashPassword(newPassword)
	if err != nil {
		return nil, err
	}
	now := model.NowUTC()
	if _, err := s.database.Write.ExecContext(ctx,
		`UPDATE AppUser SET PasswordHash = ?, TokenVersion = TokenVersion + 1, UpdatedDate = ?
		 WHERE UserID = ?`, hash, now, userID); err != nil {
		return nil, fmt.Errorf("changing password: %w", err)
	}
	return s.UserByID(ctx, userID)
}

// ChangeUsername renames a user.
func (s *Service) ChangeUsername(ctx context.Context, userID int64, username string) (*model.AppUser, error) {
	username = strings.TrimSpace(username)
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	existing, err := s.userByUsername(ctx, username)
	if err != nil && !errors.Is(err, ErrUserNotFound) {
		return nil, err
	}
	if existing != nil && existing.UserID != userID {
		return nil, ErrUsernameTaken
	}
	if _, err := s.database.Write.ExecContext(ctx,
		`UPDATE AppUser SET Username = ?, UpdatedDate = ? WHERE UserID = ?`,
		username, model.NowUTC(), userID); err != nil {
		return nil, fmt.Errorf("changing username: %w", err)
	}
	return s.UserByID(ctx, userID)
}

// UpdateAccount atomically applies a username change, password change, or both.
// Password validation happens before either database update, so an invalid
// password cannot leave only the username changed.
func (s *Service) UpdateAccount(ctx context.Context, userID int64, currentPassword string,
	newUsername, newPassword *string) (*model.AppUser, error) {
	if newUsername == nil && newPassword == nil {
		return nil, errors.New("no account change was requested")
	}
	user, err := s.UserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	valid, err := VerifyPassword(user.PasswordHash, currentPassword)
	if err != nil {
		return nil, fmt.Errorf("verifying current password: %w", err)
	}
	if !valid {
		return nil, ErrInvalidCredentials
	}

	username := user.Username
	if newUsername != nil {
		username = strings.TrimSpace(*newUsername)
		if err := ValidateUsername(username); err != nil {
			return nil, err
		}
	}
	var passwordHash string
	if newPassword != nil {
		if err := ValidatePassword(*newPassword); err != nil {
			return nil, err
		}
		passwordHash, err = HashPassword(*newPassword)
		if err != nil {
			return nil, err
		}
	}

	tx, err := s.database.Write.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("beginning account update transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit

	if newUsername != nil {
		var existingID int64
		err := tx.QueryRowContext(ctx,
			`SELECT UserID FROM AppUser WHERE Username = ? AND IsDeleted = 0`, username).Scan(&existingID)
		switch {
		case err == nil && existingID != userID:
			return nil, ErrUsernameTaken
		case err != nil && !errors.Is(err, sql.ErrNoRows):
			return nil, fmt.Errorf("checking for an existing username: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE AppUser SET Username = ?, UpdatedDate = ? WHERE UserID = ?`,
			username, model.NowUTC(), userID); err != nil {
			return nil, fmt.Errorf("changing username: %w", err)
		}
	}
	if newPassword != nil {
		if _, err := tx.ExecContext(ctx,
			`UPDATE AppUser SET PasswordHash = ?, TokenVersion = TokenVersion + 1, UpdatedDate = ? WHERE UserID = ?`,
			passwordHash, model.NowUTC(), userID); err != nil {
			return nil, fmt.Errorf("changing password: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("committing account update: %w", err)
	}
	return s.UserByID(ctx, userID)
}

// UserByID loads a user by primary key.
func (s *Service) UserByID(ctx context.Context, id int64) (*model.AppUser, error) {
	return s.scanUser(ctx, s.database.Read.QueryRowContext(ctx, userSelect+` WHERE UserID = ? AND IsDeleted = 0`, id))
}

func (s *Service) userByUsername(ctx context.Context, username string) (*model.AppUser, error) {
	// COLLATE NOCASE would make usernames case-insensitive; they are compared
	// exactly instead, matching how the unique index stores them.
	return s.scanUser(ctx, s.database.Read.QueryRowContext(ctx, userSelect+` WHERE Username = ? AND IsDeleted = 0`, username))
}

const userSelect = `
	SELECT UserID, Username, PasswordHash, IsActive, LastLoginDate, FailedLoginCount,
	       LockedUntilDate, TokenVersion, CreatedDate, UpdatedDate, IsDeleted
	FROM AppUser`

func (s *Service) scanUser(ctx context.Context, row *sql.Row) (*model.AppUser, error) {
	var u model.AppUser
	var lastLogin, lockedUntil sql.NullString
	err := row.Scan(&u.UserID, &u.Username, &u.PasswordHash, &u.IsActive, &lastLogin,
		&u.FailedLoginCount, &lockedUntil, &u.TokenVersion,
		&u.CreatedDate, &u.UpdatedDate, &u.IsDeleted)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, i18n.Errorf(ctx, "reading user: %w", err)
	}
	if lastLogin.Valid {
		u.LastLoginDate = &lastLogin.String
	}
	if lockedUntil.Valid {
		u.LockedUntilDate = &lockedUntil.String
	}
	return &u, nil
}
