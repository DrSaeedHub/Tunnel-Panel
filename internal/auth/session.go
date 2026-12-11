package auth

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/drs/gre-panel/internal/model"
)

// Errors returned when a refresh token cannot be exchanged (CR-024).
var (
	ErrRefreshReused  = errors.New("refresh token has already been used")
	ErrSessionExpired = errors.New("session has reached its maximum lifetime")
)

// revokedGeneration marks a family that has been ended, either because a token
// from an older generation was presented (theft) or because the operator signed
// out. No issued token carries it, so every presentation mismatches and the
// whole family stays refused until it is pruned at its absolute expiry.
const revokedGeneration int64 = -1

// refreshFamily is one refresh-token lineage. Generation identifies the one
// token that may be exchanged next; absolute bounds the lineage's whole life.
type refreshFamily struct {
	generation int64
	absolute   time.Time
}

// sessionStore holds refresh families in memory. It is deliberately not part
// of the database: a restart forgets which tokens were already used, but the
// presented generation is advanced past on the next use, so a replay is still
// refused after the first refresh following a restart.
type sessionStore struct {
	mu       sync.Mutex
	families map[string]*refreshFamily
	now      func() time.Time
}

func newSessionStore() *sessionStore {
	return &sessionStore{families: map[string]*refreshFamily{}, now: time.Now}
}

// create starts a family and returns the first session reference. Generation
// zero is the refresh token issued with the session.
func (st *sessionStore) create(lifetime time.Duration) (SessionRef, error) {
	id, err := randomToken(16)
	if err != nil {
		return SessionRef{}, err
	}
	now := st.now()
	absolute := now.Add(lifetime)

	st.mu.Lock()
	st.pruneLocked(now)
	st.families[id] = &refreshFamily{generation: 0, absolute: absolute}
	st.mu.Unlock()

	return SessionRef{ID: id, Generation: 0, AbsoluteExpiry: absolute}, nil
}

// rotate exchanges the token at the presented generation for the next one.
// A token whose generation is not current has already been used, and a family
// past its absolute lifetime is refused regardless of generation.
func (st *sessionStore) rotate(id string, presented int64, absolute time.Time, fallback time.Duration) (SessionRef, error) {
	now := st.now()

	st.mu.Lock()
	defer st.mu.Unlock()

	family, known := st.families[id]
	if !known {
		// A family may be absent because the panel restarted, or because the
		// token predates rotation. Accept the first use, but start past the
		// presented generation so the same token cannot be used twice.
		if absolute.IsZero() {
			absolute = now.Add(fallback)
		}
		if !absolute.After(now) {
			return SessionRef{}, ErrSessionExpired
		}
		family = &refreshFamily{generation: presented + 1, absolute: absolute}
		st.families[id] = family
		return SessionRef{ID: id, Generation: family.generation, AbsoluteExpiry: family.absolute}, nil
	}

	if !family.absolute.After(now) {
		delete(st.families, id)
		return SessionRef{}, ErrSessionExpired
	}
	if presented != family.generation {
		// A token from an older generation was presented after the family had
		// rotated. That is what theft looks like: the victim and the thief
		// cannot both hold the current token. End the whole family rather than
		// only refusing this one token, so the successor the thief may already
		// hold stops working too (CR-005).
		family.generation = revokedGeneration
		return SessionRef{}, ErrRefreshReused
	}
	family.generation++
	return SessionRef{ID: id, Generation: family.generation, AbsoluteExpiry: family.absolute}, nil
}

// revoke ends a family without exchanging a token, which is what sign-out does.
// The tombstone is kept until the family's absolute expiry so that the signed
// token itself cannot start a new family as though the panel had restarted
// (A3-006).
func (st *sessionStore) revoke(id string, absolute time.Time, fallback time.Duration) {
	now := st.now()
	if absolute.IsZero() {
		absolute = now.Add(fallback)
	}
	if !absolute.After(now) {
		return // Nothing left to revoke.
	}

	st.mu.Lock()
	defer st.mu.Unlock()

	if family, known := st.families[id]; known {
		if family.absolute.After(absolute) {
			absolute = family.absolute
		}
		family.generation = revokedGeneration
		family.absolute = absolute
		return
	}
	st.families[id] = &refreshFamily{generation: revokedGeneration, absolute: absolute}
}

func (st *sessionStore) pruneLocked(now time.Time) {
	for id, family := range st.families {
		if !family.absolute.After(now) {
			delete(st.families, id)
		}
	}
}

// RefreshSession exchanges a valid refresh token for a new pair, rotating the
// family so the presented token cannot be used again.
func (s *Service) RefreshSession(ctx context.Context, raw string) (
	user *model.AppUser, access string, accessExpiry time.Time,
	refresh string, refreshExpiry time.Time, err error,
) {
	user, claims, err := s.ResolveToken(ctx, raw, UseRefresh)
	if err != nil {
		return nil, "", time.Time{}, "", time.Time{}, err
	}

	id := claims.SessionID
	presented := claims.Generation
	absolute := time.Time{}
	if claims.AbsoluteExpiry > 0 {
		absolute = time.Unix(claims.AbsoluteExpiry, 0)
	}
	if id == "" {
		// A token minted before rotation existed: its jti is the family key,
		// and generation zero is where every such token sits.
		id = "legacy:" + claims.ID
		presented = 0
	}

	ref, err := s.sessions.rotate(id, presented, absolute, s.absoluteSessionTTL())
	if err != nil {
		return nil, "", time.Time{}, "", time.Time{}, err
	}
	access, accessExpiry, err = s.signer.Issue(user.UserID, user.Username, user.TokenVersion,
		UseAccess, s.AccessTTL())
	if err != nil {
		return nil, "", time.Time{}, "", time.Time{}, err
	}
	ttl := s.refreshTTLWithin(ref.AbsoluteExpiry)
	if ttl <= 0 {
		return nil, "", time.Time{}, "", time.Time{}, ErrSessionExpired
	}
	refresh, refreshExpiry, err = s.signer.IssueInSession(user.UserID, user.Username, user.TokenVersion,
		UseRefresh, ttl, ref)
	if err != nil {
		return nil, "", time.Time{}, "", time.Time{}, err
	}
	return user, access, accessExpiry, refresh, refreshExpiry, nil
}

// RevokeRefresh ends the refresh family a token belongs to, so neither that
// token nor any successor minted from it can be exchanged again. Sign-out uses
// it: clearing the cookies alone leaves a copied refresh token working until
// its absolute lifetime runs out (A3-006).
//
// A token that is already malformed or expired has nothing to revoke, so this
// reports no error: sign-out must not fail because the browser held a stale
// cookie.
func (s *Service) RevokeRefresh(raw string) {
	claims, err := s.signer.Parse(raw, UseRefresh)
	if err != nil {
		return
	}
	id := claims.SessionID
	if id == "" {
		id = "legacy:" + claims.ID
	}
	absolute := time.Time{}
	if claims.AbsoluteExpiry > 0 {
		absolute = time.Unix(claims.AbsoluteExpiry, 0)
	}
	s.sessions.revoke(id, absolute, s.absoluteSessionTTL())
}
