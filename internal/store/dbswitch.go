package store

import (
	"context"
	"errors"
	"strings"
)

// A saved DSN reaches running plugins without a restart: the change raises
// the config version, and a plugin on Core's config swaps its pool on its
// next heartbeat (about 15 seconds). A change that hands a plugin a different
// connection string therefore moves it to another database while it runs,
// and whatever it writes from then on lands there. The admin API asks for an
// explicit confirmation of exactly that; these say when one is needed.

// connTarget is what a plugin connects with: the DSN in the clear, and the
// row it comes from. known is false when the DSN is set but cannot be opened
// here (no master key, or a different one).
type connTarget struct {
	dsn    string
	source string
	known  bool
}

func (t connTarget) none() bool { return t.source == "" }

// target resolves where plugin connects now. For DefaultPlugin it is the
// default row's own DSN.
func (s *Store) target(ctx context.Context, plugin string) (connTarget, error) {
	eff, sealed, err := s.resolve(ctx, plugin)
	if err != nil {
		return connTarget{}, err
	}
	if eff.DSNSource == "" {
		return connTarget{known: true}, nil
	}
	dsn, err := s.openSecret(sealed, dsnAAD(eff.DSNSource))
	if errors.Is(err, ErrNoMasterKey) || errors.Is(err, ErrWrongKey) {
		return connTarget{source: eff.DSNSource}, nil
	}
	if err != nil {
		return connTarget{}, err
	}
	return connTarget{dsn: strings.TrimSpace(dsn), source: eff.DSNSource, known: true}, nil
}

// moves reports whether going from before to after hands a running plugin a
// different database. A plugin with no DSN before has no Core pool to swap,
// so nothing moves. One that cannot be compared counts as moving: the
// confirmation is the safe side to err on.
func moves(before, after connTarget) bool {
	switch {
	case before.none():
		return false
	case before.source == after.source:
		// The same row, unchanged: the same sealed DSN.
		return false
	case !before.known || !after.known:
		return true
	}
	return before.dsn != after.dsn
}

// SaveSwitchesDatabase reports whether saving in for plugin would move the
// plugins that use that entry to a different database. Keeping the DSN, or
// setting the one already in use, moves nothing. A save the store would
// refuse anyway (bad action, bad DSN, no master key to seal with) reports
// false and is left to SaveDBConfig to refuse with its own reason.
func (s *Store) SaveSwitchesDatabase(ctx context.Context, plugin string, in DBConfigInput) (bool, error) {
	if err := ValidatePluginName(plugin); err != nil {
		return false, err
	}
	switch in.DSNAction {
	case DSNSet:
		if ValidateDSN(in.DSN) != nil || !s.HasMasterKey() {
			return false, nil
		}
		before, err := s.target(ctx, plugin)
		if err != nil {
			return false, err
		}
		// "(typed)" is no plugin name, so it never reads as "the same row".
		after := connTarget{dsn: strings.TrimSpace(in.DSN), source: "(typed)", known: true}
		return moves(before, after), nil
	case DSNInherit:
		if plugin == DefaultPlugin {
			return false, nil
		}
		return s.inheritMoves(ctx, plugin)
	}
	return false, nil
}

// DeleteSwitchesDatabase reports whether removing plugin's own row would move
// it to a different database: it then connects with the default's DSN.
func (s *Store) DeleteSwitchesDatabase(ctx context.Context, plugin string) (bool, error) {
	if err := ValidatePluginName(plugin); err != nil {
		return false, err
	}
	if plugin == DefaultPlugin {
		return false, nil
	}
	return s.inheritMoves(ctx, plugin)
}

func (s *Store) inheritMoves(ctx context.Context, plugin string) (bool, error) {
	before, err := s.target(ctx, plugin)
	if err != nil {
		return false, err
	}
	after, err := s.target(ctx, DefaultPlugin)
	if err != nil {
		return false, err
	}
	return moves(before, after), nil
}
