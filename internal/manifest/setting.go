package manifest

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Setting is one value a plugin lets an operator set from the dashboard.
//
// Key is the environment variable the plugin already reads, so moving a
// setting onto the dashboard changes nothing about its name, and the variable
// still wins when it is set: the environment stays the way back.
type Setting struct {
	Key         string `json:"key"`
	Type        string `json:"type"`
	Default     string `json:"default,omitempty"`
	Description string `json:"description,omitempty"`
	// Enum is the allowed values when Type is "enum".
	Enum []string `json:"enum,omitempty"`
	// Secret settings are sealed in Core's store, never shown again once
	// saved, and handed only to the plugin itself when it presents its own
	// key.
	Secret bool `json:"secret,omitempty"`
	// SetOnce marks a value that data depends on — an encryption key, a
	// signing key. Replacing or clearing one once it is set needs an explicit
	// confirmation, since what was encrypted or signed with the old value
	// stops working.
	SetOnce bool `json:"set_once,omitempty"`

	// Min and Max bound an int or a duration setting, inclusive, written the
	// way the value is ("3", "5m"). They are in the plugin's code, so nobody
	// sets OTP tries to 1000 from the dashboard, the owner included.
	Min string `json:"min,omitempty"`
	Max string `json:"max,omitempty"`
	// Allowed lists what a string setting may hold. A comma-separated value
	// (a list of countries) has each of its items checked.
	Allowed []string `json:"allowed,omitempty"`
	// Unit names what the number counts ("tries", "seconds", "poisha"), for
	// the dashboard.
	Unit string `json:"unit,omitempty"`
	// Risk is RiskSecurity for a setting a change to which can weaken
	// security; such a change waits for a second admin's approval. Safer
	// says which way is safe ("lower" or "higher"; for a bool, true is
	// higher): only a change the other way waits. Without Safer, every
	// change does.
	Risk  string `json:"risk,omitempty"`
	Safer string `json:"safer,omitempty"`
	// Live says the plugin applies a change without a restart (it re-fetches
	// its settings when the heartbeat reports a new version).
	Live bool `json:"live,omitempty"`
}

// Setting risk and direction.
const (
	RiskSecurity = "security"
	SaferLower   = "lower"
	SaferHigher  = "higher"
)

// Setting types.
const (
	SettingString   = "string"
	SettingInt      = "int"
	SettingBool     = "bool"
	SettingDuration = "duration"
	SettingTime     = "time"
	SettingURL      = "url"
	SettingEnum     = "enum"
)

var settingKeyRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// maxSettingLen bounds a value. Settings are configuration, not documents;
// anything longer is a mistake or something that belongs elsewhere.
const (
	maxSettingLen = 4096
	maxSecretLen  = 16384
)

// ValidSettingKey reports whether k is a key a plugin may declare: an
// environment-variable name.
func ValidSettingKey(k string) bool { return settingKeyRE.MatchString(k) }

// Validate checks a value against the declared type. The empty string is
// always allowed: it means "unset", which a plugin reads as its default.
func (s Setting) Validate(v string) error {
	if v == "" {
		return nil
	}
	limit := maxSettingLen
	if s.Secret {
		// A secret can be a whole config file, base64 — rclone's, with its
		// Drive token and crypt password, runs to a few kilobytes.
		limit = maxSecretLen
	}
	if len(v) > limit {
		return fmt.Errorf("%s: longer than %d characters", s.Key, limit)
	}
	switch s.Type {
	case SettingString, "":
		// Any text: only Allowed (below) limits it.
	case SettingInt:
		if _, err := strconv.Atoi(v); err != nil {
			return fmt.Errorf("%s: not a whole number", s.Key)
		}
	case SettingBool:
		if v != "true" && v != "false" {
			return fmt.Errorf("%s: must be true or false", s.Key)
		}
	case SettingDuration:
		if d, err := time.ParseDuration(v); err != nil || d < 0 {
			return fmt.Errorf("%s: not a duration such as 30s, 5m or 1h", s.Key)
		}
	case SettingTime:
		if _, err := time.Parse("15:04", v); err != nil {
			return fmt.Errorf("%s: not a time of day as HH:MM", s.Key)
		}
	case SettingURL:
		u, err := url.Parse(v)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("%s: not an absolute URL", s.Key)
		}
	case SettingEnum:
		for _, e := range s.Enum {
			if v == e {
				return nil
			}
		}
		return fmt.Errorf("%s: must be one of %s", s.Key, strings.Join(s.Enum, ", "))
	default:
		return fmt.Errorf("%s: the plugin declared an unknown type %q", s.Key, s.Type)
	}
	return s.checkBounds(v)
}

// checkBounds holds a value that has its type to the declared Min, Max and
// Allowed. A bound that does not parse refuses every value: the plugin meant
// to limit the setting, and nothing is better than guessing how.
func (s Setting) checkBounds(v string) error {
	if len(s.Allowed) > 0 && (s.Type == SettingString || s.Type == "") {
		for _, item := range strings.Split(v, ",") {
			item = strings.TrimSpace(item)
			if !slices.Contains(s.Allowed, item) {
				return fmt.Errorf("%s: %q is not allowed (one of %s)", s.Key, item, strings.Join(s.Allowed, ", "))
			}
		}
	}
	if s.Min == "" && s.Max == "" {
		return nil
	}
	val, ok := s.number(v)
	if !ok {
		return fmt.Errorf("%s: a %s setting cannot have bounds", s.Key, s.Type)
	}
	if s.Min != "" {
		min, ok := s.number(s.Min)
		if !ok {
			return fmt.Errorf("%s: the plugin declared a minimum %q that is not a %s", s.Key, s.Min, s.Type)
		}
		if val < min {
			return fmt.Errorf("%s: at least %s%s", s.Key, s.Min, s.unitSuffix())
		}
	}
	if s.Max != "" {
		max, ok := s.number(s.Max)
		if !ok {
			return fmt.Errorf("%s: the plugin declared a maximum %q that is not a %s", s.Key, s.Max, s.Type)
		}
		if val > max {
			return fmt.Errorf("%s: at most %s%s", s.Key, s.Max, s.unitSuffix())
		}
	}
	return nil
}

func (s Setting) unitSuffix() string {
	if s.Unit == "" {
		return ""
	}
	return " " + s.Unit
}

// number reads an int or a duration as a number to compare. ok is false for
// other types and for what does not parse.
func (s Setting) number(v string) (float64, bool) {
	switch s.Type {
	case SettingInt:
		n, err := strconv.Atoi(v)
		return float64(n), err == nil
	case SettingDuration:
		d, err := time.ParseDuration(v)
		return float64(d), err == nil
	}
	return 0, false
}

// Effective is what the plugin runs with for a stored value: the value, or
// the default when nothing is stored.
func (s Setting) Effective(stored string) string {
	if stored == "" {
		return s.Default
	}
	return stored
}

// LowersSecurity reports whether changing the setting from old to new (both
// effective values) can weaken security, and so waits for a second admin.
func (s Setting) LowersSecurity(old, new string) bool {
	if s.Risk != RiskSecurity || old == new {
		return false
	}
	if s.Type == SettingBool && (s.Safer == SaferLower || s.Safer == SaferHigher) {
		safe := "true"
		if s.Safer == SaferLower {
			safe = "false"
		}
		return old == safe
	}
	o, ok1 := s.number(old)
	n, ok2 := s.number(new)
	switch {
	case !ok1 || !ok2:
		return true
	case s.Safer == SaferLower:
		return n > o
	case s.Safer == SaferHigher:
		return n < o
	}
	return true
}

// SettingByKey finds a declared setting.
func (m Manifest) SettingByKey(key string) (Setting, bool) {
	for _, s := range m.Settings {
		if s.Key == key {
			return s, true
		}
	}
	return Setting{}, false
}
