package manifest

import "testing"

func TestSettingValidate(t *testing.T) {
	cases := []struct {
		s    Setting
		v    string
		okay bool
	}{
		{Setting{Key: "A", Type: SettingInt}, "25", true},
		{Setting{Key: "A", Type: SettingInt}, "lots", false},
		{Setting{Key: "A", Type: SettingBool}, "true", true},
		{Setting{Key: "A", Type: SettingBool}, "yes", false},
		{Setting{Key: "A", Type: SettingDuration}, "90m", true},
		{Setting{Key: "A", Type: SettingDuration}, "-1m", false},
		{Setting{Key: "A", Type: SettingTime}, "02:30", true},
		{Setting{Key: "A", Type: SettingTime}, "2:30am", false},
		{Setting{Key: "A", Type: SettingURL}, "https://pay.example.com/ipn", true},
		{Setting{Key: "A", Type: SettingURL}, "pay.example.com", false},
		{Setting{Key: "A", Type: SettingEnum, Enum: []string{"a", "b"}}, "b", true},
		{Setting{Key: "A", Type: SettingEnum, Enum: []string{"a", "b"}}, "c", false},
		{Setting{Key: "A", Type: "colour"}, "red", false},
		// Empty is "unset" whatever the type: the plugin falls to its default.
		{Setting{Key: "A", Type: SettingInt}, "", true},
	}
	for _, c := range cases {
		if err := c.s.Validate(c.v); (err == nil) != c.okay {
			t.Errorf("%s %q: err %v, want ok=%v", c.s.Type, c.v, err, c.okay)
		}
	}
}

func TestValidSettingKey(t *testing.T) {
	for k, want := range map[string]bool{"PDF_MAX_CONCURRENT": true, "pdf": false, "1X": false, "A-B": false} {
		if ValidSettingKey(k) != want {
			t.Errorf("%q: want %v", k, want)
		}
	}
}

// The bounds are the plugin's code: the dashboard cannot step outside them.
func TestSettingBounds(t *testing.T) {
	tries := Setting{Key: "OTP_TRIES", Type: SettingInt, Min: "3", Max: "10", Unit: "tries"}
	ttl := Setting{Key: "OTP_TTL", Type: SettingDuration, Min: "1m", Max: "15m"}
	countries := Setting{Key: "COUNTRIES", Type: SettingString, Allowed: []string{"BD", "IN", "NP"}}
	for _, c := range []struct {
		s    Setting
		v    string
		okay bool
	}{
		{tries, "3", true}, {tries, "10", true}, {tries, "2", false}, {tries, "1000", false},
		{ttl, "90s", true}, {ttl, "15m", true}, {ttl, "16m", false}, {ttl, "30s", false},
		{countries, "BD", true}, {countries, "BD, IN", true}, {countries, "BD,US", false},
		// A bound that does not parse refuses everything rather than guess.
		{Setting{Key: "A", Type: SettingInt, Max: "ten"}, "5", false},
		{Setting{Key: "A", Type: SettingDuration, Min: "5"}, "5m", false},
		// Bounds on a type that has no order are a declaration mistake.
		{Setting{Key: "A", Type: SettingString, Max: "5"}, "x", false},
		{tries, "", true},
	} {
		if err := c.s.Validate(c.v); (err == nil) != c.okay {
			t.Errorf("%s %q: err %v, want ok=%v", c.s.Key, c.v, err, c.okay)
		}
	}
	if err := tries.Validate("11"); err == nil || err.Error() != "OTP_TRIES: at most 10 tries" {
		t.Errorf("message = %v", err)
	}
}

// Which changes weaken security, and so wait for a second admin.
func TestSettingLowersSecurity(t *testing.T) {
	tries := Setting{Key: "OTP_TRIES", Type: SettingInt, Risk: RiskSecurity, Safer: SaferLower}
	hold := Setting{Key: "RECOVERY_HOLD", Type: SettingDuration, Risk: RiskSecurity, Safer: SaferHigher}
	check := Setting{Key: "VERIFY_REQUIRED", Type: SettingBool, Risk: RiskSecurity, Safer: SaferHigher}
	any := Setting{Key: "SIGNING_MODE", Type: SettingString, Risk: RiskSecurity}
	plain := Setting{Key: "PAGE_SIZE", Type: SettingInt}
	for _, c := range []struct {
		s        Setting
		old, new string
		want     bool
	}{
		{tries, "5", "6", true}, {tries, "5", "4", false}, {tries, "5", "5", false},
		{hold, "24h", "1h", true}, {hold, "1h", "24h", false},
		{check, "true", "false", true}, {check, "false", "true", false},
		{any, "strict", "lax", true}, {any, "lax", "strict", true},
		{plain, "10", "1000", false},
		// What does not parse is treated as the worst case.
		{tries, "5", "x", true},
	} {
		if got := c.s.LowersSecurity(c.old, c.new); got != c.want {
			t.Errorf("%s %q -> %q: %v, want %v", c.s.Key, c.old, c.new, got, c.want)
		}
	}
	if got := (Setting{Default: "5"}).Effective(""); got != "5" {
		t.Errorf("Effective of nothing stored = %q", got)
	}
}
