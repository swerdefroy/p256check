package rules

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"
)

//go:embed rules.json
var defaultRules []byte

const dateLayout = "2006-01-02"

// Config holds the rule parameters. Nothing about the Chrome rule is hard
// coded elsewhere: the rule may change.
type Config struct {
	Version  int    `json:"version"`
	Source   string `json:"source"`
	Deadline Date   `json:"deadline"`
	CAKeys   struct {
		ForbiddenECDSACurves []string `json:"forbidden_ecdsa_curves"`
		AllowedECDSACurves   []string `json:"allowed_ecdsa_curves"`
		AllowedRSA           bool     `json:"allowed_rsa"`
	} `json:"ca_keys"`
	// CNSA is Google's non-mandatory recommendation (CNSA 1.0); falling short
	// only yields a warning.
	CNSA struct {
		ECDSACurves []string `json:"ecdsa_curves"`
		RSAMinBits  int      `json:"rsa_min_bits"`
	} `json:"cnsa"`
}

// Date is a calendar day encoded as "YYYY-MM-DD" in JSON.
type Date struct{ time.Time }

func (d *Date) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("date: %w", err)
	}
	t, err := time.Parse(dateLayout, s)
	if err != nil {
		return fmt.Errorf("date %q: %w", s, err)
	}
	d.Time = t
	return nil
}

func (d Date) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.Format(dateLayout))
}

// Default returns the embedded rules.
func Default() (*Config, error) {
	c, err := parse(defaultRules)
	if err != nil {
		return nil, fmt.Errorf("embedded rules.json: %w", err)
	}
	return c, nil
}

// Load reads rules from a JSON file replacing the embedded ones.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading rules: %w", err)
	}
	c, err := parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func parse(b []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) validate() error {
	var errs []error
	if c.Version != 1 {
		errs = append(errs, fmt.Errorf("unsupported version %d (expected 1)", c.Version))
	}
	if c.Deadline.IsZero() {
		errs = append(errs, errors.New("missing deadline"))
	}
	if len(c.CAKeys.ForbiddenECDSACurves) == 0 {
		errs = append(errs, errors.New("ca_keys.forbidden_ecdsa_curves is empty"))
	}
	for _, cv := range c.CAKeys.ForbiddenECDSACurves {
		if slices.Contains(c.CAKeys.AllowedECDSACurves, cv) {
			errs = append(errs, fmt.Errorf("curve %s is both forbidden and allowed", cv))
		}
	}
	if c.CNSA.RSAMinBits < 0 {
		errs = append(errs, errors.New("cnsa.rsa_min_bits is negative"))
	}
	return errors.Join(errs...)
}

// DaysLeft returns the number of whole days from now until the deadline
// (negative once it has passed), counted in UTC calendar days.
func (c *Config) DaysLeft(now time.Time) int {
	n := now.UTC()
	today := time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, time.UTC)
	return int(c.Deadline.Sub(today).Hours() / 24)
}
