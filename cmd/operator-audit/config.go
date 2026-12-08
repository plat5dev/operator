package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/plat5dev/operator/internal/signing"
)

const defaultPendingTimeout = 15 * time.Minute

// config is operator-audit's environment. Contract: docs/reference/env.md#operator-audit.
type config struct {
	Port                       string
	InternalPort               string
	DatabaseURL                string
	WriterRole                 string
	PendingTimeout             time.Duration
	OperatorSigningKeys        map[string]ed25519.PublicKey
	UpstreamSigningAuthorities []string
	RequireUpstreamSignature   bool
}

// loadConfig reads what cmd needs: serve needs ports and optional signing keys,
// migrate needs WRITER_ROLE, prune needs DATABASE_URL, healthcheck needs INTERNAL_PORT.
func loadConfig(cmd string, getenv func(string) string) (config, error) {
	get := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}
	c := config{
		Port:           get("PORT", "5005"),
		InternalPort:   get("INTERNAL_PORT", "8005"),
		DatabaseURL:    get("DATABASE_URL", ""),
		WriterRole:     get("WRITER_ROLE", ""),
		PendingTimeout: defaultPendingTimeout,
	}
	var errs []error

	if cmd == "healthcheck" {
		if p, err := strconv.Atoi(c.InternalPort); err != nil || p < 1 || p > 65535 {
			errs = append(errs, errors.New("INTERNAL_PORT must be a port number"))
		} else {
			c.InternalPort = strconv.Itoa(p)
		}
		return c, errors.Join(errs...)
	}

	if c.DatabaseURL == "" {
		errs = append(errs, errors.New("DATABASE_URL is required"))
	}
	switch cmd {
	case "serve":
		pPub, errPub := strconv.Atoi(c.Port)
		if errPub != nil || pPub < 1 || pPub > 65535 {
			errs = append(errs, errors.New("PORT must be a port number"))
		} else {
			c.Port = strconv.Itoa(pPub)
		}
		pInt, errInt := strconv.Atoi(c.InternalPort)
		if errInt != nil || pInt < 1 || pInt > 65535 {
			errs = append(errs, errors.New("INTERNAL_PORT must be a port number"))
		} else {
			c.InternalPort = strconv.Itoa(pInt)
		}
		if errPub == nil && errInt == nil && pPub == pInt {
			errs = append(errs, fmt.Errorf("PORT (%d) and INTERNAL_PORT (%d) must differ", pPub, pInt))
		}
		if raw := strings.TrimSpace(getenv("AUDIT_PENDING_TIMEOUT")); raw != "" {
			d, err := time.ParseDuration(raw)
			if err != nil || d < time.Second {
				errs = append(errs, fmt.Errorf("AUDIT_PENDING_TIMEOUT=%q: want duration >= 1s (e.g. 15m)", raw))
			} else {
				c.PendingTimeout = d
			}
		}
		if raw := strings.TrimSpace(getenv("OPERATOR_SIGNING_PUBLIC_KEYS")); raw != "" {
			keys, err := signing.ParsePublicKeys(raw)
			if err != nil {
				errs = append(errs, fmt.Errorf("OPERATOR_SIGNING_PUBLIC_KEYS: %w", err))
			} else {
				c.OperatorSigningKeys = keys
			}
		}
		if raw := strings.TrimSpace(getenv("UPSTREAM_SIGNING_AUTHORITIES")); raw != "" {
			for _, item := range strings.Split(raw, ",") {
				auth := strings.ToLower(strings.TrimSpace(item))
				if auth == "" {
					continue
				}
				if !validAuthority(auth) {
					errs = append(errs, fmt.Errorf("UPSTREAM_SIGNING_AUTHORITIES: invalid authority %q (want host or host:port)", auth))
					continue
				}
				c.UpstreamSigningAuthorities = append(c.UpstreamSigningAuthorities, auth)
			}
		}
		if raw := strings.ToLower(strings.TrimSpace(getenv("REQUIRE_UPSTREAM_SIGNATURE"))); raw != "" {
			switch raw {
			case "true", "1":
				c.RequireUpstreamSignature = true
			case "false", "0":
				c.RequireUpstreamSignature = false
			default:
				errs = append(errs, fmt.Errorf("REQUIRE_UPSTREAM_SIGNATURE=%q: want true or false", raw))
			}
		}
		if c.RequireUpstreamSignature && len(c.OperatorSigningKeys) == 0 {
			errs = append(errs, errors.New("REQUIRE_UPSTREAM_SIGNATURE=true requires OPERATOR_SIGNING_PUBLIC_KEYS"))
		}
	case "migrate":
		if c.WriterRole == "" {
			errs = append(errs, errors.New("WRITER_ROLE is required: migrate grants it the writer's rights"))
		}
	case "prune":
		// DATABASE_URL only; cutoff flags are parsed by prune.
	default:
		errs = append(errs, errors.New("usage: operator-audit migrate|serve|prune|healthcheck"))
	}
	return c, errors.Join(errs...)
}

func validAuthority(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b <= 0x20 || b > 0x7e || b == '/' || b == '\\' || b == '?' || b == '#' {
			return false
		}
	}
	return true
}
