package main

import (
	"errors"
	"strconv"
	"strings"
)

// config is operator-audit's environment. Contract: docs/reference/env.md#operator-audit.
type config struct {
	Port         string
	InternalPort string
	DatabaseURL  string
	WriterRole   string
}

// loadConfig reads what cmd needs: serve needs its ports, migrate the writer role.
func loadConfig(cmd string, getenv func(string) string) (config, error) {
	get := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}
	c := config{
		Port:         get("PORT", "5005"),
		InternalPort: get("INTERNAL_PORT", "8005"),
		DatabaseURL:  get("DATABASE_URL", ""),
		WriterRole:   get("WRITER_ROLE", ""),
	}
	var errs []error
	if c.DatabaseURL == "" {
		errs = append(errs, errors.New("DATABASE_URL is required"))
	}
	switch cmd {
	case "serve":
		if p, err := strconv.Atoi(c.Port); err != nil || p < 1 || p > 65535 {
			errs = append(errs, errors.New("PORT must be a port number"))
		} else {
			c.Port = strconv.Itoa(p)
		}
		if p, err := strconv.Atoi(c.InternalPort); err != nil || p < 1 || p > 65535 {
			errs = append(errs, errors.New("INTERNAL_PORT must be a port number"))
		} else {
			c.InternalPort = strconv.Itoa(p)
		}
	case "migrate":
		if c.WriterRole == "" {
			errs = append(errs, errors.New("WRITER_ROLE is required: migrate grants it the writer's rights"))
		}
	case "prune":
		// DATABASE_URL only; cutoff flags are parsed by prune.
	default:
		errs = append(errs, errors.New("usage: operator-audit migrate|serve|prune"))
	}
	return c, errors.Join(errs...)
}
