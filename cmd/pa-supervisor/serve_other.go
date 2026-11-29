//go:build !linux

package main

import (
	"context"
	"errors"
)

func serve(context.Context, Config, bool, string) error {
	return errors.New("pa-supervisor requires Linux (gVisor runsc)")
}
