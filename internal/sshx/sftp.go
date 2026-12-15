package sshx

import (
	"context"
	"fmt"
	"strings"

	"github.com/pkg/sftp"

	"github.com/ArgonHC/Catherium/internal/core"
)

// SFTP opens an SFTP session on the system's pooled connection. Close the
// client when done; the SSH connection stays in the pool.
func (p *Pool) SFTP(ctx context.Context, s core.System) (*sftp.Client, error) {
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		cl, cerr := p.client(ctx, s)
		if cerr != nil {
			return nil, cerr
		}
		var c *sftp.Client
		c, err = sftp.NewClient(cl, sftp.MaxConcurrentRequestsPerFile(64), sftp.UseConcurrentReads(true), sftp.UseConcurrentWrites(true))
		if err == nil {
			return c, nil
		}
		if strings.Contains(err.Error(), "subsystem request failed") {
			break // the server has no SFTP subsystem
		}
		p.Drop(s.ID) // stale connection: reconnect once
	}
	return nil, fmt.Errorf("SFTP is not available on %s (%v): install the SFTP server, e.g. openssh-sftp-server on Debian/Alpine", s.Name, err)
}
