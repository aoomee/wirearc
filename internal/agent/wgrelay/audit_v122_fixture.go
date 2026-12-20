//go:build auditv122

package wgrelay

import (
	"context"
	"strings"
)

type auditKernel struct{}

func (auditKernel) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if strings.HasPrefix(name+" "+strings.Join(args, " "), "ip -j") {
		return []byte("[]"), nil
	}
	return nil, nil
}

func AuditManager(dir string) *Manager { return newManager(dir, auditKernel{}) }
