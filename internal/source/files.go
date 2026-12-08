package source

import (
	"crypto"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/DenisTime/certgraph/internal/inventory"
)

const maxFileSize = 1 << 20 // certificate files are small; skip anything bigger

// Files walks paths (files or directories) for PEM certificates, e.g.
// kubeadm's /etc/kubernetes/pki on a control-plane node. A key is linked to a
// certificate when it is in the same file or in a sibling with the same base
// name and a .key extension (ca.crt + ca.key), and only if the key matches.
func Files(paths []string) (*inventory.Snapshot, error) {
	s := &inventory.Snapshot{}
	for _, root := range paths {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				s.Warnings = append(s.Warnings, err.Error())
				return nil
			}
			if d.IsDir() {
				return nil
			}
			// os.Stat follows symlinks, so kubelet-client-current.pem (a link
			// to the dated file) and a symlinked --files path are both read.
			info, err := os.Stat(path)
			if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileSize {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				s.Warnings = append(s.Warnings, err.Error())
				return nil
			}
			if !looksLikePEMCert(data) {
				return nil
			}
			certs := parseCerts(data)
			if len(certs) == 0 {
				return nil
			}
			keys := parsePrivateKeys(data)
			keys = append(keys, siblingKeys(path)...)
			loc := inventory.Location{Kind: "File", Name: path}
			s.Observations = append(s.Observations, observe(certs, loc, keys, nil)...)
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk %s: %w", root, err)
		}
	}
	return s, nil
}

func siblingKeys(certPath string) []crypto.PublicKey {
	base := strings.TrimSuffix(certPath, filepath.Ext(certPath))
	data, err := os.ReadFile(base + ".key")
	if err != nil {
		return nil
	}
	return parsePrivateKeys(data)
}
