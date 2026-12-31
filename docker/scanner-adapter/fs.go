package main

// Filesystem-scan request/report types and the workspace untar step (#2363).
//
// The backend prepares (extracts + hardens) the scan workspace locally, tars
// it, and uploads the tar to POST /api/v1/filesystem/scan. The adapter untars
// it into a private temp dir and runs `trivy filesystem` over it. Unlike the
// Harbor image-scan report (which drops the Packages block), the filesystem
// report returns trivy's NATIVE JSON verbatim so the backend keeps its full
// SBOM package inventory (#903) and completeness classification (#1153).

import (
	"archive/tar"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// FsScanResult is the successful GET /api/v1/filesystem/scan/{id}/report body.
type FsScanResult struct {
	// Report is trivy's native `--format json` document, passed through
	// verbatim (including the `Packages` blocks from --list-all-pkgs).
	Report json.RawMessage `json:"report"`
	// Stderr is trivy's stderr text. The backend needs it even on success to
	// classify partial scans (#1153): a malformed lockfile only surfaces as a
	// stderr warning, never as a non-zero exit.
	Stderr string `json:"stderr"`
	// ScannerVersion is the probed trivy version (e.g. "0.71.2") for
	// scan-result provenance.
	ScannerVersion string `json:"scanner_version,omitempty"`
	// VulnerabilityDB is the trivy DB the scan ran against (#3014); omitted
	// when the metadata could not be read.
	VulnerabilityDB *VulnDBInfo `json:"vulnerability_db,omitempty"`
}

// untarWorkspace extracts an UNCOMPRESSED tar stream into dst.
//
// The backend already hardens the workspace before tarring, but the adapter
// stays defensive about the archive it executes trivy over:
//   - entries whose cleaned path escapes dst (absolute or `..`) are rejected;
//   - regular and GNU sparse files are written whole, holes as zeros;
//   - symlinks, device nodes and FIFOs are skipped: they carry no content, and
//     `trivy filesystem` reads only regular files (a link's target is scanned
//     at its own path);
//   - any other entry type is an error. Skipping it would leave a file out of
//     the scan, and the scan would look clean;
//   - the file contents may not exceed maxBytes in total. The cap on the body
//     does not bound them: a sparse entry of a few bytes can stand for a file
//     of any size.
//
// It extracts everything, as before #5943; the handler calls
// untarWorkspaceOpts so registry partition mode can drop a root .git.
func untarWorkspace(r io.Reader, dst string) error {
	return untarWorkspaceOpts(r, dst, false, math.MaxInt64)
}

// untarWorkspaceOpts is untarWorkspace; with dropRootGit (registry partition
// mode, #5943) a root .git is not extracted. More than maxBytes of file
// content is an *http.MaxBytesError, as for a body over the cap.
func untarWorkspaceOpts(r io.Reader, dst string, dropRootGit bool, maxBytes int64) error {
	tr := tar.NewReader(r)
	remaining := maxBytes
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}

		name := filepath.Clean(hdr.Name)
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("tar entry %q escapes the workspace", hdr.Name)
		}
		// In registry partition mode a root .git (directory or gitdir file)
		// is not extracted (#5943).
		// trivy reads it to decide whether the workspace is a clean git
		// repository, and for one it keys the analysis by the HEAD commit and
		// reuses a cached analysis (on a trivy server, one any client stored)
		// instead of analyzing the files. Without it every filesystem scan is
		// analyzed from the uploaded files. trivy skips **/.git when scanning,
		// so no finding comes from it.
		if dropRootGit && isRootGit(name) {
			continue
		}
		target := filepath.Join(dst, name)

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return fmt.Errorf("create dir %q: %w", name, err)
			}
		// Backends before the whole-file upload send a file with holes as a GNU
		// sparse entry; the reader fills the holes with zeros.
		case tar.TypeReg, tar.TypeGNUSparse:
			// hdr.Size counts the holes, and the reader returns no more than it.
			if hdr.Size > remaining {
				return fmt.Errorf("extract %q: %w", name, &http.MaxBytesError{Limit: maxBytes})
			}
			remaining -= hdr.Size
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return fmt.Errorf("create parent of %q: %w", name, err)
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return fmt.Errorf("create file %q: %w", name, err)
			}
			if _, err := io.Copy(f, tr); err != nil { //nolint:gosec
				f.Close()
				return fmt.Errorf("write file %q: %w", name, err)
			}
			if err := f.Close(); err != nil {
				return fmt.Errorf("close file %q: %w", name, err)
			}
		case tar.TypeSymlink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo, tar.TypeXGlobalHeader:
			// No file content to scan; never materialized.
			continue
		default:
			// Hard links included: the name stands for a file's content.
			return fmt.Errorf("tar entry %q has unsupported type %q", hdr.Name, hdr.Typeflag)
		}
	}
}

// isRootGit reports whether a cleaned tar entry name is the workspace's root
// .git or something under it.
func isRootGit(name string) bool {
	first, _, _ := strings.Cut(filepath.ToSlash(name), "/")
	return first == ".git"
}
