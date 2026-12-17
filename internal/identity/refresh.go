package identity

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// refreshIntervalMax is how often bundle files are re-read when no bundle
// asks for less. SPIFFE Trust Domain and Bundle §6.1 suggests five minutes
// when a bundle has no refresh hint. A longer hint does not stretch it:
// §4.1.2 lets a consumer check more often than the hint, reading a local
// file costs little, and a long interval delays a key redaction.
const refreshIntervalMax = 5 * time.Minute

// BundleFiles names the bundle files of one trust domain. Either file may
// be empty, but not both.
type BundleFiles struct {
	TrustDomain string
	X509File    string
	JWTFile     string
}

// Refresher keeps a Verifier's trust domains in step with their bundle
// files.
type Refresher struct {
	verifier *Verifier
	log      *slog.Logger
	mu       sync.Mutex
	domains  []*bundleState
}

// bundleState is what was last read from one trust domain's files.
type bundleState struct {
	files      BundleFiles
	x509Digest [sha256.Size]byte
	roots      *x509.CertPool
	jwtDigest  [sha256.Size]byte
	jwt        *JWTBundle
	// rejectedX509 and rejectedJWT are the digests of the last content
	// refused, so a file that stays wrong is reported once, not on every
	// refresh.
	rejectedX509 [sha256.Size]byte
	rejectedJWT  [sha256.Size]byte
}

// LoadBundles reads the bundle files of every trust domain, installs them
// in v, and returns a Refresher for later re-reads. Any error is a startup
// error, including a JWT bundle with no JWT-SVID key.
func LoadBundles(v *Verifier, files []BundleFiles, log *slog.Logger) (*Refresher, error) {
	r := &Refresher{verifier: v, log: log}
	for _, f := range files {
		state := &bundleState{files: f}
		if f.X509File != "" {
			data, err := readBounded(f.X509File)
			if err != nil {
				return nil, err
			}
			state.roots, err = parsePEMRoots(data)
			if err != nil {
				return nil, fmt.Errorf("trust domain %q: %w", f.TrustDomain, err)
			}
			state.x509Digest = sha256.Sum256(data)
		}
		if f.JWTFile != "" {
			data, err := readBounded(f.JWTFile)
			if err != nil {
				return nil, err
			}
			state.jwt, err = ParseJWTBundle(data)
			if err != nil {
				return nil, fmt.Errorf("trust domain %q: %w", f.TrustDomain, err)
			}
			if len(state.jwt.Keys) == 0 {
				return nil, fmt.Errorf("trust domain %q: jwks: no JWT-SVID keys", f.TrustDomain)
			}
			state.jwtDigest = sha256.Sum256(data)
		}
		v.SetTrustDomain(state.trustDomain())
		r.domains = append(r.domains, state)
	}
	return r, nil
}

func (s *bundleState) trustDomain() *TrustDomain {
	td := &TrustDomain{Name: s.files.TrustDomain, X509Roots: s.roots}
	if s.jwt != nil {
		// Never nil, even when empty: a revoked trust domain still has a
		// JWT bundle, one that trusts no key.
		td.JWTKeys = s.jwt.Keys
	}
	return td
}

// Refresh re-reads every bundle file and installs what changed.
//
// A file that cannot be read or parsed leaves the bundle in use in place.
// So does a JWT bundle whose spiffe_sequence is missing or not above the
// one in use, since §4.1.1 requires the sequence to increase with every
// change. The X.509 file is PEM and has no sequence, so an older copy of
// it is installed like any other change.
// A JWT bundle that parses but holds no JWT-SVID key is installed: under
// §4.1.3 the trust domain has revoked its keys, and its JWT-SVIDs are
// refused from then on.
func (r *Refresher) Refresh() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.domains {
		x509Changed := r.refreshX509(s)
		jwtChanged := r.refreshJWT(s)
		if x509Changed || jwtChanged {
			r.verifier.SetTrustDomain(s.trustDomain())
		}
	}
}

func (r *Refresher) refreshX509(s *bundleState) bool {
	if s.files.X509File == "" {
		return false
	}
	data, err := readBounded(s.files.X509File)
	if err != nil {
		r.keep(s, s.files.X509File, err)
		return false
	}
	digest := sha256.Sum256(data)
	if digest == s.x509Digest || digest == s.rejectedX509 {
		return false
	}
	roots, err := parsePEMRoots(data)
	if err != nil {
		s.rejectedX509 = digest
		r.keep(s, s.files.X509File, err)
		return false
	}
	s.roots, s.x509Digest = roots, digest
	r.log.Info("trust bundle reloaded", "trust_domain", s.files.TrustDomain,
		"file", s.files.X509File)
	return true
}

func (r *Refresher) refreshJWT(s *bundleState) bool {
	if s.files.JWTFile == "" {
		return false
	}
	data, err := readBounded(s.files.JWTFile)
	if err != nil {
		r.keep(s, s.files.JWTFile, err)
		return false
	}
	digest := sha256.Sum256(data)
	if digest == s.jwtDigest || digest == s.rejectedJWT {
		return false
	}
	bundle, err := ParseJWTBundle(data)
	if err == nil {
		err = checkSequence(s.jwt, bundle)
	}
	if err != nil {
		s.rejectedJWT = digest
		r.keep(s, s.files.JWTFile, err)
		return false
	}
	s.jwt, s.jwtDigest = bundle, digest
	if len(bundle.Keys) == 0 {
		r.log.Warn("trust bundle has no JWT-SVID keys; refusing every JWT-SVID of the trust domain",
			"trust_domain", s.files.TrustDomain, "file", s.files.JWTFile)
		return true
	}
	r.log.Info("trust bundle reloaded", "trust_domain", s.files.TrustDomain,
		"file", s.files.JWTFile, "keys", len(bundle.Keys))
	return true
}

// checkSequence refuses a bundle that would undo a newer one: once the
// bundle in use has a spiffe_sequence, the next must have a higher one
// (§4.1.1). A bundle without one, such as a plain JWKS written over a
// SPIFFE bundle, could be an older copy, so it is refused too.
func checkSequence(inUse, next *JWTBundle) error {
	if !inUse.HasSequence {
		return nil
	}
	if !next.HasSequence {
		return fmt.Errorf("no spiffe_sequence; the bundle in use has %d", inUse.Sequence)
	}
	if next.Sequence <= inUse.Sequence {
		return fmt.Errorf("spiffe_sequence %d is not above %d", next.Sequence, inUse.Sequence)
	}
	return nil
}

func (r *Refresher) keep(s *bundleState, file string, err error) {
	if errors.Is(err, os.ErrNotExist) {
		err = errors.New("file does not exist")
	}
	r.log.Error("trust bundle not reloaded; keeping the one in use",
		"trust_domain", s.files.TrustDomain, "file", file, "error", err)
}

// Interval is how long to wait before the next Refresh: the shortest
// spiffe_refresh_hint (§4.1.2) among the JWT bundles in use, and never more
// than five minutes. A hint of 0 is treated as no hint.
func (r *Refresher) Interval() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	interval := refreshIntervalMax
	for _, s := range r.domains {
		if s.jwt != nil && s.jwt.RefreshHint > 0 {
			interval = min(interval, s.jwt.RefreshHint)
		}
	}
	return interval
}

// Run calls Refresh every Interval, and whenever reload delivers (SIGHUP),
// until ctx is done.
func (r *Refresher) Run(ctx context.Context, reload <-chan os.Signal) {
	timer := time.NewTimer(r.Interval())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-reload:
		case <-timer.C:
		}
		r.Refresh()
		timer.Reset(r.Interval())
	}
}
