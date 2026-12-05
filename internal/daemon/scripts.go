package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"rootgate/internal/policy"
	"rootgate/internal/proto"
)

// scriptShowMax is the largest script the approver is shown, and so the largest one that runs.
const scriptShowMax = 64 << 10

var (
	errTargetChanged = errors.New("target changed since approval")
	errScriptTooBig  = errors.New("script too large to show (over 64 KiB): put it in a root-owned file")
	errScriptBinary  = errors.New("script is binary (not valid UTF-8): put it in a root-owned file")
	// errNotRegularScript: an operand that exists but is a directory, fifo, socket or device. A directory
	// runs its __main__.py unseen, and the others cannot be read in full, so none is shown or run.
	errNotRegularScript = errors.New("only a regular script file can be shown and run")
)

// interpreterName: programs that run a script named as an operand.
var interpreterName = regexp.MustCompile(`^(bash|sh|zsh|dash|ksh|fish|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|node[0-9.]*|php[0-9.]*|lua[0-9.]*)$`)

// scriptRef is an operand an interpreter will run. A root-owned script in root-only directories is
// bound by its identity: it is opened and checked at exec. Any other script is bound by its content:
// it is read at request time, shown to the approver in full, and copied into a sealed memfd that
// the child reads. The path is never opened again.
type scriptRef struct {
	index  int
	path   string
	ident  string   // root-owned: identity at request time
	sealed *os.File // not root-owned: the sealed copy of the approved text
	info   proto.ScriptInfo
}

// prepareScripts finds the script operands of an interpreter command and binds each one. An error
// refuses the request before any prompt.
func prepareScripts(argv []string, cwd string) ([]scriptRef, error) {
	norm := policy.Unwrap(argv)
	if len(norm) == 0 || !interpreterName.MatchString(filepath.Base(norm[0])) {
		return nil, nil
	}
	var refs []scriptRef
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		if strings.HasPrefix(a, "-") {
			continue
		}
		p := a
		if !filepath.IsAbs(p) {
			if cwd == "" {
				continue
			}
			p = filepath.Join(cwd, p)
		}
		st, err := os.Stat(p)
		if err != nil {
			continue // not there: the interpreter reports it
		}
		if !st.Mode().IsRegular() {
			releaseScripts(refs)
			return nil, errNotRegularScript
		}
		if policy.RootOwnedPath(p) {
			refs = append(refs, scriptRef{index: i, path: p, ident: policy.FileIdent(st)})
			continue
		}
		text, err := readScript(p)
		if err != nil {
			releaseScripts(refs)
			return nil, err
		}
		sealed, err := sealScript(text)
		if err != nil {
			releaseScripts(refs)
			return nil, err
		}
		sum := sha256.Sum256(text)
		refs = append(refs, scriptRef{index: i, path: p, sealed: sealed, info: proto.ScriptInfo{
			Path: p, Size: len(text), SHA256: hex.EncodeToString(sum[:]), Text: string(text),
		}})
	}
	return refs, nil
}

// readScript reads a regular file of at most scriptShowMax bytes that is valid UTF-8.
func readScript(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errTargetChanged
	}
	if st.Size() > scriptShowMax {
		return nil, errScriptTooBig
	}
	data, err := io.ReadAll(io.LimitReader(f, scriptShowMax+1))
	if err != nil {
		return nil, err
	}
	if len(data) > scriptShowMax {
		return nil, errScriptTooBig
	}
	if !utf8.Valid(data) {
		return nil, errScriptBinary
	}
	return data, nil
}

// sealScript copies data into a memfd and seals it: no write, shrink or grow afterwards.
func sealScript(data []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate("rootgate-script", unix.MFD_ALLOW_SEALING|unix.MFD_CLOEXEC)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "rootgate-script")
	if _, err := f.Write(data); err != nil {
		f.Close()
		return nil, err
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS,
		unix.F_SEAL_WRITE|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_SEAL); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// scriptInfos are the scripts the approver is shown.
func scriptInfos(refs []scriptRef) []proto.ScriptInfo {
	var out []proto.ScriptInfo
	for _, r := range refs {
		if r.sealed != nil {
			out = append(out, r.info)
		}
	}
	return out
}

// releaseScripts closes the sealed copies.
func releaseScripts(refs []scriptRef) {
	for _, r := range refs {
		if r.sealed != nil {
			r.sealed.Close()
		}
	}
}

// openScripts builds the exec: each script operand becomes /dev/fd/N, with the descriptor for N
// passed to the child as ExtraFiles[N-3]. A root-owned script is opened now and its identity checked
// on the descriptor; a sealed copy is used as it is. opened are the descriptors the caller closes.
func openScripts(argv []string, refs []scriptRef) (args []string, extra []*os.File, opened []*os.File, err error) {
	args = append([]string{}, argv...)
	fail := func(e error) ([]string, []*os.File, []*os.File, error) {
		for _, f := range opened {
			f.Close()
		}
		return nil, nil, nil, e
	}
	for k, r := range refs {
		f := r.sealed
		if f == nil {
			g, oerr := os.Open(r.path)
			if oerr != nil {
				return fail(errTargetChanged)
			}
			opened = append(opened, g)
			st, serr := g.Stat()
			if serr != nil || !st.Mode().IsRegular() || policy.FileIdent(st) != r.ident {
				return fail(errTargetChanged)
			}
			f = g
		}
		extra = append(extra, f)
		args[r.index] = fmt.Sprintf("/dev/fd/%d", 3+k)
	}
	return args, extra, opened, nil
}
