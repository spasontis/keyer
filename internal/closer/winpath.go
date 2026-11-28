package closer

import "strings"

// NormPath normalizes a Windows path for comparison: without the \\?\
// and \??\ prefixes, with backslashes, without a trailing slash, uppercase.
// NTFS path comparison is case-insensitive by default.
func NormPath(p string) string {
	p = strings.ReplaceAll(p, "/", `\`)
	switch {
	case strings.HasPrefix(p, `\\?\UNC\`):
		p = `\\` + p[len(`\\?\UNC\`):]
	case strings.HasPrefix(p, `\\?\`):
		p = p[len(`\\?\`):]
	case strings.HasPrefix(p, `\??\`):
		p = p[len(`\??\`):]
	}
	for len(p) > 3 && strings.HasSuffix(p, `\`) {
		p = p[:len(p)-1]
	}
	return strings.ToUpper(p)
}

// SamePath — the same path, ignoring case and prefixes.
func SamePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return NormPath(a) == NormPath(b)
}

// InsideDir — the path is inside the directory (not the directory itself).
func InsideDir(p, dir string) bool {
	if p == "" || dir == "" {
		return false
	}
	np, nd := NormPath(p), NormPath(dir)
	if !strings.HasSuffix(nd, `\`) {
		nd += `\`
	}
	return len(np) > len(nd) && strings.HasPrefix(np, nd)
}

// MatchExe — the program path matches one of the listed paths.
func MatchExe(exe string, exes []string) bool {
	for _, e := range exes {
		if SamePath(exe, e) {
			return true
		}
	}
	return false
}
