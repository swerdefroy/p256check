package input

// toASCII converts a host name to its ASCII (punycode) form.
//
// For now only names that are already ASCII are accepted, so the project
// keeps zero external dependencies. Unicode names (e.g. "café.fr") are
// rejected with ErrIDN and the user is asked for the xn-- form. Swapping this
// for golang.org/x/net/idna (UTS #46 lookup profile) is a one-function change.
func toASCII(h string) (string, bool) {
	for i := 0; i < len(h); i++ {
		if h[i] >= 0x80 {
			return "", false
		}
	}
	return h, true
}
