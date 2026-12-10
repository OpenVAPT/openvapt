//go:build race

package redact

// adversarialSize is smaller under the race detector, which slows the
// regular expression engine many times over.
const adversarialSize = 1 << 16
