module github.com/0trust/cli

go 1.26.0

// The toolchain that BUILDS the release, as distinct from the oldest language
// version the code needs. go1.24.7 had dropped out of support and every
// binary built with it carried 38 standard-library advisories that govulncheck
// traces as reachable from this code — crypto/tls, crypto/x509 and net/http,
// the exact path the client uses to reach the control plane. Nothing went red:
// validate.sh audited the Python dependencies and nothing else. With
// GOTOOLCHAIN=auto (the default) every build path — CI via go-version-file,
// release.sh, the .deb build — fetches this version. Move it when a newer
// patch lands; the govulncheck check in validate.sh fails when it is stale.
toolchain go1.27.5

require (
	github.com/refraction-networking/utls v1.8.2
	github.com/skip2/go-qrcode v0.0.0-20200617195104-da1b6568686e
)

require (
	github.com/andybalholm/brotli v1.3.0 // indirect
	github.com/klauspost/compress v1.21.0 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)
